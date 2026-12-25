#include "ecmp/server.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "ecmp/bytes.hpp"
#include "ecmp/protocol.hpp"
#include "ecmp/version.hpp"

namespace ecmp {
namespace {

WireMessageId response_for(WireMessageId request) noexcept {
  switch (request) {
    case WireMessageId::HELLO: return WireMessageId::HELLO_RESPONSE;
    case WireMessageId::REGISTER_PUBLISHER: return WireMessageId::REGISTER_PUBLISHER_RESPONSE;
    case WireMessageId::CREATE_GROUP: return WireMessageId::CREATE_GROUP_RESPONSE;
    case WireMessageId::ADD_MEMBER: return WireMessageId::ADD_MEMBER_RESPONSE;
    case WireMessageId::REMOVE_MEMBER: return WireMessageId::REMOVE_MEMBER_RESPONSE;
    case WireMessageId::DISABLE_MEMBER: return WireMessageId::DISABLE_MEMBER_RESPONSE;
    case WireMessageId::ENABLE_MEMBER: return WireMessageId::ENABLE_MEMBER_RESPONSE;
    case WireMessageId::REVALIDATE_GROUP: return WireMessageId::REVALIDATE_GROUP_RESPONSE;
    case WireMessageId::PLAN_REBALANCE: return WireMessageId::PLAN_REBALANCE_RESPONSE;
    case WireMessageId::COMMIT_REBALANCE: return WireMessageId::REBALANCE_RESULT;
    case WireMessageId::QUERY_GROUP: return WireMessageId::QUERY_GROUP_RESPONSE;
    case WireMessageId::SNAPSHOT_REQUEST: return WireMessageId::SNAPSHOT_RESPONSE;
    case WireMessageId::LIST_GROUPS: return WireMessageId::LIST_GROUPS_RESPONSE;
    case WireMessageId::PATH_AUTHORITY_CHANGE:
      return WireMessageId::PATH_AUTHORITY_CHANGE_RESPONSE;
    case WireMessageId::EXPLAIN_REQUEST: return WireMessageId::EXPLAIN_RESPONSE;
    default: return WireMessageId::ERROR;
  }
}

}  // namespace

struct CoordinatorServer::Impl {
  struct Session {
    std::shared_ptr<TcpConnection> connection;
    // Every incarnation registered on this connection; only the thread of the
    // session uses it.
    std::vector<std::pair<PublisherId, WorkerBootId>> registrations;
    // Answers and a fence notice come from different threads.
    std::mutex write_mutex;
    // Waiting for a request; guarded by session_mutex.
    bool waiting = false;
  };
  struct Owner {
    WorkerBootId worker_boot;
    std::shared_ptr<Session> session;
  };

  EcmpGovernor* governor = nullptr;
  CoordinatorServerOptions options;
  TcpListener listener;
  std::atomic<bool> stopping{false};
  std::atomic<std::uint64_t> handled{0};
  std::atomic<std::uint32_t> sessions{0};
  std::mutex session_mutex;
  std::vector<std::shared_ptr<Session>> live_sessions;
  struct SessionThread {
    std::thread thread;
    // Set as the session thread's last act: it can then be joined and dropped.
    std::shared_ptr<std::atomic<bool>> exited;
  };
  std::mutex thread_mutex;
  std::vector<SessionThread> threads;
  // One mutation and its autosave at a time: the durable store always reflects a
  // monotonically newer state and the coordinator remains a single writer.
  // Registrations and fences take part, so that the connection that owns an
  // incarnation always matches the incarnation the governor accepted last.
  std::mutex mutate_mutex;
  std::map<PublisherId, Owner> by_publisher;  // guarded by mutate_mutex
  bool unsaved = false;                       // guarded by mutate_mutex

  [[nodiscard]] static bool registered_here(const Session& session, const Envelope& envelope) {
    return std::find(session.registrations.begin(), session.registrations.end(),
                     std::make_pair(envelope.publisher, envelope.worker_boot)) !=
           session.registrations.end();
  }

  // `context` holds the expected generations that the payload carried.  The scope is
  // granted to the connection that registered the incarnation: a connection that
  // merely names a live worker is connected, not authorised.
  [[nodiscard]] AuthorityContext authority_of(const Envelope& envelope, AuthorityContext context,
                                              const Session& session) const {
    context.epoch = envelope.epoch;
    context.publisher = envelope.publisher;
    context.worker_boot = envelope.worker_boot;
    context.attempt = envelope.attempt_or_default();
    const std::optional<PublisherRegistration> registration =
        governor->registration(envelope.publisher);
    if (registration.has_value() && registration->worker_boot == envelope.worker_boot &&
        registered_here(session, envelope)) {
      context.scope = registration->scope;
    }
    return context;
  }

  // Saves whatever has not reached the store yet.  Needs mutate_mutex.
  [[nodiscard]] SaveReport save_pending() {
    SaveReport report;
    report.ok = true;
    if (!unsaved || !options.autosave || options.store_path.empty()) {
      return report;
    }
    report = governor->save(options.store_path);
    unsaved = !report.ok;
    return report;
  }

  // Nothing is confirmed before it is saved: when the store refuses, its refusal is
  // the answer.  Needs mutate_mutex.
  void make_durable(MutationResult& result) {
    const bool accepted = is_acceptance(result.outcome);
    if (accepted) {
      unsaved = true;
    }
    const SaveReport report = save_pending();
    if (report.ok || !accepted) {
      return;
    }
    MutationResult refusal;
    refusal.outcome = report.outcome;
    refusal.conditions.add(make_condition(report.outcome == Outcome::RESOURCE_LIMIT
                                              ? ConditionCode::STORE_RECORD_LIMIT
                                              : ConditionCode::STORE_IO,
                                          "autosave"));
    refusal.detail = report.detail;
    result = std::move(refusal);
  }

  [[nodiscard]] bool send_answer(Session& session, const Envelope& response) {
    std::string error;
    std::lock_guard<std::mutex> lock(session.write_mutex);
    return write_frame(*session.connection, response, options.limits, error);
  }

  // An upstream fact reaches the observation view only when its publisher may
  // publish it for the groups that depend on the path.  Needs mutate_mutex.
  [[nodiscard]] bool may_publish(const PathAuthorityChangeNotice& notice) const {
    const std::optional<PublisherRegistration> registration =
        governor->registration(notice.publisher);
    if (!registration.has_value() || notice.path.is_nil() ||
        !has_capability(registration->capabilities, Capability::PUBLISH_UPSTREAM)) {
      return false;
    }
    const std::vector<GroupSummary> dependents = governor->groups_for_path(notice.path);
    return dependents.empty() ||
           std::any_of(dependents.begin(), dependents.end(), [&](const GroupSummary& group) {
             return registration->scope.covers(group.key, group.id);
           });
  }

  static void fail(Envelope& response, ConditionCode code, Outcome outcome,
                   const std::string& detail) {
    response.message = WireMessageId::ERROR;
    ErrorBody body;
    body.code = code;
    body.outcome = outcome;
    body.detail = detail;
    response.payload = encode_error_body(body);
  }

  // Makes `session` the owner of an incarnation the governor has just accepted.
  // Returns the connection of another incarnation that is superseded by it.  Needs
  // mutate_mutex.
  [[nodiscard]] Owner own_registration(const std::shared_ptr<Session>& session,
                                       const PublisherRegistration& registration) {
    Owner previous;
    const auto it = by_publisher.find(registration.publisher);
    if (it != by_publisher.end() && !(it->second.worker_boot == registration.worker_boot)) {
      // The superseded incarnation is fenced now: that belongs into the store.
      unsaved = true;
      (void)save_pending();
      if (it->second.session != session) {
        previous = it->second;
      }
    }
    by_publisher[registration.publisher] = Owner{registration.worker_boot, session};
    std::erase_if(session->registrations,
                  [&](const auto& entry) { return entry.first == registration.publisher; });
    session->registrations.emplace_back(registration.publisher, registration.worker_boot);
    return previous;
  }

  // The superseded incarnation is told explicitly that it has been fenced, and its
  // connection is shut down so that a blocked read returns immediately.
  void notify_superseded(const PublisherId& publisher, const Owner& previous) {
    Envelope notice;
    notice.message = WireMessageId::FENCE_NOTICE;
    notice.epoch = governor->epoch();
    notice.publisher = publisher;
    notice.worker_boot = previous.worker_boot;
    ErrorBody body;
    body.code = ConditionCode::WORKER_FENCED;
    body.outcome = Outcome::FENCED;
    body.detail = "session superseded by a fresh worker boot";
    notice.payload = encode_error_body(body);
    (void)send_answer(*previous.session, notice);
    previous.session->connection->shutdown();
  }

  void end_session(const std::shared_ptr<Session>& session) {
    if (!session->registrations.empty()) {
      std::lock_guard<std::mutex> lock(mutate_mutex);
      for (const auto& entry : session->registrations) {
        // An incarnation that has moved to another connection lives on there.
        const auto it = by_publisher.find(entry.first);
        if (it == by_publisher.end() || it->second.session != session) {
          continue;
        }
        by_publisher.erase(it);
        ConditionList conditions(options.limits.max_explanation_entries);
        (void)governor->fence_publisher(entry.first, entry.second, conditions);
        unsaved = true;
      }
      // A fence that cannot be saved now is saved with the next mutation, before
      // that one is confirmed.
      (void)save_pending();
    }
    {
      std::lock_guard<std::mutex> lock(session_mutex);
      std::erase(live_sessions, session);
    }
    {
      std::lock_guard<std::mutex> lock(session->write_mutex);
      session->connection->close();
    }
    --sessions;
  }

  void handle_request(const Envelope& request, const std::shared_ptr<Session>& session,
                      Envelope& response) {
    response.message = response_for(request.message);
    response.epoch = governor->epoch();
    switch (request.message) {
      case WireMessageId::HELLO: {
        HelloResponseBody body;
        body.wire_version = kWireVersion;
        body.epoch = governor->epoch();
        body.product = std::string(kProductName);
        body.version = std::string(kVersionString);
        response.payload = encode_hello_response(body);
        return;
      }
      case WireMessageId::REGISTER_PUBLISHER: {
        PublisherRegistration registration;
        if (!decode_payload(request.payload, options.limits, registration)) {
          fail(response, ConditionCode::MALFORMED_PAYLOAD, Outcome::MALFORMED_REQUEST,
               "register_publisher");
          return;
        }
        ConditionList conditions(options.limits.max_explanation_entries);
        RegisterPublisherResponseBody body;
        Owner superseded;
        {
          std::lock_guard<std::mutex> lock(mutate_mutex);
          body.outcome = governor->register_publisher(request.epoch, registration, conditions);
          if (is_acceptance(body.outcome)) {
            superseded = own_registration(session, registration);
          }
        }
        body.conditions = conditions;
        response.payload = encode_register_publisher_response(body);
        if (superseded.session) {
          notify_superseded(registration.publisher, superseded);
        }
        return;
      }
      case WireMessageId::CREATE_GROUP: {
        CreateGroupRequest typed;
        if (!decode_payload(request.payload, options.limits, typed)) {
          fail(response, ConditionCode::MALFORMED_PAYLOAD, Outcome::MALFORMED_REQUEST,
               "create_group");
          return;
        }
        typed.authority = authority_of(request, typed.authority, *session);
        std::lock_guard<std::mutex> lock(mutate_mutex);
        MutationResult result = governor->create_group(typed);
        make_durable(result);
        response.payload = encode_mutation_result(result);
        return;
      }
      case WireMessageId::ADD_MEMBER: {
        AddMemberRequest typed;
        if (!decode_payload(request.payload, options.limits, typed)) {
          fail(response, ConditionCode::MALFORMED_PAYLOAD, Outcome::MALFORMED_REQUEST,
               "add_member");
          return;
        }
        typed.authority = authority_of(request, typed.authority, *session);
        std::lock_guard<std::mutex> lock(mutate_mutex);
        MutationResult result = governor->add_member(typed);
        make_durable(result);
        response.payload = encode_mutation_result(result);
        return;
      }
      case WireMessageId::REMOVE_MEMBER: {
        RemoveMemberRequest typed;
        if (!decode_payload(request.payload, options.limits, typed)) {
          fail(response, ConditionCode::MALFORMED_PAYLOAD, Outcome::MALFORMED_REQUEST,
               "remove_member");
          return;
        }
        typed.authority = authority_of(request, typed.authority, *session);
        std::lock_guard<std::mutex> lock(mutate_mutex);
        MutationResult result = governor->remove_member(typed);
        make_durable(result);
        response.payload = encode_mutation_result(result);
        return;
      }
      case WireMessageId::DISABLE_MEMBER:
      case WireMessageId::ENABLE_MEMBER: {
        SetMemberEnabledRequest typed;
        if (!decode_payload(request.payload, options.limits, typed)) {
          fail(response, ConditionCode::MALFORMED_PAYLOAD, Outcome::MALFORMED_REQUEST,
               "set_member_enabled");
          return;
        }
        typed.enabled = request.message == WireMessageId::ENABLE_MEMBER;
        typed.authority = authority_of(request, typed.authority, *session);
        std::lock_guard<std::mutex> lock(mutate_mutex);
        MutationResult result = governor->set_member_enabled(typed);
        make_durable(result);
        response.payload = encode_mutation_result(result);
        return;
      }
      case WireMessageId::REVALIDATE_GROUP: {
        RevalidateGroupRequest typed;
        if (!decode_payload(request.payload, options.limits, typed)) {
          fail(response, ConditionCode::MALFORMED_PAYLOAD, Outcome::MALFORMED_REQUEST,
               "revalidate_group");
          return;
        }
        typed.authority = authority_of(request, typed.authority, *session);
        std::lock_guard<std::mutex> lock(mutate_mutex);
        MutationResult result = governor->revalidate_group(typed);
        make_durable(result);
        response.payload = encode_mutation_result(result);
        return;
      }
      case WireMessageId::PLAN_REBALANCE: {
        RebalancePlanRequest typed;
        if (!decode_payload(request.payload, options.limits, typed)) {
          fail(response, ConditionCode::MALFORMED_PAYLOAD, Outcome::MALFORMED_REQUEST,
               "plan_rebalance");
          return;
        }
        typed.authority = authority_of(request, typed.authority, *session);
        std::lock_guard<std::mutex> lock(mutate_mutex);
        MutationResult result = governor->plan_rebalance(typed);
        make_durable(result);
        response.payload = encode_mutation_result(result);
        return;
      }
      case WireMessageId::COMMIT_REBALANCE: {
        RebalanceCommitRequest typed;
        if (!decode_payload(request.payload, options.limits, typed)) {
          fail(response, ConditionCode::MALFORMED_PAYLOAD, Outcome::MALFORMED_REQUEST,
               "commit_rebalance");
          return;
        }
        typed.authority = authority_of(request, typed.authority, *session);
        std::lock_guard<std::mutex> lock(mutate_mutex);
        MutationResult result = governor->commit_rebalance(typed);
        make_durable(result);
        RebalanceResultBody body;
        body.result = result;
        // The record belongs to the commit that is confirmed here: a refusal does not
        // carry the record of an earlier rebalance.
        const std::optional<RebalanceRecord> record =
            is_acceptance(result.outcome) ? governor->last_rebalance(typed.group) : std::nullopt;
        if (record.has_value()) {
          body.record = *record;
        }
        response.payload = encode_rebalance_result(body);
        if (response.payload.size() > options.limits.max_frame_bytes) {
          // The commit stands, so it is confirmed, without its list of moves.
          body.record.moves.clear();
          response.payload = encode_rebalance_result(body);
        }
        return;
      }
      case WireMessageId::QUERY_GROUP: {
        ECMPGroupId group;
        if (!decode_payload(request.payload, options.limits, group)) {
          fail(response, ConditionCode::MALFORMED_PAYLOAD, Outcome::MALFORMED_REQUEST,
               "query_group");
          return;
        }
        GroupQueryResponseBody body;
        const std::optional<GroupSnapshot> snapshot = governor->snapshot(group);
        if (snapshot.has_value()) {
          body.found = true;
          body.summary = summarize(*snapshot);
        }
        response.payload = encode_group_query_response(body);
        return;
      }
      case WireMessageId::SNAPSHOT_REQUEST: {
        ECMPGroupId group;
        if (!decode_payload(request.payload, options.limits, group)) {
          fail(response, ConditionCode::MALFORMED_PAYLOAD, Outcome::MALFORMED_REQUEST,
               "snapshot_request");
          return;
        }
        SnapshotResponseBody body;
        const std::optional<GroupSnapshot> snapshot = governor->snapshot(group);
        if (snapshot.has_value()) {
          body.found = true;
          body.snapshot = *snapshot;
        }
        response.payload = encode_snapshot_response(body);
        return;
      }
      case WireMessageId::PATH_AUTHORITY_CHANGE: {
        PathAuthorityChangeNotice notice;
        if (!decode_payload(request.payload, options.limits, notice)) {
          fail(response, ConditionCode::MALFORMED_PAYLOAD, Outcome::MALFORMED_REQUEST,
               "path_authority_change");
          return;
        }
        notice.epoch = request.epoch;
        notice.publisher = request.publisher;
        notice.worker_boot = request.worker_boot;
        std::lock_guard<std::mutex> lock(mutate_mutex);
        MutationResult result;
        const bool live = notice.epoch == governor->epoch() &&
                          governor->is_publisher_live(notice.publisher, notice.worker_boot);
        if (live && !registered_here(*session, request)) {
          result.outcome = Outcome::UNAUTHORIZED;
          result.conditions.add(make_condition(ConditionCode::SCOPE_DENIED, "DENY_ALL"));
        } else {
          if (live && options.upstream_hook != nullptr && may_publish(notice)) {
            options.upstream_hook->on_path_authority_change(notice);
          }
          result = governor->notify_path_authority_change(notice);
        }
        make_durable(result);
        response.payload = encode_mutation_result(result);
        return;
      }
      case WireMessageId::EXPLAIN_REQUEST: {
        ExplainRequest typed;
        if (!decode_payload(request.payload, options.limits, typed)) {
          fail(response, ConditionCode::MALFORMED_PAYLOAD, Outcome::MALFORMED_REQUEST, "explain");
          return;
        }
        ExplainResponseBody body;
        Explanation explanation;
        switch (typed.kind) {
          case ExplainKind::GROUP:
            explanation = governor->explain_group(typed.group);
            break;
          case ExplainKind::MEMBER:
            explanation = governor->explain_member(typed.group, typed.member);
            break;
          case ExplainKind::BUCKET:
            explanation = governor->explain_bucket(typed.group, typed.bucket);
            break;
          case ExplainKind::LAST_REBALANCE:
            explanation = governor->explain_last_rebalance(typed.group);
            break;
          case ExplainKind::AUTHORITY:
            explanation = governor->explain_authority(typed.group);
            break;
        }
        body.found = !(explanation.conditions().entries().size() == 1 &&
                       explanation.conditions().entries().front().code ==
                           ConditionCode::GROUP_UNKNOWN);
        body.text = explanation.render();
        response.payload = encode_explain_response(body);
        return;
      }
      case WireMessageId::LIST_GROUPS: {
        ListGroupsResponseBody body;
        body.groups = governor->list_groups();
        response.payload = encode_list_groups_response(body);
        return;
      }
      default:
        fail(response, ConditionCode::WIRE_UNKNOWN_MESSAGE, Outcome::WIRE_REJECTED,
             std::string(to_string(request.message)));
        return;
    }
  }

  // Bounds what a peer can hold up besides a read; never unlimited.
  [[nodiscard]] std::uint32_t peer_budget_ms() const {
    return options.receive_deadline_ms != 0 ? options.receive_deadline_ms : 5000;
  }

  // Waits for one request in a way that stop() can end.  A registered worker may be
  // silent for as long as it lives: its budget starts with the next request.
  [[nodiscard]] WireDefect next_request(Session& session, Envelope& request) {
    {
      std::lock_guard<std::mutex> lock(session_mutex);
      if (stopping) {
        return WireDefect::PEER_CLOSED;
      }
      session.waiting = true;
    }
    std::string error;
    WireDefect defect = WireDefect::PEER_CLOSED;
    if (session.registrations.empty() ||
        session.connection->wait_for_data(error) == ReceiveStatus::OK) {
      defect = read_frame(*session.connection, options.limits, options.receive_deadline_ms, request,
                          error);
    }
    std::lock_guard<std::mutex> lock(session_mutex);
    session.waiting = false;
    return defect;
  }

  void handle_session(TcpConnection connection) {
    const auto session = std::make_shared<Session>();
    session->connection = std::make_shared<TcpConnection>(std::move(connection));
    session->connection->set_send_budget(peer_budget_ms());
    {
      std::lock_guard<std::mutex> lock(session_mutex);
      live_sessions.push_back(session);
    }
    for (;;) {
      Envelope request;
      const WireDefect defect = next_request(*session, request);
      if (defect == WireDefect::PEER_CLOSED) {
        break;
      }
      if (defect != WireDefect::NONE) {
        Envelope response;
        response.epoch = governor->epoch();
        fail(response, condition_for(defect), Outcome::WIRE_REJECTED,
             std::string(to_string(defect)));
        (void)send_answer(*session, response);
        break;
      }
      ++handled;
      if (options.max_requests != 0 && handled > options.max_requests) {
        break;
      }
      Envelope response;
      handle_request(request, session, response);
      if (response.payload.size() > options.limits.max_frame_bytes) {
        // Said explicitly: ending the session instead would fence its worker.
        fail(response, ConditionCode::FRAME_LIMIT, Outcome::RESOURCE_LIMIT,
             "answer exceeds max_frame_bytes=" + std::to_string(options.limits.max_frame_bytes));
      }
      const bool answered = send_answer(*session, response);
      if (options.max_requests != 0 && handled >= options.max_requests) {
        stopping = true;
        listener.close();
        break;
      }
      if (!answered) {
        break;
      }
    }
    end_session(session);
  }
};

CoordinatorServer::CoordinatorServer(EcmpGovernor& governor, CoordinatorServerOptions options)
    : impl_(std::make_unique<Impl>()) {
  impl_->governor = &governor;
  impl_->options = std::move(options);
}

CoordinatorServer::~CoordinatorServer() { stop(); }

bool CoordinatorServer::start(std::string& error) {
  if (impl_->options.host != "127.0.0.1" && impl_->options.host != "localhost") {
    error = "only the loopback interface is supported";
    return false;
  }
  std::optional<TcpListener> listener =
      TcpListener::bind_loopback(impl_->options.port, error);
  if (!listener.has_value()) {
    return false;
  }
  impl_->listener = std::move(*listener);
  return true;
}

std::uint16_t CoordinatorServer::port() const { return impl_->listener.port(); }

std::uint32_t CoordinatorServer::active_sessions() const { return impl_->sessions; }

std::uint64_t CoordinatorServer::handled_requests() const { return impl_->handled; }

void CoordinatorServer::serve() {
  // Refused connections stay open for a while: closing one whose greeting is still
  // on the way would reset it, and the peer would lose the reason.
  struct Refused {
    TcpConnection connection;
    std::chrono::steady_clock::time_point until;
  };
  constexpr std::size_t kMaxRefused = 64;
  std::deque<Refused> refused;
  while (!impl_->stopping) {
    std::string error;
    std::optional<TcpConnection> connection = impl_->listener.accept(error);
    if (!connection.has_value()) {
      break;
    }
    const auto now = std::chrono::steady_clock::now();
    while (!refused.empty() &&
           (refused.front().until <= now || refused.size() >= kMaxRefused)) {
      refused.pop_front();
    }
    if (impl_->sessions >= impl_->options.limits.max_sessions) {
      Envelope response;
      response.epoch = impl_->governor->epoch();
      Impl::fail(response, ConditionCode::SESSION_LIMIT, Outcome::RESOURCE_LIMIT,
                 "session limit reached");
      std::string write_error;
      (void)write_frame(*connection, response, impl_->options.limits, write_error);
      connection->finish_sending();
      refused.push_back(Refused{std::move(*connection),
                                now + std::chrono::milliseconds(impl_->peer_budget_ms())});
      continue;
    }
    ++impl_->sessions;
    auto exited = std::make_shared<std::atomic<bool>>(false);
    std::thread thread([this, exited, moved = std::move(*connection)]() mutable {
      impl_->handle_session(std::move(moved));
      exited->store(true);
    });
    std::lock_guard<std::mutex> lock(impl_->thread_mutex);
    // Threads of sessions that have ended are joined and dropped here, so the
    // coordinator does not keep a thread (and its handle) for every connection
    // it ever served.
    for (auto it = impl_->threads.begin(); it != impl_->threads.end();) {
      if (it->exited->load()) {
        if (it->thread.joinable()) {
          it->thread.join();
        }
        it = impl_->threads.erase(it);
      } else {
        ++it;
      }
    }
    impl_->threads.push_back(Impl::SessionThread{std::move(thread), std::move(exited)});
  }
}

void CoordinatorServer::stop() {
  if (!impl_) {
    return;
  }
  impl_->stopping = true;
  impl_->listener.close();
  {
    std::lock_guard<std::mutex> lock(impl_->session_mutex);
    // A session that is answering ends by itself after the answer.
    for (const auto& session : impl_->live_sessions) {
      if (session->waiting) {
        session->connection->shutdown();
      }
    }
  }
  {
    std::lock_guard<std::mutex> lock(impl_->thread_mutex);
    for (Impl::SessionThread& entry : impl_->threads) {
      if (entry.thread.joinable()) {
        entry.thread.join();
      }
    }
    impl_->threads.clear();
  }
}

}  // namespace ecmp
