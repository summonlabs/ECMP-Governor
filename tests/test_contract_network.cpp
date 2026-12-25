#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "ecmp/client.hpp"
#include "ecmp/ecmp.hpp"
#include "ecmp/net.hpp"
#include "ecmp/process.hpp"
#include "ecmp/protocol.hpp"
#include "ecmp/server.hpp"
#include "ecmp/synthetic.hpp"
#include "test_framework.hpp"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
// After the ecmp headers: <windows.h> defines ERROR, which is also a WireMessageId.
#include <windows.h>
#undef ERROR

namespace {

using namespace ecmp;

// Every path is authorised at generation 1, and every notice that reaches the view
// is counted.
class CountingUpstream final : public IPathAuthorityView, public UpstreamNoticeHook {
 public:
  [[nodiscard]] std::optional<PathAuthorityObservation> observe(const PathId&) const override {
    PathAuthorityObservation observation;
    observation.generation = PathAuthorityGeneration::from_value(1);
    observation.authorized = true;
    return observation;
  }
  void on_path_authority_change(const PathAuthorityChangeNotice&) override { ++notices; }
  void on_multipath_set_change(const MultipathSetChangeNotice&) override {}
  void on_cost_generation_change(const CostGenerationChangeNotice&) override {}

  std::atomic<int> notices{0};
};

// One coordinator service inside the test process.
struct Service {
  CountingUpstream upstream;
  EcmpGovernor governor;
  CoordinatorServer server;
  std::thread accepting;
  bool started = false;

  explicit Service(CoordinatorServerOptions options = {})
      : governor(options.limits, CoordinatorEpoch::from_value(1), &upstream),
        server(governor, with_hook(std::move(options), upstream)) {
    std::string error;
    started = server.start(error);
    if (started) {
      accepting = std::thread([this]() { server.serve(); });
    }
  }
  ~Service() {
    server.stop();
    if (accepting.joinable()) {
      accepting.join();
    }
  }
  Service(const Service&) = delete;
  Service& operator=(const Service&) = delete;

  static CoordinatorServerOptions with_hook(CoordinatorServerOptions options,
                                            CountingUpstream& hook) {
    options.upstream_hook = &hook;
    return options;
  }
};

// Bounded wait: running out of it fails the case.
bool eventually(const std::function<bool()>& condition) {
  for (int attempt = 0; attempt < 6000; ++attempt) {
    if (condition()) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return false;
}

PublisherRegistration registration_of(std::uint64_t publisher, std::uint64_t boot,
                                      std::uint32_t capabilities = 3) {
  const SyntheticIds ids = synthetic_ids(1);
  PublisherRegistration registration;
  registration.publisher = synthetic_publisher_id(publisher);
  registration.worker_boot = synthetic_boot_id(boot);
  registration.scope = AuthorityScope::for_fabric(ids.fabric);
  registration.capabilities = capabilities;
  registration.provenance = ids.provenance;
  return registration;
}

EcmpClient connected(std::uint16_t port, std::uint32_t deadline_ms = 30000) {
  std::string error;
  std::optional<EcmpClient> client = EcmpClient::connect("127.0.0.1", port, deadline_ms, error);
  ECMP_REQUIRE(client.has_value());
  HelloResponseBody hello;
  const bool greeted = client->hello(hello, error);
  ECMP_REQUIRE(greeted);
  return std::move(*client);
}

Outcome enroll(EcmpClient& client, std::uint64_t publisher, std::uint64_t boot,
               std::uint32_t capabilities = 3) {
  const PublisherRegistration registration = registration_of(publisher, boot, capabilities);
  client.set_publisher(registration.publisher);
  client.set_worker_boot(registration.worker_boot);
  RegisterPublisherResponseBody body;
  std::string error;
  if (!client.register_publisher(registration, body, error)) {
    return Outcome::INTERNAL_ERROR;
  }
  return body.outcome;
}

CreateGroupRequest group_request(std::uint64_t group = 1) {
  const SyntheticIds ids = synthetic_ids(1);
  CreateGroupRequest request;
  request.group = synthetic_group_id(group);
  request.key = synthetic_group_key(ids);
  request.key.destination = synthetic_ids(group).destination;
  request.cost_semantics = synthetic_cost_semantics(ids, 1);
  request.hash_domain = ids.hash_domain;
  request.provenance = ids.provenance;
  request.bucket_count = *BucketCount::make(16);
  request.min_active_members = 1;
  request.members = synthetic_members(ids, 4, PathAuthorityGeneration::from_value(1));
  return request;
}

SetMemberEnabledRequest disable_request(std::uint64_t member) {
  SetMemberEnabledRequest request;
  request.group = synthetic_group_id(1);
  request.member = synthetic_member_id(member);
  request.enabled = false;
  return request;
}

// A frame exchange without the client library.
bool exchange(TcpConnection& connection, WireMessageId message,
              const PublisherRegistration& identity, std::vector<std::uint8_t> payload,
              std::uint64_t attempt, Envelope& answer) {
  Envelope request;
  request.message = message;
  request.epoch = CoordinatorEpoch::from_value(1);
  request.publisher = identity.publisher;
  request.worker_boot = identity.worker_boot;
  request.attempt = synthetic_attempt_id(attempt);
  request.payload = std::move(payload);
  std::string error;
  return write_frame(connection, request, GovernorLimits{}, error) &&
         read_frame(connection, GovernorLimits{}, 30000, answer, error) == WireDefect::NONE;
}

struct Scratch {
  std::filesystem::path directory;

  explicit Scratch(const std::string& name)
      : directory(std::filesystem::temp_directory_path() /
                  ("ecmp-contract-network-" + std::to_string(::GetCurrentProcessId()) + "-" +
                   name)) {
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    std::filesystem::create_directories(directory, error);
  }
  ~Scratch() {
    std::error_code error;
    std::filesystem::remove_all(directory, error);
  }
  Scratch(const Scratch&) = delete;
  Scratch& operator=(const Scratch&) = delete;
};

// A child never outlives this program, however the program ends.
void hold_child(const LocalProcess& child) {
  static const HANDLE job = []() {
    const HANDLE created = ::CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    (void)::SetInformationJobObject(created, JobObjectExtendedLimitInformation, &limits,
                                    sizeof(limits));
    return created;
  }();
  const HANDLE process = ::OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE,
                                       static_cast<DWORD>(child.pid()));
  if (process != nullptr) {
    (void)::AssignProcessToJobObject(job, process);
    (void)::CloseHandle(process);
  }
}

LocalProcess start_child(const std::string& executable, std::vector<std::string> arguments) {
  LocalProcess::Options options;
  options.executable = executable;
  options.arguments = std::move(arguments);
  std::string error;
  std::optional<LocalProcess> child = LocalProcess::spawn(options, error);
  ECMP_REQUIRE(child.has_value());
  hold_child(*child);
  return std::move(*child);
}

struct Finished {
  int code = 0;
  std::string output;
};

Finished run_child(const std::string& executable, std::vector<std::string> arguments) {
  LocalProcess child = start_child(executable, std::move(arguments));
  Finished finished;
  finished.output = child.read_until_exit();
  finished.code = child.wait_for_exit();
  return finished;
}

bool contains(const std::string& text, const std::string& part) {
  return text.find(part) != std::string::npos;
}

}  // namespace

// --- confirmed means saved --------------------------------------------------

ECMP_TEST(contract_network_failed_save_is_not_confirmed) {
  const Scratch scratch("failed-save");
  // The directory of the store is an ordinary file: nothing can be saved there.
  const std::filesystem::path blocked = scratch.directory / "store";
  { std::ofstream(blocked) << "in the way"; }
  CoordinatorServerOptions options;
  options.store_path = blocked / "governor.store";
  Service service(options);
  ECMP_REQUIRE(service.started);
  EcmpClient client = connected(service.server.port());
  ECMP_REQUIRE(enroll(client, 1, 1) == Outcome::REGISTERED);
  client.set_attempt(synthetic_attempt_id(1));
  std::string error;
  MutationResult refused;
  ECMP_REQUIRE(client.create_group(group_request(), refused, error));
  ECMP_CHECK(refused.outcome == Outcome::STORE_ERROR);
  ECMP_CHECK(!refused.group.has_value());

  // Once the store works again, the same attempt is saved before it is confirmed.
  std::filesystem::remove(blocked);
  MutationResult confirmed;
  ECMP_REQUIRE(client.create_group(group_request(), confirmed, error));
  ECMP_CHECK(confirmed.outcome == Outcome::IDEMPOTENT);
  EcmpGovernor reader;
  const LoadReport loaded = reader.load(options.store_path);
  ECMP_CHECK(loaded.ok);
  ECMP_CHECK(reader.snapshot(synthetic_group_id(1)).has_value());
}

ECMP_TEST(contract_network_fence_of_a_lost_worker_is_saved) {
  const Scratch scratch("saved-fence");
  CoordinatorServerOptions options;
  options.store_path = scratch.directory / "governor.store";
  Service service(options);
  ECMP_REQUIRE(service.started);
  {
    EcmpClient client = connected(service.server.port());
    ECMP_REQUIRE(enroll(client, 1, 1) == Outcome::REGISTERED);
    std::string error;
    MutationResult created;
    ECMP_REQUIRE(client.create_group(group_request(), created, error));
    ECMP_REQUIRE(created.outcome == Outcome::CREATED);
  }
  ECMP_REQUIRE(eventually([&service]() { return service.server.active_sessions() == 0; }));
  EcmpGovernor reader;
  ECMP_REQUIRE(reader.load(options.store_path).ok);
  const std::optional<GroupSnapshot> stored = reader.snapshot(synthetic_group_id(1));
  ECMP_REQUIRE(stored.has_value());
  ECMP_CHECK(stored->currentness.has(CurrentnessCause::FENCED_PUBLISHER));
}

// --- who owns an incarnation ------------------------------------------------

ECMP_TEST(contract_network_every_registration_of_a_connection_is_fenced) {
  Service service;
  ECMP_REQUIRE(service.started);
  {
    EcmpClient client = connected(service.server.port());
    ECMP_REQUIRE(enroll(client, 1, 1) == Outcome::REGISTERED);
    ECMP_REQUIRE(enroll(client, 2, 2) == Outcome::REGISTERED);
  }
  ECMP_REQUIRE(eventually([&service]() { return service.server.active_sessions() == 0; }));
  ECMP_CHECK(!service.governor.is_publisher_live(synthetic_publisher_id(1), synthetic_boot_id(1)));
  ECMP_CHECK(!service.governor.is_publisher_live(synthetic_publisher_id(2), synthetic_boot_id(2)));
}

ECMP_TEST(contract_network_fresh_boot_on_the_same_connection_is_answered) {
  Service service;
  ECMP_REQUIRE(service.started);
  EcmpClient client = connected(service.server.port());
  ECMP_REQUIRE(enroll(client, 1, 1) == Outcome::REGISTERED);
  ECMP_CHECK(enroll(client, 1, 2) == Outcome::REGISTERED);
  HelloResponseBody hello;
  std::string error;
  ECMP_CHECK(client.hello(hello, error));
  ECMP_CHECK(service.governor.is_publisher_live(synthetic_publisher_id(1), synthetic_boot_id(2)));
}

ECMP_TEST(contract_network_incarnation_lives_on_its_newer_connection) {
  Service service;
  ECMP_REQUIRE(service.started);
  std::optional<EcmpClient> older = connected(service.server.port());
  EcmpClient newer = connected(service.server.port());
  ECMP_REQUIRE(enroll(*older, 1, 1) == Outcome::REGISTERED);
  ECMP_REQUIRE(enroll(newer, 1, 1) == Outcome::REGISTERED);
  older.reset();
  ECMP_REQUIRE(eventually([&service]() { return service.server.active_sessions() == 1; }));
  ECMP_CHECK(service.governor.is_publisher_live(synthetic_publisher_id(1), synthetic_boot_id(1)));
  newer.close();
  ECMP_REQUIRE(eventually([&service]() { return service.server.active_sessions() == 0; }));
  ECMP_CHECK(!service.governor.is_publisher_live(synthetic_publisher_id(1), synthetic_boot_id(1)));
}

ECMP_TEST(contract_network_naming_a_live_worker_grants_nothing) {
  Service service;
  ECMP_REQUIRE(service.started);
  EcmpClient worker = connected(service.server.port());
  ECMP_REQUIRE(enroll(worker, 1, 1) == Outcome::REGISTERED);
  EcmpClient stranger = connected(service.server.port());
  stranger.set_publisher(synthetic_publisher_id(1));
  stranger.set_worker_boot(synthetic_boot_id(1));
  std::string error;
  MutationResult result;
  ECMP_REQUIRE(stranger.create_group(group_request(), result, error));
  ECMP_CHECK(result.outcome == Outcome::UNAUTHORIZED);
  ECMP_CHECK(!service.governor.snapshot(synthetic_group_id(1)).has_value());
  PathAuthorityChangeNotice notice;
  notice.path = synthetic_path_id(1000);
  notice.generation = PathAuthorityGeneration::from_value(2);
  ECMP_REQUIRE(stranger.notify_path_authority_change(notice, result, error));
  ECMP_CHECK(result.outcome == Outcome::UNAUTHORIZED);
  ECMP_REQUIRE(worker.create_group(group_request(), result, error));
  ECMP_CHECK(result.outcome == Outcome::CREATED);
}

ECMP_TEST(contract_network_refused_notice_does_not_reach_the_view) {
  Service service;
  ECMP_REQUIRE(service.started);
  PathAuthorityChangeNotice notice;
  notice.path = synthetic_path_id(1000);
  notice.generation = PathAuthorityGeneration::from_value(2);
  std::string error;
  MutationResult result;
  EcmpClient client = connected(service.server.port());
  client.set_publisher(synthetic_publisher_id(1));
  client.set_worker_boot(synthetic_boot_id(1));
  ECMP_REQUIRE(client.notify_path_authority_change(notice, result, error));
  ECMP_CHECK(result.outcome == Outcome::UNAUTHORIZED);
  // Registered, but without the right to publish upstream facts.
  ECMP_REQUIRE(enroll(client, 1, 1, 1) == Outcome::REGISTERED);
  ECMP_REQUIRE(client.notify_path_authority_change(notice, result, error));
  ECMP_CHECK(result.outcome == Outcome::UNAUTHORIZED);
  ECMP_CHECK_EQ(service.upstream.notices.load(), 0);
  ECMP_REQUIRE(enroll(client, 2, 2) == Outcome::REGISTERED);
  ECMP_REQUIRE(client.notify_path_authority_change(notice, result, error));
  ECMP_CHECK(result.accepted());
  ECMP_CHECK_EQ(service.upstream.notices.load(), 1);
}

// --- time bounds and stopping -----------------------------------------------

ECMP_TEST(contract_network_silent_worker_keeps_its_authority) {
  CoordinatorServerOptions options;
  options.receive_deadline_ms = 100;
  Service service(options);
  ECMP_REQUIRE(service.started);
  std::string error;
  std::optional<TcpConnection> worker = connect_loopback(service.server.port(), error);
  ECMP_REQUIRE(worker.has_value());
  const PublisherRegistration identity = registration_of(1, 1);
  Envelope answer;
  ECMP_REQUIRE(exchange(*worker, WireMessageId::REGISTER_PUBLISHER, identity,
                        encode_payload(identity), 1, answer));
  ECMP_REQUIRE(answer.message == WireMessageId::REGISTER_PUBLISHER_RESPONSE);
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  ECMP_CHECK(service.governor.is_publisher_live(identity.publisher, identity.worker_boot));
  ECMP_REQUIRE(exchange(*worker, WireMessageId::CREATE_GROUP, identity,
                        encode_payload(group_request()), 2, answer));
  ECMP_CHECK(answer.message == WireMessageId::CREATE_GROUP_RESPONSE);

  // Stopping in the middle of a frame is still cut off, with the reason.
  const std::vector<std::uint8_t> part{'E', 'C', 'M', 'P', 1, 0};
  ECMP_REQUIRE(worker->send_all(part, error));
  ECMP_REQUIRE(read_frame(*worker, GovernorLimits{}, 30000, answer, error) == WireDefect::NONE);
  ErrorBody body;
  ECMP_REQUIRE(decode_error_body(answer.payload, GovernorLimits{}, body));
  ECMP_CHECK(body.code == ConditionCode::PEER_TIMEOUT);
}

ECMP_TEST(contract_network_one_budget_covers_the_whole_frame) {
  std::string error;
  std::optional<TcpListener> listener = TcpListener::bind_loopback(0, error);
  ECMP_REQUIRE(listener.has_value());
  std::optional<TcpConnection> sender = connect_loopback(listener->port(), error);
  ECMP_REQUIRE(sender.has_value());
  std::optional<TcpConnection> receiver = listener->accept(error);
  ECMP_REQUIRE(receiver.has_value());
  Envelope greeting;
  greeting.message = WireMessageId::HELLO;
  const std::vector<std::uint8_t> frame = encode_frame(greeting, GovernorLimits{});
  std::thread writer([&sender, &frame]() {
    std::string ignored;
    const std::span<const std::uint8_t> bytes(frame);
    std::this_thread::sleep_for(std::chrono::milliseconds(1700));
    (void)sender->send_all(bytes.first(kWireHeaderBytes), ignored);
    std::this_thread::sleep_for(std::chrono::milliseconds(1700));
    (void)sender->send_all(bytes.subspan(kWireHeaderBytes), ignored);
  });
  Envelope received;
  const WireDefect defect = read_frame(*receiver, GovernorLimits{}, 2000, received, error);
  writer.join();
  ECMP_CHECK(defect == WireDefect::PEER_TIMEOUT);
}

ECMP_TEST(contract_network_stop_ends_silent_connections) {
  CoordinatorServerOptions options;
  options.receive_deadline_ms = 0;
  Service service(options);
  ECMP_REQUIRE(service.started);
  EcmpClient unregistered = connected(service.server.port());
  EcmpClient worker = connected(service.server.port());
  ECMP_REQUIRE(enroll(worker, 1, 1) == Outcome::REGISTERED);
  service.server.stop();
  ECMP_CHECK_EQ(service.server.active_sessions(), std::uint32_t{0});
}

// --- answers ----------------------------------------------------------------

ECMP_TEST(contract_network_late_answer_is_not_given_to_the_next_request) {
  std::string error;
  std::optional<TcpListener> listener = TcpListener::bind_loopback(0, error);
  ECMP_REQUIRE(listener.has_value());
  std::promise<void> given_up;
  std::promise<void> answered_late;
  std::promise<void> finished;
  std::thread slow([&]() {
    std::string ignored;
    std::optional<TcpConnection> connection = listener->accept(ignored);
    Envelope request;
    if (connection.has_value()) {
      (void)read_frame(*connection, GovernorLimits{}, 0, request, ignored);
    }
    given_up.get_future().wait();
    if (connection.has_value()) {
      MutationResult result;
      result.outcome = Outcome::MEMBER_DISABLED;
      Envelope answer;
      answer.message = WireMessageId::DISABLE_MEMBER_RESPONSE;
      answer.payload = encode_mutation_result(result);
      (void)write_frame(*connection, answer, GovernorLimits{}, ignored);
    }
    answered_late.set_value();
    finished.get_future().wait();
  });
  std::optional<EcmpClient> client =
      EcmpClient::connect("127.0.0.1", listener->port(), 100, error);
  MutationResult first;
  const bool first_answered =
      client.has_value() && client->set_member_enabled(disable_request(2000), first, error);
  given_up.set_value();
  answered_late.get_future().wait();
  MutationResult second;
  const bool second_answered =
      client.has_value() && client->set_member_enabled(disable_request(2001), second, error);
  finished.set_value();
  slow.join();
  ECMP_CHECK(client.has_value());
  ECMP_CHECK(!first_answered);
  ECMP_CHECK(!second_answered);
  ECMP_CHECK(!is_acceptance(second.outcome));
}

ECMP_TEST(contract_network_answers_keep_nothing_of_earlier_ones) {
  Service service;
  ECMP_REQUIRE(service.started);
  EcmpClient client = connected(service.server.port());
  ECMP_REQUIRE(enroll(client, 1, 1) == Outcome::REGISTERED);
  std::string error;
  MutationResult result;
  ECMP_REQUIRE(client.create_group(group_request(), result, error));
  ECMP_REQUIRE(result.outcome == Outcome::CREATED);
  ECMP_REQUIRE(result.group.has_value());
  RemoveMemberRequest unknown;
  unknown.group = synthetic_group_id(99);
  unknown.member = synthetic_member_id(2000);
  ECMP_REQUIRE(client.remove_member(unknown, result, error));
  ECMP_CHECK(result.outcome == Outcome::UNKNOWN_GROUP);
  ECMP_CHECK(!result.group.has_value());
  SnapshotResponseBody body;
  ECMP_REQUIRE(client.snapshot(synthetic_group_id(1), body, error));
  ECMP_REQUIRE(body.found);
  ECMP_REQUIRE(client.snapshot(synthetic_group_id(99), body, error));
  ECMP_CHECK(!body.found);
  ECMP_CHECK(body.snapshot.members.empty());
}

ECMP_TEST(contract_network_refused_commit_has_no_earlier_record) {
  Service service;
  ECMP_REQUIRE(service.started);
  std::string error;
  std::optional<TcpConnection> worker = connect_loopback(service.server.port(), error);
  ECMP_REQUIRE(worker.has_value());
  const PublisherRegistration identity = registration_of(1, 1);
  Envelope answer;
  ECMP_REQUIRE(exchange(*worker, WireMessageId::REGISTER_PUBLISHER, identity,
                        encode_payload(identity), 1, answer));
  ECMP_REQUIRE(exchange(*worker, WireMessageId::CREATE_GROUP, identity,
                        encode_payload(group_request()), 2, answer));
  RebalancePlanRequest plan;
  plan.group = synthetic_group_id(1);
  plan.target_members =
      synthetic_members(synthetic_ids(1), 3, PathAuthorityGeneration::from_value(1));
  ECMP_REQUIRE(exchange(*worker, WireMessageId::PLAN_REBALANCE, identity, encode_payload(plan), 3,
                        answer));
  MutationResult planned;
  ECMP_REQUIRE(decode_mutation_result(answer.payload, GovernorLimits{}, planned));
  ECMP_REQUIRE(planned.plan.has_value());
  RebalanceCommitRequest commit;
  commit.group = synthetic_group_id(1);
  commit.plan = *planned.plan;
  RebalanceResultBody body;
  ECMP_REQUIRE(exchange(*worker, WireMessageId::COMMIT_REBALANCE, identity, encode_payload(commit),
                        4, answer));
  ECMP_REQUIRE(decode_rebalance_result(answer.payload, GovernorLimits{}, body));
  ECMP_REQUIRE(is_acceptance(body.result.outcome));
  ECMP_CHECK(!body.record.moves.empty());
  RebalanceResultBody refused;
  ECMP_REQUIRE(exchange(*worker, WireMessageId::COMMIT_REBALANCE, identity, encode_payload(commit),
                        5, answer));
  ECMP_REQUIRE(decode_rebalance_result(answer.payload, GovernorLimits{}, refused));
  ECMP_CHECK(!is_acceptance(refused.result.outcome));
  ECMP_CHECK(refused.record.moves.empty());
}

ECMP_TEST(contract_network_oversized_answer_is_refused_and_the_session_goes_on) {
  CoordinatorServerOptions options;
  options.limits.max_frame_bytes = 4096;
  Service service(options);
  ECMP_REQUIRE(service.started);
  EcmpClient client = connected(service.server.port());
  ECMP_REQUIRE(enroll(client, 1, 1) == Outcome::REGISTERED);
  std::string error;
  for (std::uint64_t group = 1; group <= 30; ++group) {
    MutationResult result;
    ECMP_REQUIRE(client.create_group(group_request(group), result, error));
    ECMP_REQUIRE(result.outcome == Outcome::CREATED);
  }
  ListGroupsResponseBody groups;
  ECMP_CHECK(!client.list_groups(groups, error));
  ECMP_CHECK(contains(error, "FRAME_LIMIT"));
  ECMP_CHECK(contains(error, "4096"));
  HelloResponseBody hello;
  ECMP_CHECK(client.hello(hello, error));
  ECMP_CHECK(service.governor.is_publisher_live(synthetic_publisher_id(1), synthetic_boot_id(1)));
}

ECMP_TEST(contract_network_two_connections_name_their_attempts_apart) {
  Service service;
  ECMP_REQUIRE(service.started);
  EcmpClient first = connected(service.server.port());
  EcmpClient second = connected(service.server.port());
  ECMP_REQUIRE(enroll(first, 1, 1) == Outcome::REGISTERED);
  ECMP_REQUIRE(enroll(second, 1, 1) == Outcome::REGISTERED);
  std::string error;
  MutationResult result;
  ECMP_REQUIRE(first.create_group(group_request(1), result, error));
  ECMP_REQUIRE(result.outcome == Outcome::CREATED);
  ECMP_REQUIRE(second.create_group(group_request(2), result, error));
  ECMP_CHECK(result.outcome == Outcome::CREATED);
}

// --- connections ------------------------------------------------------------

ECMP_TEST(contract_network_refused_client_hears_the_reason_after_a_late_greeting) {
  CoordinatorServerOptions options;
  options.limits.max_sessions = 1;
  Service service(options);
  ECMP_REQUIRE(service.started);
  EcmpClient served = connected(service.server.port());
  std::string error;
  std::optional<TcpConnection> late = connect_loopback(service.server.port(), error);
  ECMP_REQUIRE(late.has_value());
  // Connections are taken in order: when this one has its refusal, the late one was
  // dealt with completely.
  std::optional<TcpConnection> next = connect_loopback(service.server.port(), error);
  ECMP_REQUIRE(next.has_value());
  Envelope answer;
  ECMP_REQUIRE(read_frame(*next, GovernorLimits{}, 30000, answer, error) == WireDefect::NONE);
  ECMP_REQUIRE(next->receive_exactly(std::span<std::uint8_t>(answer.payload).first(1), 30000,
                                     error) == ReceiveStatus::CLOSED);
  Envelope greeting;
  greeting.message = WireMessageId::HELLO;
  ECMP_REQUIRE(write_frame(*late, greeting, GovernorLimits{}, error));
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  Envelope refusal;
  ECMP_REQUIRE(read_frame(*late, GovernorLimits{}, 30000, refusal, error) == WireDefect::NONE);
  ErrorBody body;
  ECMP_REQUIRE(decode_error_body(refusal.payload, GovernorLimits{}, body));
  ECMP_CHECK(body.code == ConditionCode::SESSION_LIMIT);
}

ECMP_TEST(contract_network_only_loopback_hosts_are_accepted) {
  Service service;
  ECMP_REQUIRE(service.started);
  std::string error;
  // Reserved for documentation: it must not quietly become the local coordinator.
  ECMP_CHECK(!EcmpClient::connect("192.0.2.1", service.server.port(), 5000, error).has_value());
  CoordinatorServerOptions options;
  options.host = "192.0.2.1";
  Service elsewhere(options);
  ECMP_CHECK(!elsewhere.started);
}

// --- child processes --------------------------------------------------------

ECMP_TEST(contract_network_child_arguments_arrive_unchanged) {
  const Scratch scratch("quoting");
  const std::filesystem::path directory = scratch.directory / std::u8string(u8"\u00fc \u00e4");
  std::filesystem::create_directories(directory);
  const std::filesystem::path store = directory / "governor.store";
  const std::u8string text = store.u8string();
  LocalProcess child = start_child(ECMP_COORDINATOR_EXECUTABLE,
                                   {"--store", std::string(text.begin(), text.end())});
  std::string line;
  ECMP_REQUIRE(child.read_line(line));
  ECMP_CHECK(contains(line, "ECMP_COORDINATOR_READY"));
  ECMP_CHECK(std::filesystem::exists(store));
  ECMP_CHECK(child.terminate());
}

ECMP_TEST(contract_network_child_inherits_only_its_own_streams) {
  const Scratch scratch("inheritance");
  SECURITY_ATTRIBUTES attributes{};
  attributes.nLength = sizeof(attributes);
  attributes.bInheritHandle = TRUE;
  HANDLE reading = nullptr;
  HANDLE writing = nullptr;
  ECMP_REQUIRE(::CreatePipe(&reading, &writing, &attributes, 0) != FALSE);
  LocalProcess child = start_child(
      ECMP_COORDINATOR_EXECUTABLE, {"--store", (scratch.directory / "governor.store").string()});
  std::string line;
  ECMP_CHECK(child.read_line(line));
  (void)::CloseHandle(writing);
  // Nobody can write any more, unless the child holds the pipe as well.
  DWORD available = 0;
  const bool open = ::PeekNamedPipe(reading, nullptr, 0, nullptr, &available, nullptr) != FALSE;
  (void)::CloseHandle(reading);
  ECMP_CHECK(!open);
  ECMP_CHECK(child.terminate());
}

ECMP_TEST(contract_network_replaced_child_is_ended) {
  const Scratch scratch("replaced");
  LocalProcess child = start_child(
      ECMP_COORDINATOR_EXECUTABLE, {"--store", (scratch.directory / "governor.store").string()});
  std::string line;
  ECMP_REQUIRE(child.read_line(line));
  const HANDLE watched = ::OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(child.pid()));
  ECMP_REQUIRE(watched != nullptr);
  child = LocalProcess();
  const bool ended = ::WaitForSingleObject(watched, 0) == WAIT_OBJECT_0;
  (void)::CloseHandle(watched);
  ECMP_CHECK(ended);
}

ECMP_TEST(contract_network_waiting_takes_in_a_long_output) {
  LocalProcess child =
      start_child("cmd.exe", {"/d", "/c", "for /l %i in (1,1,2000) do @echo line %i"});
  ECMP_CHECK_EQ(child.wait_for_exit(), 0);
  const std::string output = child.read_until_exit();
  ECMP_CHECK_EQ(std::count(output.begin(), output.end(), '\n'), std::ptrdiff_t{2000});
  ECMP_CHECK(contains(output, "line 2000\n"));
}

// --- service programs -------------------------------------------------------

ECMP_TEST(contract_network_coordinator_refuses_malformed_arguments) {
  const Scratch scratch("arguments");
  const std::string store = (scratch.directory / "governor.store").string();
  const std::vector<std::vector<std::string>> malformed{
      {"--port", "1x"}, {"--port", "70000"},       {"--port", "-1"},   {"--port"},
      {"--port", ""},   {"--max-requests", "5x"},  {"--no-autosav"},   {"--authority-view"},
      {"unexpected"},   {"--port", "0", "--port", "0"}};
  for (const std::vector<std::string>& extra : malformed) {
    std::vector<std::string> arguments{"--store", store};
    arguments.insert(arguments.end(), extra.begin(), extra.end());
    LocalProcess child = start_child(ECMP_COORDINATOR_EXECUTABLE, arguments);
    std::string line;
    ECMP_CHECK(child.read_line(line));
    if (contains(line, "ECMP_COORDINATOR_READY")) {
      ::ecmp::test::report_failure(__FILE__, __LINE__, "started with " + extra.front());
      (void)child.terminate();
      continue;
    }
    ECMP_CHECK_EQ(child.wait_for_exit(), 2);
  }
  ECMP_CHECK(!std::filesystem::exists(store));
}

ECMP_TEST(contract_network_failed_start_leaves_the_epoch_alone) {
  const Scratch scratch("epoch");
  const std::filesystem::path store = scratch.directory / "governor.store";
  {
    const EcmpGovernor governor(GovernorLimits{}, CoordinatorEpoch::from_value(5));
    ECMP_REQUIRE(governor.save(store).ok);
  }
  std::string error;
  std::optional<TcpListener> taken = TcpListener::bind_loopback(0, error);
  ECMP_REQUIRE(taken.has_value());
  const Finished finished =
      run_child(ECMP_COORDINATOR_EXECUTABLE,
                {"--store", store.string(), "--port", std::to_string(taken->port())});
  ECMP_CHECK(contains(finished.output, "bind_failed"));
  ECMP_CHECK_EQ(finished.code, 1);
  EcmpGovernor reader;
  const LoadReport loaded = reader.load(store);
  ECMP_CHECK(loaded.ok);
  ECMP_CHECK_EQ(loaded.stored_epoch.value(), std::uint64_t{5});
}

ECMP_TEST(contract_network_unreadable_store_is_not_taken_for_missing) {
  const Scratch scratch("unreadable");
  // A file that is marked for deletion while somebody still has it open is there,
  // but nobody can examine it.
  const std::filesystem::path store = scratch.directory / "governor.store";
  const HANDLE holder = ::CreateFileW(store.c_str(), GENERIC_WRITE | DELETE,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
  ECMP_REQUIRE(holder != INVALID_HANDLE_VALUE);
  FILE_DISPOSITION_INFO marked{TRUE};
  const BOOL pending =
      ::SetFileInformationByHandle(holder, FileDispositionInfo, &marked, sizeof(marked));
  std::error_code problem;
  const bool seen = std::filesystem::exists(store, problem);
  const Finished finished = run_child(ECMP_COORDINATOR_EXECUTABLE, {"--store", store.string()});
  ::CloseHandle(holder);
  ECMP_REQUIRE(pending != 0 && !seen && problem);
  ECMP_CHECK(contains(finished.output, "store_unreadable"));
  ECMP_CHECK_EQ(finished.code, 1);
}

ECMP_TEST(contract_network_worker_reports_failures) {
  Service service;
  ECMP_REQUIRE(service.started);
  const std::string port = std::to_string(service.server.port());
  const auto run = [&port](std::vector<std::string> arguments) {
    arguments.insert(arguments.begin(), {"--port", port});
    return run_child(ECMP_WORKER_EXECUTABLE, std::move(arguments)).code;
  };
  ECMP_CHECK_EQ(run({"--scenario", "create", "--boot-seed", "1"}), 0);
  // The group exists already: a refused mutation is no success.
  ECMP_CHECK_EQ(run({"--scenario", "create", "--boot-seed", "2"}), 3);
  ECMP_REQUIRE(eventually([&service]() { return service.server.active_sessions() == 0; }));
  // This boot ended above and is fenced.
  ECMP_CHECK_EQ(run({"--scenario", "register", "--boot-seed", "1"}), 3);
  ECMP_CHECK_EQ(run({"--scenario", "stale-register", "--boot-seed", "1"}), 0);
  ECMP_CHECK_EQ(run({"--scenario", "no-such-scenario", "--boot-seed", "3"}), 2);
  ECMP_CHECK_EQ(run({"--scenario", "create", "--boot-seed", "4", "--buckets", "0"}), 2);
  ECMP_CHECK_EQ(run({"--scenario", "create", "--boot-seed", "5", "--paths", "4x"}), 2);
}

ECMP_TEST(contract_network_replay_scenario_replays) {
  Service service;
  ECMP_REQUIRE(service.started);
  const Finished finished =
      run_child(ECMP_WORKER_EXECUTABLE,
                {"--port", std::to_string(service.server.port()), "--scenario", "replay"});
  ECMP_CHECK(contains(finished.output, "step=1 outcome=CREATED"));
  ECMP_CHECK(contains(finished.output, "step=2 outcome=IDEMPOTENT"));
  ECMP_CHECK(contains(finished.output, "step=3 outcome=IDEMPOTENT"));
  ECMP_CHECK_EQ(finished.code, 0);
}
