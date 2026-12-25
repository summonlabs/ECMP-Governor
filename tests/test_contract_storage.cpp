#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "ecmp/client.hpp"
#include "ecmp/ecmp.hpp"
#include "ecmp/server.hpp"
#include "test_framework.hpp"

#if defined(_WIN32)
#if !defined(WIN32_LEAN_AND_MEAN)
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
// After the ecmp headers: <windows.h> defines ERROR, which is also a WireMessageId.
#include <windows.h>
// After <windows.h>.
#include <psapi.h>
#endif

namespace {

using namespace ecmp;
using Bytes = std::vector<std::uint8_t>;

constexpr std::uint32_t kBuckets = 13;

class PathView final : public IPathAuthorityView {
 public:
  [[nodiscard]] std::optional<PathAuthorityObservation> observe(const PathId&) const override {
    PathAuthorityObservation observation;
    observation.generation = PathAuthorityGeneration::from_value(1);
    observation.authorized = true;
    return observation;
  }
};

// A directory of its own for every case, removed at the end of the case.
class Directory {
 public:
  explicit Directory(const std::string& name)
      : path_(std::filesystem::temp_directory_path() / "ecmp-governor-contract-storage" / name) {
    std::error_code error;
    std::filesystem::remove_all(path_, error);
    std::filesystem::create_directories(path_, error);
  }
  ~Directory() {
    std::error_code error;
    std::filesystem::remove_all(path_, error);
  }
  Directory(const Directory&) = delete;
  Directory& operator=(const Directory&) = delete;

  [[nodiscard]] const std::filesystem::path& path() const { return path_; }
  [[nodiscard]] std::filesystem::path store() const { return path_ / "governor.store"; }

 private:
  std::filesystem::path path_;
};

PublisherRegistration registration_for(const AuthorityScope& scope) {
  PublisherRegistration registration;
  registration.publisher = synthetic_publisher_id(1);
  registration.worker_boot = synthetic_boot_id(1);
  registration.scope = scope;
  registration.capabilities = 3;
  registration.provenance = synthetic_ids(1).provenance;
  return registration;
}

MemberSpec member(std::uint64_t index) {
  return synthetic_member_spec(synthetic_ids(1), 2000 + index, 1000 + index,
                               PathAuthorityGeneration::from_value(1));
}

struct Rig {
  PathView view;
  GovernorLimits limits;
  EcmpGovernor governor;
  AuthorityScope scope;
  std::uint64_t attempts = 0;

  explicit Rig(const GovernorLimits& bounds = GovernorLimits{},
               const AuthorityScope& granted = AuthorityScope::for_fabric(synthetic_ids(1).fabric))
      : limits(bounds),
        governor(bounds, CoordinatorEpoch::from_value(1), &view),
        scope(granted) {}

  void register_publisher() {
    ConditionList conditions(limits.max_explanation_entries);
    ECMP_REQUIRE(governor.register_publisher(governor.epoch(), registration_for(scope),
                                             conditions) == Outcome::REGISTERED);
  }

  [[nodiscard]] AuthorityContext authority() {
    return synthetic_authority(governor.epoch(), synthetic_publisher_id(1), synthetic_boot_id(1),
                               scope, ++attempts);
  }

  // Group `seed`: its own destination inside the fabric of seed 1.
  [[nodiscard]] CreateGroupRequest create_request(std::uint64_t seed, std::uint32_t members) {
    const SyntheticIds ids = synthetic_ids(1);
    CreateGroupRequest request;
    request.authority = authority();
    request.group = synthetic_group_id(seed);
    request.key = synthetic_group_key(ids);
    request.key.destination = synthetic_ids(seed).destination;
    request.cost_semantics = synthetic_cost_semantics(ids, 1);
    request.hash_domain = ids.hash_domain;
    request.provenance = ids.provenance;
    request.bucket_count = *BucketCount::make(kBuckets);
    request.min_active_members = 1;
    request.members = synthetic_members(ids, members, PathAuthorityGeneration::from_value(1));
    return request;
  }

  void create(std::uint64_t seed, std::uint32_t members) {
    ECMP_REQUIRE(governor.create_group(create_request(seed, members)).outcome ==
                 Outcome::CREATED);
  }
};

Bytes saved_payload(const EcmpGovernor& governor, const std::filesystem::path& path) {
  ECMP_REQUIRE(governor.save(path).ok);
  Bytes image;
  std::string error;
  ECMP_REQUIRE(read_store_file(path, image, error) == StoreDefect::NONE);
  StoreFileInfo info;
  Bytes payload;
  ECMP_REQUIRE(decode_store_file(image, governor.limits(), info, payload) == StoreDefect::NONE);
  return payload;
}

// Loads a payload under a valid envelope, so that only its content can be refused.
LoadReport load_payload(const Bytes& payload, const std::filesystem::path& path) {
  std::string error;
  ECMP_REQUIRE(write_store_file_atomic(path, encode_store_file(1, payload), error) ==
               StoreDefect::NONE);
  Rig rig;
  return rig.governor.load(path);
}

template <class Request>
void check_expected_round_trip(Request request) {
  const GovernorLimits limits;
  Request plain;
  ECMP_REQUIRE(decode_payload(encode_payload(request), limits, plain));
  ECMP_CHECK(!plain.authority.expected_membership.has_value());

  request.authority.expected_membership = MembershipGeneration::from_value(7);
  request.authority.expected_authority = AuthorityGeneration::from_value(9);
  const Bytes bytes = encode_payload(request);
  Request decoded;
  ECMP_REQUIRE(decode_payload(bytes, limits, decoded));
  ECMP_CHECK(decoded.authority.expected_membership == request.authority.expected_membership);
  ECMP_CHECK(!decoded.authority.expected_assignment.has_value());
  ECMP_CHECK(decoded.authority.expected_authority == request.authority.expected_authority);

  Bytes trailing = bytes;
  trailing.push_back(0);
  ECMP_CHECK(!decode_payload(trailing, limits, decoded));
  const Bytes cut(bytes.begin(), bytes.end() - 1);
  ECMP_CHECK(!decode_payload(cut, limits, decoded));
}

}  // namespace

ECMP_TEST(contract_storage_store_with_a_pending_plan_loads) {
  const Directory directory("pending-plan");
  Rig rig;
  rig.register_publisher();
  rig.create(1, 3);
  RebalancePlanRequest plan;
  plan.authority = rig.authority();
  plan.group = synthetic_group_id(1);
  plan.target_members = {member(0), member(1), member(2), member(3)};
  ECMP_REQUIRE(rig.governor.plan_rebalance(plan).outcome == Outcome::REBALANCE_PLANNED);
  ECMP_REQUIRE(rig.governor.save(directory.store()).ok);

  Rig recovered;
  const LoadReport report = recovered.governor.load(directory.store());
  ECMP_CHECK_EQ(report.detail, std::string("recovered conservatively"));
  ECMP_REQUIRE(report.ok);
  const std::optional<GroupSnapshot> before = rig.governor.snapshot(synthetic_group_id(1));
  const std::optional<GroupSnapshot> after = recovered.governor.snapshot(synthetic_group_id(1));
  ECMP_REQUIRE(before.has_value() && after.has_value());
  ECMP_CHECK(!after->pending_plan.has_value());
  ECMP_CHECK_EQ(after->declared_member_count(), std::uint32_t{3});
  ECMP_CHECK(after->assignment_digest == before->assignment_digest);
}

ECMP_TEST(contract_storage_store_of_a_larger_memory_loads) {
  const Directory directory("larger-memory");
  Rig rig;
  rig.register_publisher();
  rig.create(1, 3);
  for (int round = 0; round < 6; ++round) {
    SetMemberEnabledRequest request;
    request.authority = rig.authority();
    request.group = synthetic_group_id(1);
    request.member = member(0).member;
    request.enabled = round % 2 == 1;
    ECMP_REQUIRE(is_acceptance(rig.governor.set_member_enabled(request).outcome));
  }
  ECMP_REQUIRE(rig.governor.save(directory.store()).ok);

  GovernorLimits smaller;
  smaller.max_history = 3;
  smaller.max_attempts_remembered = 2;
  Rig recovered(smaller);
  const LoadReport report = recovered.governor.load(directory.store());
  ECMP_CHECK_EQ(report.detail, std::string("recovered conservatively"));
  ECMP_REQUIRE(report.ok);
  // The newest entries stay: the last two changes and the recovery itself.
  const std::vector<HistoryEntry> all = rig.governor.history(synthetic_group_id(1));
  const std::vector<HistoryEntry> kept = recovered.governor.history(synthetic_group_id(1));
  ECMP_REQUIRE(all.size() == 7 && kept.size() == 3);
  ECMP_CHECK(kept[0].assignment_generation == all[5].assignment_generation);
  ECMP_CHECK(kept[1].assignment_generation == all[6].assignment_generation);
  ECMP_CHECK(kept[2].reason == ChangeReason::RECOVERY);
}

ECMP_TEST(contract_storage_missing_buckets_are_refused) {
  const Directory directory("missing-buckets");
  Rig rig;
  rig.register_publisher();
  rig.create(1, 3);
  Bytes payload = saved_payload(rig.governor, directory.store());
  // The assignment: bucket count, entry count, then (bucket, owner) from bucket 0.
  const Bytes head{kBuckets, 0, 0, 0, kBuckets, 0, 0, 0, 0, 0, 0, 0};
  const auto found = std::search(payload.begin(), payload.end(), head.begin(), head.end());
  ECMP_REQUIRE(found != payload.end());
  ECMP_REQUIRE(load_payload(payload, directory.store()).ok);
  // The same assignment without its last three buckets.
  constexpr std::uint8_t kLeft = kBuckets - 3;
  found[0] = kLeft;
  found[4] = kLeft;
  payload.erase(found + 8 + std::ptrdiff_t{kLeft} * 20, found + 8 + std::ptrdiff_t{kBuckets} * 20);
  const LoadReport report = load_payload(payload, directory.store());
  ECMP_CHECK(!report.ok);
  ECMP_CHECK(report.outcome == Outcome::STORE_ERROR);
}

ECMP_TEST(contract_storage_impossible_generations_are_refused) {
  const Directory directory("generations");
  Rig rig;
  rig.register_publisher();
  rig.create(1, 3);
  const Bytes payload = saved_payload(rig.governor, directory.store());
  // version, count, group id, key, source, lifecycle, currentness, generations.
  constexpr std::size_t kGenerations = 4 + 4 + 16 + 64 + 1 + 1 + 4;
  for (std::size_t index = 0; index < 3; ++index) {
    Bytes forged = payload;
    ECMP_REQUIRE(forged[kGenerations + index * 8] == 1);
    forged[kGenerations + index * 8] = 0;
    const LoadReport report = load_payload(forged, directory.store());
    ECMP_CHECK(!report.ok);
    ECMP_CHECK_EQ(report.detail, std::string("STRUCTURE:impossible generation"));
  }
}

ECMP_TEST(contract_storage_two_groups_with_one_key_are_refused) {
  const Directory directory("one-key");
  Rig rig;
  rig.register_publisher();
  rig.create(1, 3);
  rig.create(2, 3);
  Bytes payload = saved_payload(rig.governor, directory.store());
  const auto key_of = [&payload](std::uint64_t seed) {
    const auto id = synthetic_group_id(seed).bytes();
    return std::search(payload.begin(), payload.end(), id.begin(), id.end()) + 16;
  };
  std::copy_n(key_of(1), 64, key_of(2));
  ECMP_CHECK(!load_payload(payload, directory.store()).ok);
}

ECMP_TEST(contract_storage_path_outside_the_code_page_is_saved) {
  const Directory directory("code-page");
  Rig rig;
  rig.register_publisher();
  rig.create(1, 3);
  const std::filesystem::path path =
      directory.path() / std::filesystem::path(u"\u5b58\u5132-\u0436\u05d0") / "governor.store";
  const SaveReport saved = rig.governor.save(path);
  ECMP_CHECK(saved.ok);
  Rig recovered;
  ECMP_CHECK(recovered.governor.load(path).ok);
}

#if defined(_WIN32)
ECMP_TEST(contract_storage_save_waits_for_a_reader) {
  const Directory directory("busy-save");
  Rig rig;
  rig.register_publisher();
  rig.create(1, 3);
  ECMP_REQUIRE(rig.governor.save(directory.store()).ok);
  rig.create(2, 3);

  // A reader as every ordinary program opens the file: it does not share deletion.
  const HANDLE reader =
      CreateFileW(directory.store().c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  ECMP_REQUIRE(reader != INVALID_HANDLE_VALUE);
  std::atomic<bool> returned{false};
  // Holds the file until the save has written its new image and tried to use it.
  std::thread holder([&directory, &returned, reader]() {
    const auto image_written = [&directory]() {
      std::error_code error;
      for (const auto& entry : std::filesystem::directory_iterator(directory.path(), error)) {
        if (entry.path() != directory.store()) {
          return true;
        }
      }
      return false;
    };
    while (!returned && !image_written()) {
      std::this_thread::yield();
    }
    if (!returned) {
      std::this_thread::sleep_for(std::chrono::milliseconds(300));
    }
    CloseHandle(reader);
  });
  const SaveReport saved = rig.governor.save(directory.store());
  returned = true;
  holder.join();
  ECMP_CHECK(saved.ok);
  Rig recovered;
  ECMP_CHECK_EQ(recovered.governor.load(directory.store()).groups_loaded, std::uint32_t{2});
}

ECMP_TEST(contract_storage_load_waits_for_a_locked_file) {
  const Directory directory("busy-load");
  Rig rig;
  rig.register_publisher();
  rig.create(1, 3);
  ECMP_REQUIRE(rig.governor.save(directory.store()).ok);
  const HANDLE scanner = CreateFileW(directory.store().c_str(), GENERIC_READ, 0, nullptr,
                                     OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  ECMP_REQUIRE(scanner != INVALID_HANDLE_VALUE);
  std::thread holder([scanner]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CloseHandle(scanner);
  });
  Rig recovered;
  const LoadReport report = recovered.governor.load(directory.store());
  holder.join();
  ECMP_CHECK(report.ok);
  ECMP_CHECK_EQ(report.groups_loaded, std::uint32_t{1});
}

ECMP_TEST(contract_storage_oversized_file_is_not_held_in_memory) {
  const Directory directory("oversized");
  Rig rig;
  rig.register_publisher();
  rig.create(1, 3);
  ECMP_REQUIRE(rig.governor.save(directory.store()).ok);
  constexpr std::uintmax_t kFileBytes = 200u << 20;
  std::filesystem::resize_file(directory.store(), kFileBytes);

  PROCESS_MEMORY_COUNTERS before{};
  PROCESS_MEMORY_COUNTERS after{};
  ECMP_REQUIRE(K32GetProcessMemoryInfo(GetCurrentProcess(), &before, sizeof(before)) != 0);
  Rig recovered;
  const LoadReport report = recovered.governor.load(directory.store());
  ECMP_REQUIRE(K32GetProcessMemoryInfo(GetCurrentProcess(), &after, sizeof(after)) != 0);
  ECMP_CHECK(!report.ok);
  ECMP_CHECK_EQ(report.detail, std::string("TRAILING_BYTES"));
  ECMP_CHECK(after.PeakPagefileUsage < before.PeakPagefileUsage + kFileBytes / 2);
}
#endif

ECMP_TEST(contract_storage_scope_refusals_can_be_decoded) {
  const SyntheticIds ids = synthetic_ids(1);
  const std::vector<AuthorityScope> scopes{
      AuthorityScope::for_destination(synthetic_ids(5).destination, ids.routing_namespace,
                                      ids.fabric),
      AuthorityScope::for_routing_namespace(synthetic_ids(5).routing_namespace, ids.fabric)};
  for (const AuthorityScope& scope : scopes) {
    Rig rig(GovernorLimits{}, scope);
    rig.register_publisher();
    const MutationResult refused = rig.governor.create_group(rig.create_request(1, 3));
    ECMP_REQUIRE(refused.outcome == Outcome::UNAUTHORIZED);
    MutationResult decoded;
    ECMP_REQUIRE(decode_mutation_result(encode_mutation_result(refused), rig.limits, decoded));
    ECMP_CHECK(decoded.outcome == Outcome::UNAUTHORIZED);
    ECMP_REQUIRE(decoded.conditions.entries().size() == 1);
    ECMP_CHECK(decoded.conditions.entries()[0].code == ConditionCode::SCOPE_DENIED);
    ECMP_CHECK_EQ(decoded.conditions.entries()[0].subject, scope.render());
  }
}

ECMP_TEST(contract_storage_long_texts_can_be_decoded) {
  const GovernorLimits limits;
  ErrorBody error;
  error.code = ConditionCode::STORE_IO;
  error.outcome = Outcome::STORE_ERROR;
  error.detail = std::string(300, 'e');
  ErrorBody decoded_error;
  ECMP_REQUIRE(decode_error_body(encode_error_body(error), limits, decoded_error));
  ECMP_CHECK(decoded_error.code == ConditionCode::STORE_IO);
  ECMP_CHECK_EQ(decoded_error.detail, std::string(256, 'e'));

  MutationResult result;
  result.outcome = Outcome::STORE_ERROR;
  result.detail = std::string(300, 'd');
  result.conditions.add(make_condition(ConditionCode::STORE_IO, std::string(300, 's'), 1, 2));
  MutationResult decoded_result;
  ECMP_REQUIRE(decode_mutation_result(encode_mutation_result(result), limits, decoded_result));
  ECMP_CHECK(decoded_result.outcome == Outcome::STORE_ERROR);
  ECMP_REQUIRE(decoded_result.conditions.entries().size() == 1);
  ECMP_CHECK(decoded_result.conditions.entries()[0].code == ConditionCode::STORE_IO);

  // An explanation of more lines than the text bound keeps whole lines and says so.
  ExplainResponseBody explanation;
  explanation.found = true;
  while (explanation.text.size() < 70000) {
    explanation.text += "MEMBER_NOT_ACTIVE subject=line observed=1 expected=2\n";
  }
  ExplainResponseBody decoded_explanation;
  ECMP_REQUIRE(
      decode_explain_response(encode_explain_response(explanation), limits, decoded_explanation));
  ECMP_CHECK(decoded_explanation.found);
  const std::string marker = "\nEXPLANATION_LIMIT truncated=true\n";
  ECMP_REQUIRE(decoded_explanation.text.size() > 60000);
  ECMP_CHECK(decoded_explanation.text.ends_with(marker));
  const std::size_t kept = decoded_explanation.text.size() - marker.size() + 1;
  ECMP_CHECK(explanation.text.compare(0, kept, decoded_explanation.text, 0, kept) == 0);
}

ECMP_TEST(contract_storage_truncated_conditions_stay_marked) {
  const GovernorLimits limits;
  MutationResult result;
  result.outcome = Outcome::NO_CHANGE;
  result.conditions = ConditionList(2);
  for (std::uint64_t index = 0; index < 3; ++index) {
    result.conditions.add(make_condition(ConditionCode::SCOPE_DENIED, "group", index));
  }
  ECMP_REQUIRE(result.conditions.truncated());
  MutationResult decoded;
  ECMP_REQUIRE(decode_mutation_result(encode_mutation_result(result), limits, decoded));
  ECMP_CHECK(decoded.conditions.truncated());
  ECMP_CHECK_EQ(decoded.conditions.entries().size(), std::size_t{2});

  result.conditions = ConditionList(2);
  result.conditions.add(make_condition(ConditionCode::SCOPE_DENIED, "group"));
  ECMP_REQUIRE(decode_mutation_result(encode_mutation_result(result), limits, decoded));
  ECMP_CHECK(!decoded.conditions.truncated());
}

ECMP_TEST(contract_storage_answers_do_not_mix) {
  const GovernorLimits limits;
  Rig rig;
  rig.register_publisher();
  rig.create(1, 3);
  RebalancePlanRequest plan;
  plan.authority = rig.authority();
  plan.group = synthetic_group_id(1);
  plan.target_members = {member(0), member(1), member(2), member(3)};
  const MutationResult planned = rig.governor.plan_rebalance(plan);
  ECMP_REQUIRE(planned.outcome == Outcome::REBALANCE_PLANNED);
  const std::optional<GroupSnapshot> pending = rig.governor.snapshot(plan.group);
  ECMP_REQUIRE(pending.has_value() && pending->pending_plan.has_value());
  RebalanceAbortRequest abort;
  abort.authority = rig.authority();
  abort.group = plan.group;
  abort.plan = *planned.plan;
  ECMP_REQUIRE(rig.governor.abort_rebalance(abort).outcome == Outcome::REBALANCE_ABORTED);
  RemoveMemberRequest unknown;
  unknown.authority = rig.authority();
  unknown.group = synthetic_group_id(9);
  unknown.member = member(0).member;
  const MutationResult refused = rig.governor.remove_member(unknown);
  ECMP_REQUIRE(refused.outcome == Outcome::UNKNOWN_GROUP);

  // One object for several answers, as a client loop uses it.
  MutationResult answer;
  ECMP_REQUIRE(decode_mutation_result(encode_mutation_result(planned), limits, answer));
  ECMP_REQUIRE(answer.group.has_value() && answer.plan.has_value());
  ECMP_REQUIRE(decode_mutation_result(encode_mutation_result(refused), limits, answer));
  ECMP_CHECK(answer.outcome == Outcome::UNKNOWN_GROUP);
  ECMP_CHECK(!answer.group.has_value());
  ECMP_CHECK(!answer.plan.has_value());

  SnapshotResponseBody body;
  body.found = true;
  body.snapshot = *pending;
  SnapshotResponseBody received;
  ECMP_REQUIRE(decode_snapshot_response(encode_snapshot_response(body), limits, received));
  ECMP_REQUIRE(received.snapshot.pending_plan.has_value());
  body.snapshot = *rig.governor.snapshot(plan.group);
  ECMP_REQUIRE(decode_snapshot_response(encode_snapshot_response(body), limits, received));
  ECMP_CHECK(!received.snapshot.pending_plan.has_value());
}

ECMP_TEST(contract_storage_undefined_header_and_cause_bits_are_refused) {
  const GovernorLimits limits;
  Envelope envelope;
  envelope.message = WireMessageId::LIST_GROUPS;
  envelope.publisher = synthetic_publisher_id(1);
  Bytes frame = encode_frame(envelope, limits);
  Envelope decoded;
  ECMP_REQUIRE(decode_frame(frame, limits, decoded) == WireDefect::NONE);
  // Magic, version and message, then the word that must be zero; the tag is right.
  frame[8] = 1;
  frame.resize(kWireHeaderBytes);
  const Digest tag = domain_digest("ecmp.wire.v1", frame);
  frame.insert(frame.end(), tag.bytes().begin(), tag.bytes().end());
  ECMP_CHECK(decode_frame(frame, limits, decoded) == WireDefect::RESERVED_NOT_ZERO);

  Rig rig;
  rig.register_publisher();
  rig.create(1, 3);
  GroupQueryResponseBody body;
  body.found = true;
  body.summary = summarize(*rig.governor.snapshot(synthetic_group_id(1)));
  GroupQueryResponseBody received;
  body.summary.currentness = Currentness::from_bits((1u << kCurrentnessCauseCount) - 1u);
  ECMP_CHECK(decode_group_query_response(encode_group_query_response(body), limits, received));
  body.summary.currentness = Currentness::from_bits(1u << kCurrentnessCauseCount);
  ECMP_CHECK(!decode_group_query_response(encode_group_query_response(body), limits, received));
}

ECMP_TEST(contract_storage_expected_generations_are_encoded) {
  AddMemberRequest add;
  add.group = synthetic_group_id(1);
  add.member = member(4);
  check_expected_round_trip(add);
  RemoveMemberRequest remove;
  remove.group = add.group;
  remove.member = add.member.member;
  check_expected_round_trip(remove);
  SetMemberEnabledRequest enable;
  enable.group = add.group;
  enable.member = add.member.member;
  check_expected_round_trip(enable);
  MembershipSetRequest set;
  set.group = add.group;
  set.members = {member(1), member(2)};
  check_expected_round_trip(set);
  RevalidateGroupRequest revalidate;
  revalidate.group = add.group;
  check_expected_round_trip(revalidate);
  RebalancePlanRequest plan;
  plan.group = add.group;
  plan.target_members = set.members;
  check_expected_round_trip(plan);
  RebalanceCommitRequest commit;
  commit.group = add.group;
  check_expected_round_trip(commit);
  RebalanceAbortRequest abort;
  abort.group = add.group;
  check_expected_round_trip(abort);
  GroupAdminRequest admin;
  admin.group = add.group;
  check_expected_round_trip(admin);
}

ECMP_TEST(contract_storage_expected_generations_reach_the_coordinator) {
  Rig rig;
  CoordinatorServerOptions options;
  options.autosave = false;
  CoordinatorServer server(rig.governor, options);
  std::string error;
  const bool started = server.start(error);
  ECMP_REQUIRE(started);
  std::thread accept_thread([&server]() { server.serve(); });

  MutationResult created;
  MutationResult stale;
  MutationResult current;
  const bool answered = [&]() {
    std::optional<EcmpClient> client =
        EcmpClient::connect("127.0.0.1", server.port(), 5000, error);
    if (!client.has_value()) {
      return false;
    }
    const PublisherRegistration registration = registration_for(rig.scope);
    client->set_publisher(registration.publisher);
    client->set_worker_boot(registration.worker_boot);
    HelloResponseBody hello;
    RegisterPublisherResponseBody registered;
    if (!client->hello(hello, error) ||
        !client->register_publisher(registration, registered, error) ||
        registered.outcome != Outcome::REGISTERED ||
        !client->create_group(rig.create_request(1, 3), created, error)) {
      return false;
    }
    AddMemberRequest request;
    request.group = synthetic_group_id(1);
    request.member = member(3);
    request.authority.expected_membership = MembershipGeneration::from_value(7);
    if (!client->add_member(request, stale, error)) {
      return false;
    }
    request.authority.expected_membership = MembershipGeneration::from_value(1);
    return client->add_member(request, current, error);
  }();
  server.stop();
  accept_thread.join();
  ECMP_CHECK_EQ(error, std::string());
  ECMP_REQUIRE(answered);
  ECMP_CHECK(created.outcome == Outcome::CREATED);
  ECMP_CHECK(stale.outcome == Outcome::STALE_GROUP_GENERATION);
  ECMP_CHECK(current.outcome == Outcome::MEMBER_ADDED);
}
