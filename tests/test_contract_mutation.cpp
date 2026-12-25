// Mutation contract: atomic refusals, attempt identity, scope, cost and multipath
// proofs, plan commits, group ends and the durable bucket map.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "ecmp/ecmp.hpp"
#include "ecmp/persistence.hpp"
#include "test_framework.hpp"

namespace {

using namespace ecmp;

class PathView final : public IPathAuthorityView {
 public:
  std::map<PathId, PathAuthorityObservation> paths;

  [[nodiscard]] std::optional<PathAuthorityObservation> observe(const PathId& path) const override {
    const auto it = paths.find(path);
    return it == paths.end() ? std::nullopt
                             : std::optional<PathAuthorityObservation>(it->second);
  }
  void set(std::uint64_t path_seed, std::uint64_t generation, bool authorized) {
    PathAuthorityObservation observation;
    observation.generation = PathAuthorityGeneration::from_value(generation);
    observation.authorized = authorized;
    paths[synthetic_path_id(path_seed)] = observation;
  }
};

class SetView final : public IMultipathSetView {
 public:
  std::map<MultipathSetId, MultipathSetGeneration> generations;
  std::map<MultipathSetId, std::set<PathId>> members;

  [[nodiscard]] std::optional<MultipathSetGeneration> generation(
      const MultipathSetId& set) const override {
    const auto it = generations.find(set);
    return it == generations.end() ? std::nullopt
                                   : std::optional<MultipathSetGeneration>(it->second);
  }
  [[nodiscard]] bool contains(const MultipathSetId& set, MultipathSetGeneration generation,
                              const PathId& path) const override {
    const auto it = generations.find(set);
    const auto entry = members.find(set);
    return it != generations.end() && it->second == generation && entry != members.end() &&
           entry->second.count(path) != 0;
  }
  void set(const MultipathSetId& id, std::uint64_t generation,
           const std::vector<std::uint64_t>& path_seeds) {
    generations[id] = MultipathSetGeneration::from_value(generation);
    std::set<PathId> paths;
    for (const std::uint64_t seed : path_seeds) {
      paths.insert(synthetic_path_id(seed));
    }
    members[id] = std::move(paths);
  }
};

struct Caller {
  PublisherId publisher;
  WorkerBootId boot;
  AuthorityScope scope;
};

struct Bench {
  PathView paths;
  SetView sets;
  SyntheticIds ids = synthetic_ids(1);
  EcmpGovernor governor;
  Caller owner;
  std::uint64_t attempts = 0;

  explicit Bench(const GovernorLimits& limits = GovernorLimits{})
      : governor(limits, CoordinatorEpoch::from_value(1), &paths, &sets) {
    for (std::uint64_t index = 0; index < 16; ++index) {
      paths.set(1000 + index, 1, true);
    }
    owner = join(1, 1, AuthorityScope::for_fabric(ids.fabric));
  }

  Caller join(std::uint64_t publisher, std::uint64_t boot, const AuthorityScope& scope) {
    PublisherRegistration registration;
    registration.publisher = synthetic_publisher_id(publisher);
    registration.worker_boot = synthetic_boot_id(boot);
    registration.scope = scope;
    registration.capabilities = 3;
    registration.provenance = ids.provenance;
    ConditionList conditions;
    const Outcome outcome =
        governor.register_publisher(governor.epoch(), registration, conditions);
    ECMP_REQUIRE(outcome == Outcome::REGISTERED);
    return Caller{registration.publisher, registration.worker_boot, scope};
  }

  AuthorityContext as(const Caller& caller) {
    AuthorityContext context;
    context.epoch = governor.epoch();
    context.publisher = caller.publisher;
    context.worker_boot = caller.boot;
    context.scope = caller.scope;
    context.attempt = synthetic_attempt_id(++attempts);
    return context;
  }

  // Groups of different seeds share fabric and cost class, not their destination.
  CreateGroupRequest declaration(std::uint64_t seed, std::uint32_t members,
                                 std::uint32_t buckets = 64) {
    CreateGroupRequest request;
    request.authority = as(owner);
    request.group = synthetic_group_id(seed);
    request.key = synthetic_group_key(ids);
    request.key.destination = synthetic_ids(seed).destination;
    request.cost_semantics = synthetic_cost_semantics(ids, 1);
    request.hash_domain = ids.hash_domain;
    request.provenance = ids.provenance;
    request.bucket_count = *BucketCount::make(buckets);
    request.min_active_members = 1;
    request.members = synthetic_members(ids, members, PathAuthorityGeneration::from_value(1));
    return request;
  }

  void create(std::uint64_t seed, std::uint32_t members, std::uint32_t buckets = 64) {
    const MutationResult result = governor.create_group(declaration(seed, members, buckets));
    ECMP_REQUIRE(result.outcome == Outcome::CREATED);
  }

  MemberSpec member(std::uint64_t index, std::uint64_t generation = 1) const {
    return synthetic_member_spec(ids, 2000 + index, 1000 + index,
                                 PathAuthorityGeneration::from_value(generation));
  }

  MutationResult add(const Caller& caller, std::uint64_t group, std::uint64_t index) {
    AddMemberRequest request;
    request.authority = as(caller);
    request.group = synthetic_group_id(group);
    request.member = member(index);
    return governor.add_member(request);
  }

  MutationResult remove(const Caller& caller, std::uint64_t group, std::uint64_t index) {
    RemoveMemberRequest request;
    request.authority = as(caller);
    request.group = synthetic_group_id(group);
    request.member = synthetic_member_id(2000 + index);
    return governor.remove_member(request);
  }

  MutationResult apply(const Caller& caller, std::uint64_t group, std::vector<MemberSpec> members) {
    MembershipSetRequest request;
    request.authority = as(caller);
    request.group = synthetic_group_id(group);
    request.members = std::move(members);
    return governor.apply_membership_set(request);
  }

  MutationResult revalidate(const Caller& caller, std::uint64_t group,
                            std::vector<MemberRevalidation> members = {},
                            std::optional<MultipathSetGeneration> set = std::nullopt) {
    RevalidateGroupRequest request;
    request.authority = as(caller);
    request.group = synthetic_group_id(group);
    request.members = std::move(members);
    request.multipath_generation = set;
    return governor.revalidate_group(request);
  }

  MutationResult plan(const Caller& caller, std::uint64_t group, std::vector<MemberSpec> members) {
    RebalancePlanRequest request;
    request.authority = as(caller);
    request.group = synthetic_group_id(group);
    request.target_members = std::move(members);
    return governor.plan_rebalance(request);
  }

  MutationResult commit(const Caller& caller, std::uint64_t group, const RebalancePlanId& id) {
    RebalanceCommitRequest request;
    request.authority = as(caller);
    request.group = synthetic_group_id(group);
    request.plan = id;
    return governor.commit_rebalance(request);
  }

  MutationResult abort(const Caller& caller, std::uint64_t group, const RebalancePlanId& id) {
    RebalanceAbortRequest request;
    request.authority = as(caller);
    request.group = synthetic_group_id(group);
    request.plan = id;
    return governor.abort_rebalance(request);
  }

  GroupAdminRequest admin(std::uint64_t group, std::uint64_t successor = 0) {
    GroupAdminRequest request;
    request.authority = as(owner);
    request.group = synthetic_group_id(group);
    if (successor != 0) {
      request.successor = synthetic_group_id(successor);
    }
    return request;
  }

  MutationResult notify_path(const Caller& caller, std::uint64_t path_seed) {
    PathAuthorityChangeNotice notice;
    notice.epoch = governor.epoch();
    notice.publisher = caller.publisher;
    notice.worker_boot = caller.boot;
    notice.path = synthetic_path_id(path_seed);
    return governor.notify_path_authority_change(notice);
  }

  MutationResult notify_cost(const Caller& caller, std::uint64_t generation) {
    CostGenerationChangeNotice notice;
    notice.epoch = governor.epoch();
    notice.publisher = caller.publisher;
    notice.worker_boot = caller.boot;
    notice.cost_class = ids.cost_class;
    notice.generation = CostPolicyGeneration::from_value(generation);
    return governor.notify_cost_generation_change(notice);
  }

  MutationResult notify_set(const Caller& caller, const MultipathSetId& id) {
    MultipathSetChangeNotice notice;
    notice.epoch = governor.epoch();
    notice.publisher = caller.publisher;
    notice.worker_boot = caller.boot;
    notice.set = id;
    return governor.notify_multipath_set_change(notice);
  }

  MemberRevalidation proof(std::uint64_t index, std::uint64_t path_generation,
                           std::uint64_t policy = 0) const {
    MemberRevalidation update;
    update.member = synthetic_member_id(2000 + index);
    update.path_authority = PathAuthorityGeneration::from_value(path_generation);
    if (policy != 0) {
      update.cost = synthetic_cost_claim(ids, 2000 + index, 10, policy);
    }
    return update;
  }

  GroupSnapshot snapshot(std::uint64_t group) const {
    const std::optional<GroupSnapshot> found = governor.snapshot(synthetic_group_id(group));
    ECMP_REQUIRE(found.has_value());
    return *found;
  }

  bool consistent() const {
    std::vector<Condition> problems;
    return governor.check_invariants(problems);
  }
};

std::uint32_t buckets_of(const GroupSnapshot& snapshot, std::uint64_t index) {
  return snapshot.assignment.owned_bucket_count(synthetic_member_id(2000 + index));
}

MemberState state_of(const GroupSnapshot& snapshot, std::uint64_t index) {
  const MemberRecord* record = snapshot.find_member(synthetic_member_id(2000 + index));
  ECMP_REQUIRE(record != nullptr);
  return record->state;
}

std::filesystem::path store_path(const std::string& name) {
  const std::filesystem::path directory =
      std::filesystem::temp_directory_path() / "ecmp-governor-contract-mutation";
  std::error_code error;
  std::filesystem::create_directories(directory, error);
  return directory / (name + ".store");
}

}  // namespace

// --- refusals change nothing --------------------------------------------------

ECMP_TEST(contract_mutation_refused_revalidation_changes_nothing) {
  Bench bench;
  bench.create(1, 3);
  bench.paths.set(1000, 2, true);
  const GroupSnapshot before = bench.snapshot(1);
  // The first proof is good, the second one is not: neither may stick.
  const MutationResult refused =
      bench.revalidate(bench.owner, 1, {bench.proof(0, 2), bench.proof(1, 9)});
  ECMP_CHECK(refused.outcome == Outcome::STALE_PATH_AUTHORITY);
  ECMP_CHECK(bench.snapshot(1).semantic_digest == before.semantic_digest);

  // A refused re-proof of the cost policy leaves the old policy in place as well.
  const MutationResult invalidated = bench.notify_cost(bench.owner, 2);
  ECMP_REQUIRE(invalidated.outcome == Outcome::REBALANCED);
  const GroupSnapshot stale = bench.snapshot(1);
  const MutationResult partial = bench.revalidate(
      bench.owner, 1, {bench.proof(0, 2, 2), bench.proof(1, 1, 2), bench.proof(2, 9, 2)});
  ECMP_CHECK(partial.outcome == Outcome::STALE_PATH_AUTHORITY);
  ECMP_CHECK(bench.snapshot(1).semantic_digest == stale.semantic_digest);
  ECMP_CHECK(bench.snapshot(1).cost_semantics == stale.cost_semantics);
}

ECMP_TEST(contract_mutation_exhausted_generation_changes_nothing) {
  const std::filesystem::path path = store_path("exhausted");
  // The store holds groups in ascending identity order; the first one is patched.
  const bool one_first = synthetic_group_id(1) < synthetic_group_id(2);
  const std::uint64_t first = one_first ? 1 : 2;
  const std::uint64_t second = one_first ? 2 : 1;
  {
    Bench bench;
    bench.create(first, 3);
    bench.create(second, 3);
    ECMP_REQUIRE(bench.governor.save(path).ok);
  }
  std::vector<std::uint8_t> image;
  {
    std::ifstream in(path, std::ios::binary);
    image.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
  }
  constexpr std::size_t kFileHeader = 28;
  constexpr std::size_t kTag = 32;
  constexpr std::size_t kAssignmentGeneration = 102;
  ECMP_REQUIRE(image.size() > kFileHeader + kTag + kAssignmentGeneration + 8);
  std::vector<std::uint8_t> payload(image.begin() + kFileHeader, image.end() - kTag);
  ECMP_REQUIRE(payload[kAssignmentGeneration] == 1 && payload[kAssignmentGeneration + 1] == 0);
  std::fill_n(payload.begin() + kAssignmentGeneration, 8, std::uint8_t{0xFF});
  const std::vector<std::uint8_t> patched = encode_store_file(1, payload);
  {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(patched.data()),
              static_cast<std::streamsize>(patched.size()));
  }

  Bench bench;
  const LoadReport loaded = bench.governor.load(path);
  std::error_code error;
  std::filesystem::remove(path, error);
  ECMP_REQUIRE(loaded.ok);
  const Caller owner = bench.join(1, 2, AuthorityScope::for_fabric(bench.ids.fabric));
  ECMP_REQUIRE(bench.revalidate(owner, first).outcome == Outcome::REVALIDATED);
  ECMP_REQUIRE(bench.revalidate(owner, second).outcome == Outcome::REVALIDATED);
  const GroupSnapshot before = bench.snapshot(first);
  ECMP_REQUIRE(before.assignment_generation.value() == AssignmentGeneration::kMaximum);

  ECMP_CHECK(bench.add(owner, first, 3).outcome == Outcome::GENERATION_EXHAUSTED);
  ECMP_CHECK(bench.snapshot(first).semantic_digest == before.semantic_digest);
  ECMP_CHECK(bench.consistent());

  // A group that cannot follow an invalidation does not shield the other one.
  bench.paths.set(1000, 2, false);
  ECMP_CHECK(bench.notify_path(owner, 1000).outcome == Outcome::GENERATION_EXHAUSTED);
  ECMP_CHECK(state_of(bench.snapshot(second), 0) == MemberState::REVALIDATION_REQUIRED);
  ECMP_CHECK_EQ(buckets_of(bench.snapshot(second), 0), std::uint32_t{0});
  ECMP_CHECK(bench.snapshot(first).semantic_digest == before.semantic_digest);
}

// --- cost policy ----------------------------------------------------------------

ECMP_TEST(contract_mutation_stale_cost_policy_needs_the_full_reproof) {
  Bench bench;
  bench.create(1, 3);
  ECMP_REQUIRE(bench.notify_cost(bench.owner, 2).outcome == Outcome::REBALANCED);
  // Neither an empty revalidation nor claims under the old policy are a re-proof.
  ECMP_CHECK(bench.revalidate(bench.owner, 1).outcome == Outcome::STALE_COST_GENERATION);
  ECMP_CHECK(bench
                 .revalidate(bench.owner, 1,
                             {bench.proof(0, 1, 1), bench.proof(1, 1, 1), bench.proof(2, 1, 1)})
                 .outcome == Outcome::STALE_COST_GENERATION);
  const GroupSnapshot stale = bench.snapshot(1);
  ECMP_CHECK(stale.lifecycle == GroupLifecycle::REVALIDATION_REQUIRED);
  ECMP_CHECK(stale.currentness.has(CurrentnessCause::STALE_COST_CLASS));
  ECMP_CHECK_EQ(stale.active_member_count(), std::uint32_t{0});
}

ECMP_TEST(contract_mutation_stale_cost_policy_admits_no_member) {
  Bench bench;
  bench.create(1, 3);
  ECMP_REQUIRE(bench.notify_cost(bench.owner, 2).outcome == Outcome::REBALANCED);
  ECMP_CHECK(bench.add(bench.owner, 1, 3).outcome == Outcome::STALE_COST_GENERATION);
  ECMP_CHECK(bench.apply(bench.owner, 1, {bench.member(0), bench.member(1)}).outcome ==
             Outcome::STALE_COST_GENERATION);
  ECMP_CHECK_EQ(bench.snapshot(1).active_member_count(), std::uint32_t{0});
  ECMP_CHECK(bench.governor.create_group(bench.declaration(2, 3)).outcome ==
             Outcome::STALE_COST_GENERATION);
}

ECMP_TEST(contract_mutation_cost_report_counts_only_in_its_scope) {
  Bench bench;
  bench.create(1, 2);
  const Caller stranger = bench.join(2, 20, AuthorityScope::for_fabric(synthetic_ids(9).fabric));
  ECMP_REQUIRE(bench.notify_cost(bench.owner, 2).outcome == Outcome::REBALANCED);
  ECMP_CHECK(bench.notify_cost(stranger, 7).outcome == Outcome::NO_CHANGE);
  ECMP_CHECK(bench.revalidate(bench.owner, 1, {bench.proof(0, 1, 2), bench.proof(1, 1, 2)}).outcome ==
             Outcome::REVALIDATED);
  ECMP_CHECK(bench.snapshot(1).lifecycle == GroupLifecycle::ACTIVE);
}

// --- attempts and scope -----------------------------------------------------------

ECMP_TEST(contract_mutation_attempt_of_another_operation_is_no_replay) {
  Bench bench;
  bench.create(1, 3);
  bench.create(2, 4);
  const GroupAdminRequest request = bench.admin(1);
  ECMP_REQUIRE(bench.governor.withdraw_group(request).outcome == Outcome::WITHDRAWN_OK);
  ECMP_CHECK(bench.governor.withdraw_group(request).outcome == Outcome::IDEMPOTENT);
  ECMP_CHECK(bench.governor.revoke_group(request).outcome == Outcome::ATTEMPT_CONFLICT);
  ECMP_CHECK(bench.governor.retire_group(request).outcome == Outcome::ATTEMPT_CONFLICT);

  // A plan and a membership set carry the same fields, a commit and an abort too.
  RebalancePlanRequest plan;
  plan.authority = bench.as(bench.owner);
  plan.group = synthetic_group_id(2);
  plan.target_members = {bench.member(0), bench.member(1)};
  const MutationResult planned = bench.governor.plan_rebalance(plan);
  ECMP_REQUIRE(planned.plan.has_value());
  MembershipSetRequest set;
  set.authority = plan.authority;
  set.group = plan.group;
  set.members = plan.target_members;
  ECMP_CHECK(bench.governor.apply_membership_set(set).outcome == Outcome::ATTEMPT_CONFLICT);
  RebalanceAbortRequest abort;
  abort.authority = bench.as(bench.owner);
  abort.group = plan.group;
  abort.plan = *planned.plan;
  ECMP_REQUIRE(bench.governor.abort_rebalance(abort).outcome == Outcome::REBALANCE_ABORTED);
  RebalanceCommitRequest commit;
  commit.authority = abort.authority;
  commit.group = abort.group;
  commit.plan = abort.plan;
  ECMP_CHECK(bench.governor.commit_rebalance(commit).outcome == Outcome::ATTEMPT_CONFLICT);
}

ECMP_TEST(contract_mutation_replay_of_a_creation_needs_its_scope) {
  Bench bench;
  CreateGroupRequest request = bench.declaration(1, 3);
  ECMP_REQUIRE(bench.governor.create_group(request).outcome == Outcome::CREATED);
  const Caller stranger = bench.join(2, 20, AuthorityScope::for_fabric(synthetic_ids(9).fabric));
  request.authority.publisher = stranger.publisher;
  request.authority.worker_boot = stranger.boot;
  request.authority.scope = stranger.scope;
  const MutationResult replay = bench.governor.create_group(request);
  ECMP_CHECK(replay.outcome == Outcome::UNAUTHORIZED);
  ECMP_CHECK(!replay.group.has_value());
}

ECMP_TEST(contract_mutation_a_caller_cannot_widen_its_grant) {
  Bench bench;
  bench.create(1, 3);
  Caller stranger = bench.join(2, 20, AuthorityScope::for_fabric(synthetic_ids(9).fabric));
  stranger.scope = bench.owner.scope;
  ECMP_CHECK(bench.add(stranger, 1, 3).outcome == Outcome::UNAUTHORIZED);
  ECMP_CHECK_EQ(bench.snapshot(1).declared_member_count(), std::uint32_t{3});
}

ECMP_TEST(contract_mutation_scope_is_never_wildcard) {
  const SyntheticIds ids = synthetic_ids(1);
  const GroupKey key = synthetic_group_key(ids);
  const ECMPGroupId group = synthetic_group_id(1);
  ECMP_CHECK(AuthorityScope::for_destination(ids.destination, ids.routing_namespace, ids.fabric)
                 .covers(key, group));
  ECMP_CHECK(!AuthorityScope::for_destination(ids.destination, ids.routing_namespace, FabricId{})
                  .covers(key, group));
  ECMP_CHECK(!AuthorityScope::for_destination(ids.destination, RoutingNamespaceId{}, ids.fabric)
                  .covers(key, group));
  ECMP_CHECK(AuthorityScope::for_routing_namespace(ids.routing_namespace, ids.fabric)
                 .covers(key, group));
  ECMP_CHECK(!AuthorityScope::for_routing_namespace(ids.routing_namespace, FabricId{})
                  .covers(key, group));
}

// --- plans --------------------------------------------------------------------------

ECMP_TEST(contract_mutation_plan_of_another_publisher_commits) {
  Bench bench;
  bench.create(1, 4);
  const Caller second = bench.join(2, 20, bench.owner.scope);
  const MutationResult planned = bench.plan(second, 1, {bench.member(0), bench.member(1)});
  ECMP_REQUIRE(planned.plan.has_value());
  ECMP_CHECK(bench.commit(second, 1, *planned.plan).outcome == Outcome::REBALANCED);
  ECMP_CHECK_EQ(bench.snapshot(1).active_member_count(), std::uint32_t{2});
  ECMP_CHECK(bench.consistent());
}

ECMP_TEST(contract_mutation_plan_with_moved_evidence_is_stale) {
  Bench bench;
  bench.create(1, 2);
  const MutationResult planned =
      bench.plan(bench.owner, 1, {bench.member(0), bench.member(1), bench.member(5)});
  ECMP_REQUIRE(planned.plan.has_value());
  // The path belongs to the plan only, so its revocation reaches no group yet.
  bench.paths.set(1005, 2, false);
  ECMP_CHECK(bench.notify_path(bench.owner, 1005).outcome == Outcome::NO_CHANGE);
  const GroupSnapshot before = bench.snapshot(1);
  ECMP_CHECK(bench.commit(bench.owner, 1, *planned.plan).outcome == Outcome::STALE_PLAN);
  ECMP_CHECK(bench.snapshot(1).semantic_digest == before.semantic_digest);
  ECMP_CHECK_EQ(buckets_of(bench.snapshot(1), 5), std::uint32_t{0});
}

ECMP_TEST(contract_mutation_plan_identity_names_its_target) {
  Bench bench;
  bench.create(1, 3);
  const std::vector<MemberSpec> target{bench.member(0), bench.member(1)};
  const MutationResult first = bench.plan(bench.owner, 1, target);
  ECMP_REQUIRE(first.plan.has_value());
  ECMP_REQUIRE(bench.abort(bench.owner, 1, *first.plan).outcome == Outcome::REBALANCE_ABORTED);
  const MutationResult again = bench.plan(bench.owner, 1, target);
  ECMP_REQUIRE(again.plan.has_value());
  ECMP_CHECK(*again.plan == *first.plan);
  ECMP_REQUIRE(bench.abort(bench.owner, 1, *again.plan).outcome == Outcome::REBALANCE_ABORTED);
  // The same members with one of them disabled is another change.
  std::vector<MemberSpec> other = target;
  other[1].administratively_enabled = false;
  const MutationResult changed = bench.plan(bench.owner, 1, other);
  ECMP_REQUIRE(changed.plan.has_value());
  ECMP_CHECK(!(*changed.plan == *first.plan));
  ECMP_CHECK(bench.commit(bench.owner, 1, *first.plan).outcome == Outcome::NO_PENDING_PLAN);
}

// --- limits -------------------------------------------------------------------------

ECMP_TEST(contract_mutation_total_member_limit_holds_for_every_change) {
  GovernorLimits limits;
  limits.max_members_per_group = 4;
  limits.max_total_members = 6;
  Bench bench(limits);
  bench.create(1, 3);
  bench.create(2, 2);
  const std::vector<MemberSpec> four{bench.member(0), bench.member(1), bench.member(2),
                                     bench.member(3)};
  ECMP_CHECK(bench.apply(bench.owner, 2, four).outcome == Outcome::RESOURCE_LIMIT);
  ECMP_CHECK(bench.plan(bench.owner, 2, four).outcome == Outcome::RESOURCE_LIMIT);
  // The room a plan was computed for can be gone when it is committed.
  const MutationResult planned = bench.plan(
      bench.owner, 2, {bench.member(0), bench.member(1), bench.member(2)});
  if (planned.plan.has_value()) {
    ECMP_REQUIRE(bench.add(bench.owner, 1, 3).outcome == Outcome::MEMBER_ADDED);
    ECMP_CHECK(bench.commit(bench.owner, 2, *planned.plan).outcome == Outcome::RESOURCE_LIMIT);
  }
  ECMP_CHECK(planned.plan.has_value());
  ECMP_CHECK_EQ(bench.governor.statistics().total_members, std::uint64_t{6});
}

// --- live authority and the durable map -----------------------------------------------

ECMP_TEST(contract_mutation_durable_map_survives_until_revalidation) {
  Bench bench;
  bench.create(1, 4);
  // After the loss of a member the map differs from a fresh assignment.
  ECMP_REQUIRE(bench.remove(bench.owner, 1, 0).outcome == Outcome::MEMBER_REMOVED);
  const GroupSnapshot before = bench.snapshot(1);
  ConditionList conditions;
  ECMP_REQUIRE(bench.governor.set_epoch(CoordinatorEpoch::from_value(2), conditions));
  const Caller owner = bench.join(1, 2, bench.owner.scope);
  const GroupSnapshot unproven = bench.snapshot(1);
  // The path is observed again by the revalidation, not by a notice before it.
  ECMP_CHECK(bench.notify_path(owner, 1001).outcome == Outcome::NO_CHANGE);
  ECMP_CHECK(bench.snapshot(1).semantic_digest == unproven.semantic_digest);
  ECMP_CHECK(is_acceptance(bench.notify_cost(owner, 2).outcome));
  ECMP_CHECK(is_acceptance(bench.notify_cost(owner, 1).outcome));
  ECMP_CHECK(bench.snapshot(1).assignment.owners == before.assignment.owners);
  ECMP_REQUIRE(bench.revalidate(owner, 1).outcome == Outcome::REVALIDATED);
  const GroupSnapshot restored = bench.snapshot(1);
  ECMP_CHECK(restored.lifecycle == GroupLifecycle::ACTIVE);
  ECMP_CHECK(restored.assignment.owners == before.assignment.owners);
  ECMP_CHECK(restored.assignment_generation == before.assignment_generation);
  // A fresh boot that replaces the registered one finds the same map as well.
  const Caller successor = bench.join(1, 3, bench.owner.scope);
  ECMP_CHECK(bench.notify_path(successor, 1002).outcome == Outcome::NO_CHANGE);
  ECMP_CHECK(bench.snapshot(1).assignment.owners == before.assignment.owners);
  ECMP_REQUIRE(bench.revalidate(successor, 1).outcome == Outcome::REVALIDATED);
  ECMP_CHECK(bench.snapshot(1).assignment.owners == before.assignment.owners);
}

ECMP_TEST(contract_mutation_changes_without_live_authority_activate_nobody) {
  Bench bench;
  bench.create(1, 4);
  const GroupSnapshot before = bench.snapshot(1);
  ConditionList conditions;
  ECMP_REQUIRE(bench.governor.fence_publisher(bench.owner.publisher, bench.owner.boot,
                                              conditions) == Outcome::FENCED);
  const Caller owner = bench.join(1, 2, bench.owner.scope);
  const MutationResult added = bench.add(owner, 1, 4);
  ECMP_REQUIRE(added.outcome == Outcome::MEMBER_ADDED);
  const GroupSnapshot grown = bench.snapshot(1);
  ECMP_CHECK_EQ(grown.active_member_count(), std::uint32_t{0});
  ECMP_CHECK(state_of(grown, 4) == MemberState::REVALIDATION_REQUIRED);
  ECMP_CHECK(grown.assignment.owners == before.assignment.owners);
  // Only the buckets of the removed owner move.
  ECMP_REQUIRE(bench.remove(owner, 1, 2).outcome == Outcome::MEMBER_REMOVED);
  const GroupSnapshot shrunk = bench.snapshot(1);
  std::uint32_t moved = 0;
  for (std::size_t bucket = 0; bucket < before.assignment.owners.size(); ++bucket) {
    if (!(shrunk.assignment.owners[bucket] == before.assignment.owners[bucket])) {
      ++moved;
      ECMP_CHECK(before.assignment.owners[bucket] == synthetic_member_id(2002));
    }
  }
  ECMP_CHECK_EQ(moved, std::uint32_t{16});
  ECMP_CHECK_EQ(shrunk.active_member_count(), std::uint32_t{0});
  ECMP_REQUIRE(bench.revalidate(owner, 1).outcome == Outcome::REVALIDATED);
  const GroupSnapshot restored = bench.snapshot(1);
  ECMP_CHECK_EQ(restored.active_member_count(), std::uint32_t{4});
  ECMP_CHECK_EQ(buckets_of(restored, 4), std::uint32_t{16});
  ECMP_CHECK(bench.consistent());
}

// --- currentness and outcomes -----------------------------------------------------------

ECMP_TEST(contract_mutation_the_last_stale_member_takes_its_cause_along) {
  Bench bench;
  bench.create(1, 3);
  bench.paths.set(1001, 2, false);
  ECMP_REQUIRE(bench.notify_path(bench.owner, 1001).outcome == Outcome::REBALANCED);
  ECMP_REQUIRE(bench.snapshot(1).currentness.has(CurrentnessCause::STALE_PATH_AUTHORITY));
  ECMP_REQUIRE(bench.remove(bench.owner, 1, 1).outcome == Outcome::MEMBER_REMOVED);
  ECMP_CHECK(bench.snapshot(1).currentness.is_current());
}

ECMP_TEST(contract_mutation_membership_set_reports_what_changed) {
  Bench bench;
  bench.create(1, 2);
  std::vector<MemberSpec> target{bench.member(0), bench.member(1), bench.member(2)};
  target[2].administratively_enabled = false;
  // A disabled member owns no bucket, yet the declared set is another one.
  const MutationResult grown = bench.apply(bench.owner, 1, target);
  ECMP_CHECK(grown.outcome == Outcome::MEMBER_ADDED);
  ECMP_CHECK_EQ(bench.snapshot(1).membership_generation.value(), std::uint64_t{2});
  // The same set again changes nothing, whoever sends it.
  const Caller second = bench.join(2, 20, bench.owner.scope);
  const GroupSnapshot before = bench.snapshot(1);
  ECMP_CHECK(bench.apply(second, 1, target).outcome == Outcome::NO_CHANGE);
  ECMP_CHECK(bench.snapshot(1).semantic_digest == before.semantic_digest);
  target.pop_back();
  ECMP_CHECK(bench.apply(bench.owner, 1, target).outcome == Outcome::MEMBER_REMOVED);
}

ECMP_TEST(contract_mutation_history_names_the_published_membership) {
  GovernorLimits limits;
  limits.max_members_per_group = 3;
  Bench bench(limits);
  bench.create(1, 3);
  ECMP_REQUIRE(bench.remove(bench.owner, 1, 0).outcome == Outcome::MEMBER_REMOVED);
  // The withdrawn member has to make room for the new one.
  ECMP_REQUIRE(bench.add(bench.owner, 1, 3).outcome == Outcome::MEMBER_ADDED);
  const std::vector<HistoryEntry> history = bench.governor.history(synthetic_group_id(1));
  ECMP_REQUIRE(!history.empty());
  ECMP_CHECK(history.back().membership_digest == bench.snapshot(1).membership_digest);
}

// --- multipath sets ----------------------------------------------------------------------

ECMP_TEST(contract_mutation_revalidation_proves_members_against_the_new_set) {
  Bench bench;
  const MultipathSetId set = synthetic_multipath_set_id(1);
  bench.sets.set(set, 1, {1000, 1001});
  CreateGroupRequest request = bench.declaration(1, 2);
  request.source = MembershipSource::MULTIPATH_FABRIC;
  request.multipath_set = set;
  request.multipath_generation = MultipathSetGeneration::from_value(1);
  ECMP_REQUIRE(bench.governor.create_group(request).outcome == Outcome::CREATED);
  // Set and path authority move on together; one revalidation names both.
  bench.sets.set(set, 2, {1000, 1001});
  bench.paths.set(1000, 2, true);
  ECMP_REQUIRE(bench.notify_set(bench.owner, set).outcome == Outcome::REBALANCED);
  const MutationResult revalidated =
      bench.revalidate(bench.owner, 1, {bench.proof(0, 2), bench.proof(1, 1)},
                       MultipathSetGeneration::from_value(2));
  ECMP_CHECK(revalidated.outcome == Outcome::REVALIDATED);
  ECMP_CHECK_EQ(bench.snapshot(1).active_member_count(), std::uint32_t{2});
}

ECMP_TEST(contract_mutation_every_set_generation_invalidates_the_members) {
  Bench bench;
  const MultipathSetId set = synthetic_multipath_set_id(1);
  bench.sets.set(set, 1, {1000, 1001, 1002});
  CreateGroupRequest request = bench.declaration(1, 3);
  request.source = MembershipSource::MULTIPATH_FABRIC;
  request.multipath_set = set;
  request.multipath_generation = MultipathSetGeneration::from_value(1);
  ECMP_REQUIRE(bench.governor.create_group(request).outcome == Outcome::CREATED);
  // The second generation lost one path: the group goes on with the other two.
  bench.sets.set(set, 2, {1000, 1001});
  ECMP_REQUIRE(bench.notify_set(bench.owner, set).outcome == Outcome::REBALANCED);
  ECMP_REQUIRE(bench.revalidate(bench.owner, 1, {}, MultipathSetGeneration::from_value(2)).outcome ==
               Outcome::REVALIDATED);
  ECMP_REQUIRE(bench.snapshot(1).active_member_count() == 2);
  ECMP_CHECK(bench.notify_set(bench.owner, set).outcome == Outcome::NO_CHANGE);
  // The third one lost another path, while the first loss is still on record.
  bench.sets.set(set, 3, {1000});
  ECMP_CHECK(bench.notify_set(bench.owner, set).outcome == Outcome::REBALANCED);
  ECMP_CHECK_EQ(bench.snapshot(1).active_member_count(), std::uint32_t{0});
  ECMP_CHECK_EQ(buckets_of(bench.snapshot(1), 1), std::uint32_t{0});
}

// --- the end of a group ----------------------------------------------------------------------

ECMP_TEST(contract_mutation_an_ended_group_has_no_pending_plan) {
  Bench bench;
  bench.create(1, 3);
  bench.create(2, 3);
  ECMP_REQUIRE(bench.plan(bench.owner, 1, {bench.member(0)}).outcome == Outcome::REBALANCE_PLANNED);
  ECMP_REQUIRE(bench.plan(bench.owner, 2, {bench.member(0)}).outcome == Outcome::REBALANCE_PLANNED);
  ECMP_REQUIRE(bench.governor.revoke_group(bench.admin(1)).outcome == Outcome::REVOKED_OK);
  ECMP_REQUIRE(bench.governor.withdraw_group(bench.admin(2)).outcome == Outcome::WITHDRAWN_OK);
  ECMP_CHECK(!bench.snapshot(1).pending_plan.has_value());
  ECMP_CHECK(!bench.snapshot(2).pending_plan.has_value());
}

ECMP_TEST(contract_mutation_a_retired_group_has_retired_members) {
  Bench bench;
  bench.create(1, 2);
  ECMP_REQUIRE(bench.governor.retire_group(bench.admin(1)).outcome == Outcome::RETIRED_OK);
  ECMP_CHECK(state_of(bench.snapshot(1), 0) == MemberState::RETIRED);
  const std::filesystem::path path = store_path("retired");
  ECMP_REQUIRE(bench.governor.save(path).ok);
  Bench restarted;
  const LoadReport loaded = restarted.governor.load(path);
  std::error_code error;
  std::filesystem::remove(path, error);
  ECMP_REQUIRE(loaded.ok);
  ECMP_CHECK(state_of(restarted.snapshot(1), 0) == MemberState::RETIRED);
}

ECMP_TEST(contract_mutation_a_successor_has_one_predecessor) {
  Bench bench;
  bench.create(1, 2);
  bench.create(2, 2);
  bench.create(3, 2);
  ECMP_REQUIRE(bench.governor.supersede_group(bench.admin(1, 3)).outcome == Outcome::SUPERSEDED_OK);
  ECMP_CHECK(bench.governor.supersede_group(bench.admin(2, 3)).outcome ==
             Outcome::LIFECYCLE_VIOLATION);
  ECMP_CHECK(bench.snapshot(2).lifecycle == GroupLifecycle::ACTIVE);
  ECMP_CHECK(bench.consistent());
}

ECMP_TEST(contract_mutation_a_successor_must_be_in_scope) {
  Bench bench;
  bench.create(1, 2);
  bench.create(2, 2);
  const Caller narrow = bench.join(2, 20, AuthorityScope::for_group(synthetic_group_id(1)));
  GroupAdminRequest request = bench.admin(1, 2);
  request.authority = bench.as(narrow);
  ECMP_CHECK(bench.governor.supersede_group(request).outcome == Outcome::UNAUTHORIZED);
  ECMP_CHECK(bench.snapshot(1).lifecycle == GroupLifecycle::ACTIVE);
}
