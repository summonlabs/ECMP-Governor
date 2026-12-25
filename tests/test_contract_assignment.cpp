// Assignment, identities of plans, queries, diffs and the operator tool: what the
// README and the headers promise about them.

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <utility>
#include <vector>

#include "ecmp/client.hpp"
#include "ecmp/ecmp.hpp"
#include "ecmp/process.hpp"
#include "test_framework.hpp"

#ifdef ECMP_CLI_EXECUTABLE
#include "support.hpp"
#endif

namespace {

using namespace ecmp;

class PathView final : public IPathAuthorityView {
 public:
  [[nodiscard]] std::optional<PathAuthorityObservation> observe(
      const PathId& path) const override {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = paths_.find(path);
    return it == paths_.end() ? std::nullopt
                              : std::optional<PathAuthorityObservation>(it->second);
  }

  void set(std::uint64_t path_seed, std::uint64_t generation, bool authorized) {
    std::lock_guard<std::mutex> lock(mutex_);
    PathAuthorityObservation observation;
    observation.generation = PathAuthorityGeneration::from_value(generation);
    observation.authorized = authorized;
    paths_[synthetic_path_id(path_seed)] = observation;
  }

 private:
  mutable std::mutex mutex_;
  std::map<PathId, PathAuthorityObservation> paths_;
};

// One governor with one publisher and the group of seed 1.
struct Bench {
  PathView view;
  SyntheticIds ids = synthetic_ids(1);
  PublisherId publisher = synthetic_publisher_id(1);
  WorkerBootId boot = synthetic_boot_id(1);
  ECMPGroupId group = synthetic_group_id(1);
  std::uint64_t attempts = 0;
  std::unique_ptr<EcmpGovernor> governor;

  explicit Bench(GovernorLimits limits = GovernorLimits{})
      : governor(std::make_unique<EcmpGovernor>(limits, CoordinatorEpoch::from_value(1), &view)) {
    for (std::uint64_t index = 0; index < 8; ++index) {
      view.set(1000 + index, 1, true);
    }
  }

  [[nodiscard]] Outcome enroll(const PublisherId& who, const WorkerBootId& with) {
    PublisherRegistration registration;
    registration.publisher = who;
    registration.worker_boot = with;
    registration.scope = AuthorityScope::for_fabric(ids.fabric);
    registration.capabilities = 3;
    registration.provenance = ids.provenance;
    ConditionList conditions;
    return governor->register_publisher(governor->epoch(), registration, conditions);
  }

  [[nodiscard]] AuthorityContext authority() {
    return synthetic_authority(governor->epoch(), publisher, boot,
                               AuthorityScope::for_fabric(ids.fabric), ++attempts);
  }

  [[nodiscard]] std::vector<MemberSpec> members(std::uint32_t count) const {
    return synthetic_members(ids, count, PathAuthorityGeneration::from_value(1));
  }

  [[nodiscard]] Outcome create(std::uint32_t count, std::uint32_t buckets) {
    CreateGroupRequest request;
    request.authority = authority();
    request.group = group;
    request.key = synthetic_group_key(ids);
    request.cost_semantics = synthetic_cost_semantics(ids);
    request.hash_domain = ids.hash_domain;
    request.provenance = ids.provenance;
    request.bucket_count = BucketCount::make(buckets).value();
    request.min_active_members = 1;
    request.members = members(count);
    return governor->create_group(request).outcome;
  }

  [[nodiscard]] MutationResult plan(std::vector<MemberSpec> target) {
    RebalancePlanRequest request;
    request.authority = authority();
    request.group = group;
    request.target_members = std::move(target);
    return governor->plan_rebalance(request);
  }

  [[nodiscard]] MutationResult commit(const RebalancePlanId& id) {
    RebalanceCommitRequest request;
    request.authority = authority();
    request.group = group;
    request.plan = id;
    return governor->commit_rebalance(request);
  }

  [[nodiscard]] Outcome path_changes(std::uint64_t path_seed, std::uint64_t generation) {
    view.set(path_seed, generation, false);
    PathAuthorityChangeNotice notice;
    notice.epoch = governor->epoch();
    notice.publisher = publisher;
    notice.worker_boot = boot;
    notice.path = synthetic_path_id(path_seed);
    notice.generation = PathAuthorityGeneration::from_value(generation);
    return governor->notify_path_authority_change(notice).outcome;
  }

  [[nodiscard]] GroupSnapshot snapshot() const { return governor->snapshot(group).value(); }
};

// Enumerates every balanced owner vector in ascending lexicographic order and keeps the
// first one with the fewest moves.
struct Enumeration {
  std::vector<int> previous;  // index of the owner, or -1
  std::vector<std::uint32_t> left;
  std::vector<int> current;
  std::vector<int> best;
  std::size_t best_moves = 0;

  void walk(std::size_t bucket, std::size_t moves) {
    if (bucket == previous.size()) {
      if (best.empty() || moves < best_moves) {
        best = current;
        best_moves = moves;
      }
      return;
    }
    for (std::size_t member = 0; member < left.size(); ++member) {
      if (left[member] == 0) {
        continue;
      }
      --left[member];
      current[bucket] = static_cast<int>(member);
      walk(bucket + 1, moves + (previous[bucket] == static_cast<int>(member) ? 0u : 1u));
      ++left[member];
    }
  }
};

bool contains(const std::string& text, const std::string& part) {
  return text.find(part) != std::string::npos;
}

}  // namespace

ECMP_TEST(contract_assignment_smallest_map) {
  // The members that stay may own more than their new share, so which of their buckets
  // move is a choice: the promise is the lexicographically smallest owner vector.
  std::mt19937_64 random(20261225);
  for (int round = 0; round < 300; ++round) {
    const std::uint32_t buckets = 2 + static_cast<std::uint32_t>(random() % 6);
    std::vector<ECMPMemberId> everyone;
    for (std::uint64_t index = 0; index < 4; ++index) {
      everyone.push_back(synthetic_member_id((static_cast<std::uint64_t>(round) * 10) + index));
    }
    std::sort(everyone.begin(), everyone.end());
    const std::size_t absent = static_cast<std::size_t>(random() % 4);
    std::vector<ECMPMemberId> members;
    for (std::size_t index = 0; index < everyone.size(); ++index) {
      if (index != absent) {
        members.push_back(everyone[index]);
      }
    }
    BucketAssignment previous;
    previous.count = BucketCount::make(buckets).value();
    Enumeration all;
    for (std::uint32_t bucket = 0; bucket < buckets; ++bucket) {
      const ECMPMemberId owner = everyone[static_cast<std::size_t>(random() % 4)];
      previous.owners.push_back(owner);
      const auto found = std::find(members.begin(), members.end(), owner);
      all.previous.push_back(found == members.end() ? -1
                                                    : static_cast<int>(found - members.begin()));
    }
    all.left = balanced_bucket_counts(buckets, 3);
    all.current.assign(buckets, -1);
    all.walk(0, 0);
    const RebalanceComputation computed = compute_rebalance(previous, members, previous.count);
    ECMP_CHECK_EQ(computed.churn(), static_cast<std::uint64_t>(all.best_moves));
    ECMP_CHECK_EQ(computed.churn(), minimum_possible_churn(previous, members));
    bool same = true;
    for (std::size_t bucket = 0; bucket < buckets; ++bucket) {
      same = same && computed.assignment.owners[bucket] ==
                         members[static_cast<std::size_t>(all.best[bucket])];
    }
    ECMP_CHECK(same);
  }
}

ECMP_TEST(contract_assignment_cost_text_is_total) {
  // A peer can send any scale; describing the value must not end the program.
  ECMP_CHECK_EQ((PathCost{12, 64}.to_text()), std::string("12e-64"));
  ECMP_CHECK_EQ((PathCost{-12, 64}.to_text()), std::string("-12e-64"));
  ECMP_CHECK_EQ((PathCost{-5, 9}.to_text()), std::string("-0.000000005"));
}

ECMP_TEST(contract_assignment_full_fence_table) {
  GovernorLimits limits;
  limits.max_publishers = 1;
  Bench bench(limits);
  for (std::uint64_t seed = 1; seed <= 3; ++seed) {
    const PublisherId publisher = synthetic_publisher_id(seed);
    const WorkerBootId boot = synthetic_boot_id(seed);
    ECMP_REQUIRE(bench.enroll(publisher, boot) == Outcome::REGISTERED);
    ConditionList conditions;
    ECMP_REQUIRE(bench.governor->fence_publisher(publisher, boot, conditions) == Outcome::FENCED);
    // However many boots were fenced before, a fenced one may not come back.
    ECMP_CHECK(bench.enroll(publisher, boot) == Outcome::STALE_WORKER);
  }
}

ECMP_TEST(contract_assignment_fresh_boot_must_revalidate) {
  Bench bench;
  ECMP_REQUIRE(bench.enroll(bench.publisher, bench.boot) == Outcome::REGISTERED);
  ECMP_REQUIRE(bench.create(3, 12) == Outcome::CREATED);
  const GroupSnapshot before = bench.snapshot();
  ECMP_REQUIRE(before.currentness.is_current());

  // The fresh boot fences the old one; what the old one held is no longer current.
  bench.boot = synthetic_boot_id(2);
  ECMP_REQUIRE(bench.enroll(bench.publisher, bench.boot) == Outcome::REGISTERED);
  const GroupSnapshot fenced = bench.snapshot();
  ECMP_CHECK(fenced.currentness.has(CurrentnessCause::FENCED_PUBLISHER));
  ECMP_CHECK(fenced.lifecycle == GroupLifecycle::REVALIDATION_REQUIRED);
  ECMP_CHECK_EQ(fenced.active_member_count(), std::uint32_t{0});
  ECMP_CHECK(fenced.assignment == before.assignment);

  RevalidateGroupRequest request;
  request.authority = bench.authority();
  request.group = bench.group;
  for (const MemberSpec& spec : bench.members(3)) {
    request.members.push_back(MemberRevalidation{spec.member, spec.path_authority, spec.cost});
  }
  ECMP_CHECK(bench.governor->revalidate_group(request).outcome == Outcome::REVALIDATED);
  const GroupSnapshot restored = bench.snapshot();
  ECMP_CHECK(restored.lifecycle == GroupLifecycle::ACTIVE);
  ECMP_CHECK(restored.assignment == before.assignment);
}

ECMP_TEST(contract_assignment_rebalance_names_its_plan) {
  Bench bench;
  ECMP_REQUIRE(bench.enroll(bench.publisher, bench.boot) == Outcome::REGISTERED);
  ECMP_REQUIRE(bench.create(4, 16) == Outcome::CREATED);
  const MutationResult planned = bench.plan(bench.members(3));
  ECMP_REQUIRE(planned.plan.has_value());
  ECMP_REQUIRE(bench.commit(*planned.plan).outcome == Outcome::REBALANCED);
  ECMP_CHECK(bench.governor->last_rebalance(bench.group).value().plan == *planned.plan);
  const std::vector<HistoryEntry> history = bench.governor->history(bench.group);
  ECMP_REQUIRE(!history.empty());
  ECMP_CHECK(history.back().plan == planned.plan);

  // A plan that is still waiting did not cause the moves of an invalidation.
  const MutationResult waiting = bench.plan(bench.members(2));
  ECMP_REQUIRE(waiting.plan.has_value());
  ECMP_CHECK(contains(bench.governor->explain_group(bench.group).render(),
                      "NONE subject=pending_plan"));
  ECMP_REQUIRE(bench.path_changes(1000, 2) == Outcome::REBALANCED);
  ECMP_CHECK(bench.governor->last_rebalance(bench.group).value().plan.is_nil());
  ECMP_CHECK(contains(bench.governor->explain_group(bench.group).render(),
                      "PLAN_STALE subject=pending_plan"));
}

ECMP_TEST(contract_assignment_plan_identity) {
  Bench bench;
  ECMP_REQUIRE(bench.enroll(bench.publisher, bench.boot) == Outcome::REGISTERED);
  ECMP_REQUIRE(bench.create(4, 16) == Outcome::CREATED);
  std::vector<MemberSpec> without_first = bench.members(4);
  without_first[0].administratively_enabled = false;
  std::vector<MemberSpec> without_second = bench.members(4);
  without_second[1].administratively_enabled = false;

  const auto plan_and_abort = [&bench](const std::vector<MemberSpec>& target) {
    const MutationResult planned = bench.plan(target);
    ECMP_REQUIRE(planned.plan.has_value());
    RebalanceAbortRequest abort;
    abort.authority = bench.authority();
    abort.group = bench.group;
    abort.plan = *planned.plan;
    ECMP_REQUIRE(bench.governor->abort_rebalance(abort).outcome == Outcome::REBALANCE_ABORTED);
    return *planned.plan;
  };
  const RebalancePlanId first = plan_and_abort(without_first);
  ECMP_CHECK(plan_and_abort(without_first) == first);

  // Another target is another plan: the withdrawn plan must not commit this one.
  const MutationResult second = bench.plan(without_second);
  ECMP_REQUIRE(second.plan.has_value());
  ECMP_CHECK(!(*second.plan == first));
  ECMP_CHECK(bench.commit(first).outcome == Outcome::NO_PENDING_PLAN);
}

ECMP_TEST(contract_assignment_diff_is_complete) {
  Bench bench;
  ECMP_REQUIRE(bench.enroll(bench.publisher, bench.boot) == Outcome::REGISTERED);
  ECMP_REQUIRE(bench.create(3, 12) == Outcome::CREATED);
  const GroupSnapshot before = bench.snapshot();
  ECMP_CHECK(diff_snapshots(before, before).is_empty());

  CostGenerationChangeNotice notice;
  notice.epoch = bench.governor->epoch();
  notice.publisher = bench.publisher;
  notice.worker_boot = bench.boot;
  notice.cost_class = bench.ids.cost_class;
  notice.generation = CostPolicyGeneration::from_value(2);
  ECMP_REQUIRE(bench.governor->notify_cost_generation_change(notice).outcome ==
               Outcome::REBALANCED);
  RevalidateGroupRequest request;
  request.authority = bench.authority();
  request.group = bench.group;
  for (std::uint64_t index = 0; index < 3; ++index) {
    request.members.push_back(
        MemberRevalidation{synthetic_member_id(2000 + index),
                           PathAuthorityGeneration::from_value(1),
                           synthetic_cost_claim(bench.ids, 2000 + index, 20, 2)});
  }
  ECMP_REQUIRE(bench.governor->revalidate_group(request).outcome == Outcome::REVALIDATED);

  // Every member is ACTIVE before and after, but each one costs something else now.
  const GroupDiff diff = diff_snapshots(before, bench.snapshot());
  ECMP_CHECK_EQ(diff.members.size(), std::size_t{3});
  for (const MemberChange& change : diff.members) {
    ECMP_CHECK(change.cost_changed);
    ECMP_CHECK(!change.eligibility_changed);
    ECMP_REQUIRE(change.cost_after.has_value());
    ECMP_CHECK_EQ(change.cost_after->cost.units, std::int64_t{20});
  }

  GroupSnapshot rebound = before;
  rebound.members[1].path_authority = PathAuthorityGeneration::from_value(7);
  const GroupDiff binding = diff_snapshots(before, rebound);
  ECMP_CHECK(!binding.is_empty());
  ECMP_REQUIRE(binding.members.size() == 1);
  ECMP_CHECK(binding.members[0].path_authority_after == rebound.members[1].path_authority);
}

ECMP_TEST(contract_assignment_explanations_name_the_reason) {
  Bench bench;
  ECMP_REQUIRE(bench.enroll(bench.publisher, bench.boot) == Outcome::REGISTERED);
  ECMP_REQUIRE(bench.create(4, 16) == Outcome::CREATED);
  const GroupSnapshot before = bench.snapshot();
  const ECMPMemberId removed = before.members[1].member;
  RemoveMemberRequest remove;
  remove.authority = bench.authority();
  remove.group = bench.group;
  remove.member = removed;
  ECMP_REQUIRE(bench.governor->remove_member(remove).outcome == Outcome::MEMBER_REMOVED);

  // "Why did bucket 4 move from A to B" has an exact answer.
  const GroupSnapshot after = bench.snapshot();
  ECMP_REQUIRE(before.assignment.owners[4] == removed);
  const std::string owner = after.assignment.owners[4].to_text();
  const std::string moved = "OWNER_REMOVED from=" + removed.to_text() + " to=" + owner;
  const std::string bucket =
      bench.governor->explain_bucket(bench.group, BucketId::from_value(4)).render();
  ECMP_CHECK(contains(bucket, "owner=" + owner));
  ECMP_CHECK(contains(bucket, moved));
  ECMP_CHECK(contains(bench.governor->explain_last_rebalance(bench.group).render(),
                      "move:" + moved + " observed=4 "));
  ECMP_CHECK(contains(bench.governor->explain_member(bench.group, removed).render(),
                      "MEMBER_WITHDRAWN"));

  // Fenced: the reason is the publisher; a direct path set has no multipath set.
  ConditionList conditions;
  ECMP_REQUIRE(bench.governor->fence_publisher(bench.publisher, bench.boot, conditions) ==
               Outcome::FENCED);
  const std::string member =
      bench.governor->explain_member(bench.group, before.members[0].member).render();
  ECMP_CHECK(contains(member, "FENCED_PUBLISHER"));
  ECMP_CHECK(!contains(member, "MULTIPATH_SET_STALE"));
}

#ifdef ECMP_CLI_EXECUTABLE

namespace {

std::filesystem::path scratch(const std::string& name) {
  const std::filesystem::path directory =
      std::filesystem::temp_directory_path() / ("ecmp-governor-contract-assignment-" + name);
  std::error_code error;
  std::filesystem::remove_all(directory, error);
  std::filesystem::create_directories(directory, error);
  return directory;
}

void write_text(const std::filesystem::path& path, const std::string& text) {
  std::ofstream out(path, std::ios::trunc | std::ios::binary);
  out << text;
}

struct Answer {
  int code = -1;
  std::string text;
};

// A real coordinator on a port of the system's choice.
struct Coordinator {
  std::optional<LocalProcess> process;
  std::uint16_t port = 0;

  Coordinator() = default;
  Coordinator(const Coordinator&) = delete;
  Coordinator& operator=(const Coordinator&) = delete;
  ~Coordinator() {
    if (process.has_value()) {
      (void)process->terminate();
    }
  }

  void start(const std::filesystem::path& directory) {
    std::string view;
    for (std::uint64_t index = 0; index < 8; ++index) {
      view += "authority " + synthetic_path_id(1000 + index).to_text() + " 1 1\n";
    }
    write_text(directory / "view.txt", view);
    LocalProcess::Options options;
    options.executable = ECMP_COORDINATOR_EXECUTABLE;
    options.arguments = {"--store", (directory / "group.store").string(), "--port", "0",
                         "--authority-view", (directory / "view.txt").string()};
    std::string error;
    process = LocalProcess::spawn(options, error);
    ECMP_REQUIRE(process.has_value());
    std::string line;
    while (port == 0 && process->read_line(line)) {
      const std::size_t at = line.find(" port=");
      if (line.rfind("ECMP_COORDINATOR_READY", 0) == 0 && at != std::string::npos) {
        port = static_cast<std::uint16_t>(std::stoul(line.substr(at + 6)));
      }
    }
    ECMP_REQUIRE(port != 0);
  }

  [[nodiscard]] Answer tool(std::vector<std::string> arguments,
                            const std::vector<std::string>& more = {}) const {
    arguments.insert(arguments.end(), {"--port", std::to_string(port)});
    arguments.insert(arguments.end(), more.begin(), more.end());
    LocalProcess::Options options;
    options.executable = ECMP_CLI_EXECUTABLE;
    options.arguments = std::move(arguments);
    std::string error;
    std::optional<LocalProcess> run = LocalProcess::spawn(options, error);
    ECMP_REQUIRE(run.has_value());
    Answer answer;
    answer.text = run->read_until_exit();
    answer.code = run->wait_for_exit();
    return answer;
  }
};

}  // namespace

ECMP_TEST(contract_assignment_view_keeps_the_newest_fact) {
  app::SyntheticUpstreamView view;
  const PathId path = synthetic_path_id(1);
  view.set_path(path, PathAuthorityGeneration::from_value(5), false);
  PathAuthorityChangeNotice notice;
  notice.path = path;
  for (const std::uint64_t generation : {std::uint64_t{4}, std::uint64_t{5}}) {
    // An old or repeated notice neither turns the view back nor permits the path.
    notice.generation = PathAuthorityGeneration::from_value(generation);
    view.on_path_authority_change(notice);
    ECMP_REQUIRE(view.observe(path).has_value());
    ECMP_CHECK_EQ(view.observe(path)->generation.value(), std::uint64_t{5});
    ECMP_CHECK(!view.observe(path)->authorized);
  }
  notice.generation = PathAuthorityGeneration::from_value(6);
  view.on_path_authority_change(notice);
  ECMP_CHECK(view.observe(path)->authorized);

  const std::filesystem::path directory = scratch("view");
  const std::string set = synthetic_multipath_set_id(1).to_text();
  const std::string member = path.to_text();
  const auto loads = [&directory](const std::string& text) {
    write_text(directory / "view.txt", text);
    app::SyntheticUpstreamView fresh;
    std::string error;
    return fresh.load(directory / "view.txt", error);
  };
  ECMP_CHECK(loads("member " + set + " " + member + "\nmultipath " + set + " 3  # late\n"));
  // Members of a set whose generation nobody stated are no evidence for generation 0.
  ECMP_CHECK(!loads("member " + set + " " + member + "\n"));
  ECMP_CHECK(!loads("authority " + member + " 1 1 0\n"));
}

ECMP_TEST(contract_assignment_tool_refuses_wrong_arguments) {
  Coordinator coordinator;
  coordinator.start(scratch("arguments"));
  std::string error;
  std::optional<EcmpClient> reader =
      EcmpClient::connect("127.0.0.1", coordinator.port, 5000, error);
  ECMP_REQUIRE(reader.has_value());
  const auto snapshot = [&reader, &error](std::uint64_t seed) {
    SnapshotResponseBody body;
    ECMP_REQUIRE(reader->snapshot(synthetic_group_id(seed), body, error));
    return body;
  };
  // Every command comes as a publisher of its own, so only its arguments can be wrong.
  const auto identity = [](std::uint64_t seed) {
    return std::vector<std::string>{"--publisher", synthetic_publisher_id(seed).to_text(),
                                    "--boot", synthetic_boot_id(seed).to_text()};
  };
  ECMP_REQUIRE(coordinator.tool({"group", "create", "--group-seed", "1"}, identity(50)).code == 0);
  // The end of that session takes the authority of the group; wait for it.
  while (!snapshot(1).snapshot.currentness.has(CurrentnessCause::FENCED_PUBLISHER)) {
  }
  const Digest before = snapshot(1).snapshot.semantic_digest;

  const std::vector<std::vector<std::string>> wrong = {
      {"member", "remove", "--group-seed", "1x", "--member-index", "0"},
      {"member", "remove", "--group-seed", "1", "--member-index", "-1"},
      {"member", "disable", "--group-seed", "1", "--member-index", "1", "--member-index", "2"},
      {"member", "disable", "--group-seed", "1", "--index", "2"},
      {"member", "disable", "--group-seed", "1"},
      {"member", "disable", "2", "--group-seed", "1", "--member-index", "2"},
      {"member", "disable", "--group-seed", "--member-index", "3"},
      {"member", "add", "--group-seed", "1", "--member-index", "18446744073709551615"},
      {"group", "create", "--group-seed", "2", "--buckets", "4294967360"},
      {"group", "create", "--group-seed", "2", "--bucket", "8"},
      {"explain", "--group-seed", "1", "--bucket", "1", "--authority"},
      {"group", "remove"},
  };
  std::uint64_t seed = 100;
  for (const std::vector<std::string>& arguments : wrong) {
    const Answer answer = coordinator.tool(arguments, identity(++seed));
    if (answer.code != 2) {
      std::string line;
      for (const std::string& argument : arguments) {
        line += argument + " ";
      }
      ::ecmp::test::report_failure(__FILE__, __LINE__, "accepted: " + line + answer.text);
    }
  }
  ECMP_CHECK_EQ(coordinator.tool({"group", "list", "--boot", synthetic_boot_id(9).to_text()}).code,
                2);
  ECMP_CHECK_EQ(
      coordinator.tool({"group", "create", "--group-seed", "2", "--buckets", "0"}, identity(99))
          .code,
      2);
  ECMP_CHECK(snapshot(1).snapshot.semantic_digest == before);
  ECMP_CHECK(!snapshot(2).found);
}

ECMP_TEST(contract_assignment_tool_commands_follow_each_other) {
  Coordinator coordinator;
  coordinator.start(scratch("commands"));
  const std::vector<std::string> group = {"--group-seed", "1"};
  ECMP_CHECK_EQ(coordinator.tool({"group", "create"}, group).code, 0);
  ECMP_CHECK_EQ(coordinator.tool({"member", "disable", "--member-index", "1"}, group).code, 0);
  const Answer revalidated = coordinator.tool({"member", "revalidate"}, group);
  ECMP_CHECK_EQ(revalidated.code, 0);
  ECMP_CHECK(contains(revalidated.text, "lifecycle=ACTIVE"));
  ECMP_CHECK_EQ(coordinator.tool({"group", "list"}).code, 0);
  ECMP_CHECK_EQ(coordinator.tool({"explain", "--bucket", "3"}, group).code, 0);

  // A refusal and a group that is not there are no success.
  const Answer refused = coordinator.tool({"member", "remove", "--member-index", "77"}, group);
  ECMP_CHECK(contains(refused.text, "outcome=UNKNOWN_MEMBER"));
  ECMP_CHECK_EQ(refused.code, 1);
  for (const std::vector<std::string>& query :
       {std::vector<std::string>{"group", "show"}, std::vector<std::string>{"snapshot"},
        std::vector<std::string>{"explain"}}) {
    const Answer missing = coordinator.tool(query, {"--group-seed", "99"});
    ECMP_CHECK(contains(missing.text, "found=0"));
    ECMP_CHECK_EQ(missing.code, 1);
  }
}

ECMP_TEST(contract_assignment_tool_reads_fence_nobody) {
  Coordinator coordinator;
  coordinator.start(scratch("reads"));
  const PublisherId publisher = synthetic_publisher_id(31);
  const WorkerBootId boot = synthetic_boot_id(31);
  const SyntheticIds ids = synthetic_ids(1);
  std::string error;
  std::optional<EcmpClient> worker =
      EcmpClient::connect("127.0.0.1", coordinator.port, 5000, error);
  ECMP_REQUIRE(worker.has_value());
  HelloResponseBody hello;
  ECMP_REQUIRE(worker->hello(hello, error));
  worker->set_publisher(publisher);
  worker->set_worker_boot(boot);
  PublisherRegistration registration;
  registration.publisher = publisher;
  registration.worker_boot = boot;
  registration.scope = AuthorityScope::for_fabric(ids.fabric);
  registration.capabilities = 3;
  registration.provenance = ids.provenance;
  RegisterPublisherResponseBody registered;
  ECMP_REQUIRE(worker->register_publisher(registration, registered, error));
  ECMP_REQUIRE(registered.outcome == Outcome::REGISTERED);

  // Naming the worker in a query must not end the worker's incarnation, and the same
  // boot can ask again.
  const std::vector<std::string> as_worker = {"--group-seed", "1", "--publisher",
                                              publisher.to_text(), "--boot", boot.to_text()};
  for (int round = 0; round < 3; ++round) {
    ECMP_CHECK(contains(coordinator.tool({"group", "show"}, as_worker).text, "found=0"));
  }
  CreateGroupRequest request;
  request.group = synthetic_group_id(1);
  request.key = synthetic_group_key(ids);
  request.cost_semantics = synthetic_cost_semantics(ids);
  request.hash_domain = ids.hash_domain;
  request.provenance = ids.provenance;
  request.bucket_count = BucketCount::make(16).value();
  request.members = synthetic_members(ids, 4, PathAuthorityGeneration::from_value(1));
  MutationResult created;
  ECMP_REQUIRE(worker->create_group(request, created, error));
  ECMP_CHECK(created.outcome == Outcome::CREATED);
}

ECMP_TEST(contract_assignment_tool_reports_lost_output) {
  // Standard output that is open for reading only takes nothing.
  const std::filesystem::path input = scratch("output") / "input.txt";
  write_text(input, "x");
  const std::string command = std::string("\"\"") + ECMP_CLI_EXECUTABLE + "\" version 1<\"" +
                              input.string() + "\" 2>nul\"";
  ECMP_CHECK_EQ(std::system(command.c_str()), 1);
}

#endif  // ECMP_CLI_EXECUTABLE
