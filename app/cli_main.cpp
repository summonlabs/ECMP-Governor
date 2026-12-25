#include <array>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <optional>
#include <random>
#include <string>
#include <utility>
#include <vector>

#include "ecmp/client.hpp"
#include "ecmp/ecmp.hpp"
#include "ecmp/version.hpp"
#include "support.hpp"

namespace {

using ecmp::app::find_option;
using ecmp::app::has_flag;
using ecmp::app::option_u64;

void usage() {
  std::printf(
      "usage: ecmp-cli <command> [options]\n"
      "\n"
      "commands:\n"
      "  version\n"
      "  store inspect --store FILE\n"
      "  group list --port N\n"
      "  group show --port N --group-seed N\n"
      "  group create --port N --group-seed N [--paths N] [--buckets N] [--min-active N]\n"
      "               [--generation N] [--multipath-set-seed N]\n"
      "  member add --port N --group-seed N --member-index N [--generation N]\n"
      "  member remove|disable|enable --port N --group-seed N --member-index N\n"
      "  member revalidate --port N --group-seed N [--paths N] [--generation N]\n"
      "  rebalance --port N --group-seed N [--paths N] [--generation N]\n"
      "  explain --port N --group-seed N [--member-index N | --bucket N |\n"
      "          --last-rebalance | --authority]\n"
      "  snapshot --port N --group-seed N\n"
      "  diff --port N --group-seed N\n"
      "\n"
      "Every command with --port also accepts --publisher HEX --boot HEX.  Only group\n"
      "create, member and rebalance register that publisher; without the pair they use a\n"
      "synthetic publisher with a fresh boot.  The coordinator fences the boot when the\n"
      "command ends, so a boot serves one such command.\n"
      "\n"
      "Exit codes: 0 done, 1 refused, failed or not found, 2 wrong usage.\n"
      "\n"
      "Synthetic fixtures are derived deterministically from the seeds, so the CLI,\n"
      "the worker and the examples address exactly the same identities.\n");
}

// What one command accepts.  Everything is checked before the coordinator is contacted.
struct Shape {
  std::string command;
  std::string sub;
  std::vector<std::string> required;
  std::vector<std::string> optional;
  std::vector<std::string> flags;
};

const std::vector<Shape>& shapes() {
  static const std::vector<Shape> all = {
      {"version", "", {}, {}, {}},
      {"store", "inspect", {"--store"}, {}, {}},
      {"group", "list", {"--port"}, {}, {}},
      {"group", "show", {"--port", "--group-seed"}, {}, {}},
      {"group",
       "create",
       {"--port", "--group-seed"},
       {"--paths", "--buckets", "--min-active", "--generation", "--multipath-set-seed"},
       {}},
      {"member", "add", {"--port", "--group-seed", "--member-index"}, {"--generation"}, {}},
      {"member", "remove", {"--port", "--group-seed", "--member-index"}, {}, {}},
      {"member", "disable", {"--port", "--group-seed", "--member-index"}, {}, {}},
      {"member", "enable", {"--port", "--group-seed", "--member-index"}, {}, {}},
      {"member", "revalidate", {"--port", "--group-seed"}, {"--paths", "--generation"}, {}},
      {"rebalance", "", {"--port", "--group-seed"}, {"--paths", "--generation"}, {}},
      {"explain",
       "",
       {"--port", "--group-seed"},
       {"--member-index", "--bucket"},
       {"--last-rebalance", "--authority"}},
      {"snapshot", "", {"--port", "--group-seed"}, {}, {}},
      {"diff", "", {"--port", "--group-seed"}, {}, {}},
  };
  return all;
}

struct Range {
  const char* option;
  std::uint64_t minimum;
  std::uint64_t maximum;
};

constexpr std::uint64_t kMemberSeedBase = 2000;
constexpr std::uint64_t kPathSeedBase = 1000;
constexpr std::uint64_t kAny = 0xFFFFFFFFFFFFFFFFull;

constexpr std::array<Range, 9> kRanges = {{
    {"--port", 1, 65535},
    {"--group-seed", 0, kAny},
    {"--paths", 0, ecmp::kAbsoluteMaxBuckets},
    {"--buckets", 1, ecmp::kAbsoluteMaxBuckets},
    {"--min-active", 0, 0xFFFFFFFFull},
    {"--generation", 0, kAny},
    {"--multipath-set-seed", 0, kAny},
    {"--member-index", 0, kAny - kMemberSeedBase},
    {"--bucket", 0, 0xFFFFFFFFull},
}};

// Returns an empty string when the arguments fit the command, or what is wrong.
std::string check_command(const std::vector<std::string>& arguments) {
  const std::string sub = arguments.size() > 1 ? arguments[1] : "";
  const Shape* shape = nullptr;
  bool known = false;
  for (const Shape& candidate : shapes()) {
    if (candidate.command == arguments[0]) {
      known = true;
      if (candidate.sub.empty() || candidate.sub == sub) {
        shape = &candidate;
        break;
      }
    }
  }
  if (shape == nullptr) {
    return known ? "unknown_" + arguments[0] + "_command" : "unknown_command";
  }
  std::vector<std::string> options = shape->required;
  options.insert(options.end(), shape->optional.begin(), shape->optional.end());
  const bool connects = !shape->required.empty() && shape->required.front() == "--port";
  if (connects) {
    options.insert(options.end(), {"--publisher", "--boot"});
  }
  std::string problem = ecmp::app::check_arguments(arguments, shape->sub.empty() ? 1 : 2, options,
                                                   shape->flags);
  if (!problem.empty()) {
    return problem;
  }
  for (const std::string& name : shape->required) {
    if (!find_option(arguments, name).has_value()) {
      return name == "--store" ? "store_required" : "missing_option:" + name;
    }
  }
  for (const Range& range : kRanges) {
    (void)option_u64(arguments, range.option, 0, range.minimum, range.maximum);
  }
  if (find_option(arguments, "--publisher").has_value() !=
      find_option(arguments, "--boot").has_value()) {
    return "publisher_and_boot_belong_together";
  }
  if (connects && find_option(arguments, "--publisher").has_value() &&
      (!ecmp::PublisherId::parse(*find_option(arguments, "--publisher")).has_value() ||
       !ecmp::WorkerBootId::parse(*find_option(arguments, "--boot")).has_value())) {
    return "malformed publisher or boot identity";
  }
  if (arguments[0] == "explain" &&
      (find_option(arguments, "--member-index").has_value() ? 1 : 0) +
              (find_option(arguments, "--bucket").has_value() ? 1 : 0) +
              (has_flag(arguments, "--last-rebalance") ? 1 : 0) +
              (has_flag(arguments, "--authority") ? 1 : 0) >
          1) {
    return "one subject to explain at a time";
  }
  return {};
}

// The coordinator fences a boot for the rest of the epoch when its session ends, so
// every command that registers is an incarnation of its own.
ecmp::WorkerBootId fresh_boot() {
  std::random_device entropy;
  std::array<std::uint8_t, ecmp::WorkerBootId::kByteCount> raw{};
  for (std::uint8_t& byte : raw) {
    byte = static_cast<std::uint8_t>(entropy() & 0xFFu);
  }
  raw[0] = static_cast<std::uint8_t>(raw[0] | 1u);  // never nil
  return ecmp::WorkerBootId::from_bytes(raw);
}

struct Session {
  ecmp::EcmpClient client;
  ecmp::SyntheticIds ids;
  ecmp::ECMPGroupId group;
  ecmp::GroupKey key;
  ecmp::AuthorityContext authority;
};

// A command that only reads does not register: the end of a registered session fences
// the boot and takes the live authority from the groups that are bound to it.
std::optional<Session> open_session(const std::vector<std::string>& arguments, bool registers,
                                    std::string& error) {
  Session session;
  std::optional<ecmp::EcmpClient> client = ecmp::EcmpClient::connect(
      "127.0.0.1", static_cast<std::uint16_t>(option_u64(arguments, "--port", 0)), 5000, error);
  if (!client.has_value()) {
    return std::nullopt;
  }
  session.client = std::move(*client);
  ecmp::HelloResponseBody hello;
  if (!session.client.hello(hello, error)) {
    return std::nullopt;
  }
  const std::uint64_t group_seed = option_u64(arguments, "--group-seed", 1);
  session.ids = ecmp::synthetic_ids(group_seed);
  session.group = ecmp::synthetic_group_id(group_seed);
  session.key = ecmp::synthetic_group_key(session.ids);
  if (!registers) {
    return session;
  }

  ecmp::PublisherId publisher = ecmp::synthetic_publisher_id(9001);
  ecmp::WorkerBootId boot = fresh_boot();
  if (find_option(arguments, "--publisher").has_value()) {
    publisher = ecmp::PublisherId::parse(*find_option(arguments, "--publisher")).value();
    boot = ecmp::WorkerBootId::parse(*find_option(arguments, "--boot")).value();
  }
  session.client.set_publisher(publisher);
  session.client.set_worker_boot(boot);

  ecmp::PublisherRegistration registration;
  registration.publisher = publisher;
  registration.worker_boot = boot;
  registration.scope = ecmp::AuthorityScope::for_fabric(session.ids.fabric);
  registration.capabilities = 3;
  registration.provenance = session.ids.provenance;
  ecmp::RegisterPublisherResponseBody registration_result;
  if (!session.client.register_publisher(registration, registration_result, error)) {
    return std::nullopt;
  }
  if (!ecmp::is_acceptance(registration_result.outcome)) {
    error = std::string("registration rejected: ") +
            std::string(ecmp::to_string(registration_result.outcome));
    return std::nullopt;
  }
  session.authority.epoch = hello.epoch;
  session.authority.publisher = publisher;
  session.authority.worker_boot = boot;
  session.authority.scope = registration.scope;
  return session;
}

// Prints the answer and returns the exit code: a refusal is not a success.
int print_result(const ecmp::MutationResult& result) {
  std::printf("outcome=%s\n", std::string(ecmp::to_string(result.outcome)).c_str());
  if (result.group.has_value()) {
    std::printf("group=%s lifecycle=%s currentness=%s\n", result.group->id.to_text().c_str(),
                std::string(ecmp::to_string(result.group->lifecycle)).c_str(),
                result.group->currentness.render().c_str());
    std::printf("membership_generation=%llu assignment_generation=%llu authority_generation=%llu\n",
                static_cast<unsigned long long>(result.group->membership_generation.value()),
                static_cast<unsigned long long>(result.group->assignment_generation.value()),
                static_cast<unsigned long long>(result.group->authority_generation.value()));
    std::printf("declared_members=%u active_members=%u bucket_count=%u\n",
                result.group->declared_members, result.group->active_members,
                result.group->bucket_count.value());
    std::printf("semantic_digest=%s\n", result.group->semantic_digest.to_text().c_str());
  }
  if (result.plan.has_value()) {
    std::printf("plan=%s\n", result.plan->to_text().c_str());
  }
  for (const ecmp::Condition& condition : result.conditions.entries()) {
    std::printf("condition=%s\n", condition.render().c_str());
  }
  return ecmp::is_acceptance(result.outcome) ? 0 : 1;
}

std::vector<ecmp::MemberSpec> members_from(const std::vector<std::string>& arguments,
                                           const ecmp::SyntheticIds& ids) {
  const std::uint64_t paths = option_u64(arguments, "--paths", 4);
  const std::uint64_t generation = option_u64(arguments, "--generation", 1);
  return ecmp::synthetic_members(ids, static_cast<std::uint32_t>(paths),
                                 ecmp::PathAuthorityGeneration::from_value(generation),
                                 kPathSeedBase, kMemberSeedBase);
}

int command_version() {
  std::fputs(ecmp::version_report().c_str(), stdout);
  return 0;
}

int command_store_inspect(const std::vector<std::string>& arguments) {
  const std::optional<std::string> store = find_option(arguments, "--store");
  const ecmp::UnknownPathAuthorityView path_view;
  const ecmp::UnknownMultipathSetView multipath_view;
  ecmp::EcmpGovernor governor(ecmp::GovernorLimits{}, ecmp::CoordinatorEpoch::from_value(1),
                              &path_view, &multipath_view);
  const ecmp::LoadReport report = governor.load(*store);
  if (!report.ok) {
    std::printf("ECMP_CLI_ERROR detail=%s outcome=%s\n", report.detail.c_str(),
                std::string(ecmp::to_string(report.outcome)).c_str());
    return 1;
  }
  std::printf("store=%s stored_epoch=%llu groups=%u recovered=%s\n", store->c_str(),
              static_cast<unsigned long long>(report.stored_epoch.value()), report.groups_loaded,
              report.detail.c_str());
  for (const ecmp::GroupSummary& summary : governor.list_groups()) {
    std::printf("group=%s lifecycle=%s currentness=%s declared=%u active=%u buckets=%u "
                "membership=%llu assignment=%llu semantic_digest=%s\n",
                summary.id.to_text().c_str(),
                std::string(ecmp::to_string(summary.lifecycle)).c_str(),
                summary.currentness.render().c_str(), summary.declared_members,
                summary.active_members, summary.bucket_count.value(),
                static_cast<unsigned long long>(summary.membership_generation.value()),
                static_cast<unsigned long long>(summary.assignment_generation.value()),
                summary.semantic_digest.to_text().c_str());
  }
  std::vector<ecmp::Condition> problems;
  if (!governor.check_invariants(problems)) {
    for (const ecmp::Condition& problem : problems) {
      std::printf("invariant_problem=%s\n", problem.render().c_str());
    }
    return 1;
  }
  std::printf("invariants=ok\n");
  return 0;
}

int command_group(Session& active, const std::vector<std::string>& arguments, std::string& error) {
  const std::string sub = arguments.size() > 1 ? arguments[1] : "";
  if (sub == "list") {
    ecmp::ListGroupsResponseBody body;
    if (!active.client.list_groups(body, error)) {
      std::printf("ECMP_CLI_ERROR detail=%s\n", error.c_str());
      return 1;
    }
    std::printf("groups=%u\n", static_cast<unsigned>(body.groups.size()));
    for (const ecmp::GroupSummary& summary : body.groups) {
      std::printf("group=%s lifecycle=%s declared=%u active=%u membership=%llu assignment=%llu "
                  "semantic_digest=%s\n",
                  summary.id.to_text().c_str(),
                  std::string(ecmp::to_string(summary.lifecycle)).c_str(),
                  summary.declared_members, summary.active_members,
                  static_cast<unsigned long long>(summary.membership_generation.value()),
                  static_cast<unsigned long long>(summary.assignment_generation.value()),
                  summary.semantic_digest.to_text().c_str());
    }
    return 0;
  }
  if (sub == "create") {
    ecmp::CreateGroupRequest request;
    request.authority = active.authority;
    request.group = active.group;
    request.key = active.key;
    request.cost_semantics = ecmp::synthetic_cost_semantics(active.ids, 1);
    request.hash_domain = active.ids.hash_domain;
    request.provenance = active.ids.provenance;
    request.bucket_count =
        ecmp::BucketCount::make(static_cast<std::uint32_t>(option_u64(arguments, "--buckets", 64)))
            .value();
    request.min_active_members =
        static_cast<std::uint32_t>(option_u64(arguments, "--min-active", 2));
    request.members = members_from(arguments, active.ids);
    if (find_option(arguments, "--multipath-set-seed").has_value()) {
      request.source = ecmp::MembershipSource::MULTIPATH_FABRIC;
      request.multipath_set = ecmp::synthetic_multipath_set_id(
          option_u64(arguments, "--multipath-set-seed", 0));
      request.multipath_generation = ecmp::MultipathSetGeneration::from_value(1);
    }
    ecmp::MutationResult result;
    if (!active.client.create_group(request, result, error)) {
      std::printf("ECMP_CLI_ERROR detail=%s\n", error.c_str());
      return 1;
    }
    return print_result(result);
  }
  if (sub == "show") {
    ecmp::SnapshotResponseBody body;
    if (!active.client.snapshot(active.group, body, error)) {
      std::printf("ECMP_CLI_ERROR detail=%s\n", error.c_str());
      return 1;
    }
    std::printf("found=%d\n", body.found ? 1 : 0);
    if (!body.found) {
      return 1;
    }
    std::printf("group=%s lifecycle=%s currentness=%s source=%s\n",
                body.snapshot.id.to_text().c_str(),
                std::string(ecmp::to_string(body.snapshot.lifecycle)).c_str(),
                body.snapshot.currentness.render().c_str(),
                std::string(ecmp::to_string(body.snapshot.source)).c_str());
    std::printf("membership_generation=%llu assignment_generation=%llu authority_generation=%llu "
                "bucket_count=%u min_active=%u\n",
                static_cast<unsigned long long>(body.snapshot.membership_generation.value()),
                static_cast<unsigned long long>(body.snapshot.assignment_generation.value()),
                static_cast<unsigned long long>(body.snapshot.authority_generation.value()),
                body.snapshot.bucket_count.value(), body.snapshot.min_active_members);
    std::printf("canonical_cost=%s semantic_digest=%s assignment_digest=%s membership_digest=%s\n",
                body.snapshot.canonical_cost.to_text().c_str(),
                body.snapshot.semantic_digest.to_text().c_str(),
                body.snapshot.assignment_digest.to_text().c_str(),
                body.snapshot.membership_digest.to_text().c_str());
    for (const ecmp::MemberRecord& record : body.snapshot.members) {
      std::printf("member=%s path=%s state=%s enabled=%d declared=%d path_authority=%llu "
                  "owned_buckets=%u\n",
                  record.member.to_text().c_str(), record.path.to_text().c_str(),
                  std::string(ecmp::to_string(record.state)).c_str(),
                  record.administratively_enabled ? 1 : 0, record.declared ? 1 : 0,
                  static_cast<unsigned long long>(record.path_authority.value()),
                  body.snapshot.assignment.owned_bucket_count(record.member));
    }
    for (std::size_t bucket = 0; bucket < body.snapshot.assignment.owners.size(); ++bucket) {
      std::printf("bucket=%u owner=%s\n", static_cast<unsigned>(bucket),
                  body.snapshot.assignment.owners[bucket].is_nil()
                      ? "-"
                      : body.snapshot.assignment.owners[bucket].to_text().c_str());
    }
    return 0;
  }
  std::printf("ECMP_CLI_ERROR detail=unknown_group_command\n");
  return 2;
}

int command_member(Session& active, const std::vector<std::string>& arguments, std::string& error) {
  const std::string sub = arguments.size() > 1 ? arguments[1] : "";
  const std::uint64_t index = option_u64(arguments, "--member-index", 0);
  const ecmp::ECMPMemberId member = ecmp::synthetic_member_id(kMemberSeedBase + index);
  ecmp::MutationResult result;
  bool ok = false;
  if (sub == "add") {
    ecmp::AddMemberRequest request;
    request.authority = active.authority;
    request.group = active.group;
    request.member = ecmp::synthetic_member_spec(
        active.ids, kMemberSeedBase + index, kPathSeedBase + index,
        ecmp::PathAuthorityGeneration::from_value(option_u64(arguments, "--generation", 1)));
    ok = active.client.add_member(request, result, error);
  } else if (sub == "remove") {
    ecmp::RemoveMemberRequest request;
    request.authority = active.authority;
    request.group = active.group;
    request.member = member;
    ok = active.client.remove_member(request, result, error);
  } else if (sub == "disable" || sub == "enable") {
    ecmp::SetMemberEnabledRequest request;
    request.authority = active.authority;
    request.group = active.group;
    request.member = member;
    request.enabled = sub == "enable";
    ok = active.client.set_member_enabled(request, result, error);
  } else if (sub == "revalidate") {
    ecmp::RevalidateGroupRequest request;
    request.authority = active.authority;
    request.group = active.group;
    const std::uint64_t paths = option_u64(arguments, "--paths", 4);
    for (std::uint64_t position = 0; position < paths; ++position) {
      ecmp::MemberRevalidation update;
      update.member = ecmp::synthetic_member_id(kMemberSeedBase + position);
      update.path_authority =
          ecmp::PathAuthorityGeneration::from_value(option_u64(arguments, "--generation", 1));
      request.members.push_back(update);
    }
    ok = active.client.revalidate_group(request, result, error);
  } else {
    std::printf("ECMP_CLI_ERROR detail=unknown_member_command\n");
    return 2;
  }
  if (!ok) {
    std::printf("ECMP_CLI_ERROR detail=%s\n", error.c_str());
    return 1;
  }
  return print_result(result);
}

int run(const std::vector<std::string>& arguments) {
  if (arguments.empty() || has_flag(arguments, "--help")) {
    usage();
    return arguments.empty() ? 2 : 0;
  }
  const std::string command = arguments[0];
  try {
    const std::string problem = check_command(arguments);
    if (!problem.empty()) {
      std::printf("ECMP_CLI_ERROR detail=%s\n", problem.c_str());
      return 2;
    }
    if (command == "version") {
      return command_version();
    }
    if (command == "store") {
      return command_store_inspect(arguments);
    }
    std::string error;
    const bool registers = (command == "group" && arguments[1] == "create") ||
                           command == "member" || command == "rebalance";
    std::optional<Session> session = open_session(arguments, registers, error);
    if (!session.has_value()) {
      std::printf("ECMP_CLI_ERROR detail=%s\n", error.c_str());
      return 1;
    }
    Session& active = *session;

    if (command == "group") {
      return command_group(active, arguments, error);
    }
    if (command == "member") {
      return command_member(active, arguments, error);
    }
    if (command == "rebalance") {
      ecmp::RebalancePlanRequest plan;
      plan.authority = active.authority;
      plan.group = active.group;
      plan.target_members = members_from(arguments, active.ids);
      ecmp::MutationResult planned;
      if (!active.client.plan_rebalance(plan, planned, error)) {
        std::printf("ECMP_CLI_ERROR detail=%s\n", error.c_str());
        return 1;
      }
      if (print_result(planned) != 0 || !planned.plan.has_value()) {
        return 1;
      }
      ecmp::RebalanceCommitRequest commit;
      commit.authority = active.authority;
      commit.group = active.group;
      commit.plan = *planned.plan;
      ecmp::MutationResult committed;
      if (!active.client.commit_rebalance(commit, committed, error)) {
        std::printf("ECMP_CLI_ERROR detail=%s\n", error.c_str());
        return 1;
      }
      return print_result(committed);
    }
    if (command == "explain" || command == "diff") {
      ecmp::ExplainRequest request;
      request.group = active.group;
      request.kind = command == "diff" ? ecmp::ExplainKind::LAST_REBALANCE : ecmp::ExplainKind::GROUP;
      if (has_flag(arguments, "--last-rebalance")) {
        request.kind = ecmp::ExplainKind::LAST_REBALANCE;
      } else if (has_flag(arguments, "--authority")) {
        request.kind = ecmp::ExplainKind::AUTHORITY;
      } else if (find_option(arguments, "--member-index").has_value()) {
        request.kind = ecmp::ExplainKind::MEMBER;
        request.member = ecmp::synthetic_member_id(
            kMemberSeedBase + option_u64(arguments, "--member-index", 0));
      } else if (find_option(arguments, "--bucket").has_value()) {
        request.kind = ecmp::ExplainKind::BUCKET;
        request.bucket = ecmp::BucketId::from_value(
            static_cast<std::uint32_t>(option_u64(arguments, "--bucket", 0)));
      }
      ecmp::ExplainResponseBody body;
      if (!active.client.explain(request, body, error)) {
        std::printf("ECMP_CLI_ERROR detail=%s\n", error.c_str());
        return 1;
      }
      std::printf("found=%d\n", body.found ? 1 : 0);
      std::fputs(body.text.c_str(), stdout);
      return body.found ? 0 : 1;
    }
    if (command == "snapshot") {
      ecmp::SnapshotResponseBody body;
      if (!active.client.snapshot(active.group, body, error)) {
        std::printf("ECMP_CLI_ERROR detail=%s\n", error.c_str());
        return 1;
      }
      std::printf("found=%d semantic_digest=%s assignment_digest=%s membership_digest=%s\n",
                  body.found ? 1 : 0, body.snapshot.semantic_digest.to_text().c_str(),
                  body.snapshot.assignment_digest.to_text().c_str(),
                  body.snapshot.membership_digest.to_text().c_str());
      return body.found ? 0 : 1;
    }
    std::printf("ECMP_CLI_ERROR detail=unknown_command\n");
    return 2;
  } catch (const std::exception& exception) {
    std::printf("ECMP_CLI_ERROR detail=exception:%s\n", exception.what());
    return 1;
  }
}

}  // namespace

int main(int argc, char** argv) {
  std::vector<std::string> arguments;
  for (int index = 1; index < argc; ++index) {
    arguments.emplace_back(argv[index]);
  }
  const int code = run(arguments);
  if (std::fflush(stdout) != 0 || std::ferror(stdout) != 0) {
    std::fputs("ECMP_CLI_ERROR detail=output_not_written\n", stderr);
    return code == 0 ? 1 : code;
  }
  return code;
}
