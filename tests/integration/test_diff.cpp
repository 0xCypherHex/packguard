// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 4C end to end: `packguard diff` over the upgrade pairs, through two
// complete sandboxed Worker A + Worker B runs, the coverage gate of both
// packages, the supervisor-side diff engine, the diff assessment and the
// reporters.

#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <tuple>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/orchestrator/pipeline.hpp>
#include <packguard/reporting/json_reporter.hpp>
#include <packguard/reporting/sarif_reporter.hpp>
#include <packguard/sandbox/backend.hpp>

#include "integration_support.hpp"
#include "json_schema_validator.hpp"

using namespace packguard;
using namespace packguard::sandbox;
namespace fs = std::filesystem;

namespace {

const fs::path& upgrade_dir() {
  static test::TempDir dir;
  static const bool written = [] {
    for (const auto& f : corpus::upgrade_corpus()) {
      test::write_file(dir / f.name, f.bytes, 0644);
    }
    for (const auto& f : corpus::standard_corpus()) {
      if (f.name == "postinst-perl.deb" || f.name == "bomb.deb") {
        test::write_file(dir / f.name, f.bytes, 0644);
      }
    }
    fs::permissions(dir.path(), fs::perms::owner_all | fs::perms::group_read |
                                    fs::perms::group_exec | fs::perms::others_read |
                                    fs::perms::others_exec);
    return true;
  }();
  static_cast<void>(written);
  return dir.path();
}

struct DiffRun {
  explicit DiffRun(rules::Policy p = {}) : policy(std::move(p)) {
    policy.sandbox = test::test_sandbox_settings();
    BackendConfig config;
    config.profile = policy.profile;
    config.sandbox = policy.sandbox;
    config.workspace_base = workspaces.path();
    pipeline = std::make_unique<orchestrator::Pipeline>(
        policy, std::make_unique<SandboxedAnalysisBackend>(std::move(config)));
  }

  orchestrator::ScanResult diff(const std::string& old_name, const std::string& new_name) {
    return pipeline->diff(upgrade_dir() / old_name, upgrade_dir() / new_name,
                          orchestrator::ScanOptions{});
  }

  [[nodiscard]] bool workspaces_empty() const { return fs::is_empty(workspaces.path()); }

  rules::Policy policy;
  test::TempDir workspaces;
  std::unique_ptr<orchestrator::Pipeline> pipeline;
};

const rules::ScoredFinding* find(const reporting::ScanReport& r, std::string_view rule,
                                 rules::DeltaKind kind) {
  for (const auto& sf : r.assessment.findings) {
    if (sf.finding.rule_id == rule && sf.delta.has_value() && sf.delta->kind == kind) {
      return &sf;
    }
  }
  return nullptr;
}

nlohmann::json load_schema() {
  std::ifstream in(fs::path(PACKGUARD_SOURCE_DIR) / "schema" / "report-1.0.schema.json");
  REQUIRE(in.good());
  return nlohmann::json::parse(in);
}

}  // namespace

TEST_CASE("Upgrade pairs give exact diff exit codes", "[diff][backend][pipeline]") {
  DiffRun run;
  constexpr const char* v1 = "upgrade-clean-v1.deb";
  const std::vector<std::tuple<std::string, std::string, ExitCode>> pairs = {
      {v1, "upgrade-clean-v2.deb", ExitCode::Clean},
      {v1, "upgrade-download-v2.deb", ExitCode::Critical},
      {v1, "upgrade-setuid-v2.deb", ExitCode::High},
      {v1, "upgrade-execstack-v2.deb", ExitCode::High},
      {v1, "upgrade-nopie-v2.deb", ExitCode::High},
      {"upgrade-unchanged-v1.deb", "upgrade-unchanged-v2.deb", ExitCode::Clean},
      {"upgrade-unchanged-v1.deb", "upgrade-escalated-v2.deb", ExitCode::Critical},
      {"upgrade-unchanged-v1.deb", "upgrade-clean-v2.deb", ExitCode::Clean},
      {v1, "upgrade-perl-v2.deb", ExitCode::Clean},
      {v1, "upgrade-persistence-v2.deb", ExitCode::Medium},
      {v1, "upgrade-renamed-v2.deb", ExitCode::Medium},
      {"upgrade-clean-v2.deb", v1, ExitCode::Medium},
      {v1, v1, ExitCode::Clean},
      {"upgrade-clean-v1.pkg.tar.zst", "upgrade-install-v2.pkg.tar.zst", ExitCode::High},
  };
  for (const auto& [old_name, new_name, expected] : pairs) {
    INFO(old_name << " -> " << new_name);
    auto r = run.diff(old_name, new_name);
    REQUIRE(r.has_value());
    REQUIRE(r->diff.has_value());
    CHECK(r->assessment.exit_code == expected);
    CHECK(r->target.kind == ArtifactKind::PackageDiff);
    CHECK(r->target.package_name.has_value());
  }
  CHECK(run.workspaces_empty());
}

TEST_CASE("A clean upgrade reports its attack surface and no findings", "[diff][backend]") {
  DiffRun run;
  auto r = run.diff("upgrade-clean-v1.deb", "upgrade-clean-v2.deb");
  REQUIRE(r.has_value());
  const reporting::DiffReport& d = *r->diff;
  CHECK(r->assessment.findings.empty());
  CHECK(d.metadata.order == diff::VersionOrder::Newer);
  CHECK(d.metadata.baseline_version == "1.0-1");
  CHECK(d.metadata.candidate_version == "2.0-1");
  // Worker A parsed the relations of both control files.
  REQUIRE(d.metadata.relations.size() == 1);
  CHECK(d.metadata.relations[0].field == ingestion::RelationField::Depends);
  CHECK(d.metadata.relations[0].added ==
        std::vector<std::string>{"libc6 (>= 2.36)", "zlib1g (>= 1:1.2.0)"});
  CHECK(d.metadata.relations[0].removed == std::vector<std::string>{"libc6 (>= 2.34)"});
  // The rebuilt binary: modified, still hardened; the postinst: modified.
  REQUIRE(d.surface.elf_objects.items.size() == 1);
  CHECK(d.surface.elf_objects.items[0].change == diff::ChangeKind::Modified);
  CHECK(d.surface.elf_objects.items[0].kind == analyzers::ElfObjectKind::PieExecutable);
  CHECK(d.surface.elf_regressions.empty());
  REQUIRE(d.surface.scripts.items.size() == 1);
  CHECK(d.surface.scripts.items[0].change == diff::ChangeKind::Modified);
  CHECK(d.surface.entries.added == 1);  // the changelog
  CHECK(d.counts == rules::DeltaCounts{});
}

TEST_CASE("Introduced risks are added findings and attack-surface items", "[diff][backend]") {
  DiffRun run;
  SECTION("a download in the postinst") {
    auto r = run.diff("upgrade-clean-v1.deb", "upgrade-download-v2.deb");
    REQUIRE(r.has_value());
    const auto* net = find(*r, "AST-NET-001", rules::DeltaKind::Added);
    REQUIRE(net != nullptr);
    CHECK(net->finding.severity == Severity::Critical);
    CHECK(net->finding.artifact_path == "control/postinst");
    CHECK(net->finding.artifact_sha256 ==
          sha256_buffer(corpus::scripts::upgrade_download_postinst()).value());
  }
  SECTION("a setuid bit") {
    auto r = run.diff("upgrade-clean-v1.deb", "upgrade-setuid-v2.deb");
    REQUIRE(r.has_value());
    REQUIRE(find(*r, "FS-PERM-001", rules::DeltaKind::Added) != nullptr);
    REQUIRE(r->diff->surface.privileged.items.size() == 1);
    const auto& p = r->diff->surface.privileged.items[0];
    CHECK(p.path == "data/usr/bin/hello");
    CHECK(p.baseline_mode == 0755U);
    CHECK(p.candidate_mode == 04755U);
    CHECK(p.privilege == "setuid root");
  }
  SECTION("an executable stack") {
    auto r = run.diff("upgrade-clean-v1.deb", "upgrade-execstack-v2.deb");
    REQUIRE(r.has_value());
    const auto* reg = find(*r, "DIFF-ELF-001", rules::DeltaKind::Added);
    REQUIRE(reg != nullptr);
    CHECK(reg->finding.severity == Severity::High);
    CHECK(reg->finding.category == Category::Diff);
    CHECK(reg->finding.artifact_sha256 ==
          sha256_buffer(corpus::elf_fixtures::exec_stack()).value());
    CHECK(find(*r, "ELF-HARD-001", rules::DeltaKind::Added) != nullptr);
    REQUIRE(r->diff->surface.elf_regressions.items.size() == 1);
    CHECK(r->diff->surface.elf_regressions.items[0].lost[0].starts_with("NX"));
  }
  SECTION("no PIE") {
    auto r = run.diff("upgrade-clean-v1.deb", "upgrade-nopie-v2.deb");
    REQUIRE(r.has_value());
    const auto* reg = find(*r, "DIFF-ELF-001", rules::DeltaKind::Added);
    REQUIRE(reg != nullptr);
    CHECK(reg->finding.evidence.find("lost PIE") != std::string::npos);
    CHECK(r->diff->surface.elf_regressions.items[0].candidate_kind ==
          analyzers::ElfObjectKind::Executable);
  }
  SECTION("new persistence the package scan accepts") {
    auto r = run.diff("upgrade-clean-v1.deb", "upgrade-persistence-v2.deb");
    REQUIRE(r.has_value());
    CHECK(r->diff->surface.persistence.items.size() == 3);
    CHECK(r->diff->counts.added == 3);
    CHECK(r->assessment.max_severity == Severity::Medium);
  }
  CHECK(run.workspaces_empty());
}

TEST_CASE("Pre-existing findings are unchanged; escalations are counted", "[diff][backend]") {
  DiffRun run;
  auto same = run.diff("upgrade-unchanged-v1.deb", "upgrade-unchanged-v2.deb");
  REQUIRE(same.has_value());
  CHECK(same->assessment.exit_code == ExitCode::Clean);
  CHECK(same->diff->counts == rules::DeltaCounts{0, 0, 2, 0, 0});
  const auto* net = find(*same, "AST-NET-001", rules::DeltaKind::Unchanged);
  REQUIRE(net != nullptr);
  CHECK(net->finding.location->line == 5);
  CHECK(net->delta->baseline_location->line == 3);
  const auto* elf = find(*same, "ELF-HARD-001", rules::DeltaKind::Unchanged);
  REQUIRE(elf != nullptr);
  CHECK(elf->delta->baseline_sha256 != elf->finding.artifact_sha256);  // rebuilt binary

  auto up = run.diff("upgrade-unchanged-v1.deb", "upgrade-escalated-v2.deb");
  REQUIRE(up.has_value());
  CHECK(up->assessment.exit_code == ExitCode::Critical);
  const auto* escalated = find(*up, "ELF-HARD-001", rules::DeltaKind::Escalated);
  REQUIRE(escalated != nullptr);
  CHECK(escalated->finding.severity == Severity::High);
  CHECK(escalated->delta->baseline_severity == Severity::Medium);
  CHECK(find(*up, "FS-PERM-001", rules::DeltaKind::Added) != nullptr);
  CHECK(find(*up, "AST-NET-001", rules::DeltaKind::Unchanged) != nullptr);

  auto fixed = run.diff("upgrade-unchanged-v1.deb", "upgrade-clean-v2.deb");
  REQUIRE(fixed.has_value());
  CHECK(fixed->assessment.exit_code == ExitCode::Clean);
  CHECK(fixed->diff->counts.resolved == 2);
  CHECK(find(*fixed, "ELF-HARD-001", rules::DeltaKind::Resolved) != nullptr);
}

TEST_CASE("The coverage gate of either package fails the diff closed", "[diff][backend][gate]") {
  DiffRun run;
  SECTION("an unanalysable Python postinst in the candidate") {
    auto r = run.diff("upgrade-clean-v1.deb", "upgrade-python-v2.deb");
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::InternalAnalyzerUnavailable);
    CHECK(r.error().exit_code() == ExitCode::SecurityAbort);
    const std::string& m = r.error().error.message;
    CHECK(m.find("package diff analysis is not available") != std::string::npos);
    CHECK(m.find("candidate (new) package: control/postinst") != std::string::npos);
    CHECK(m.find("baseline (old) package:") == std::string::npos);
    CHECK(m.find("NOT fully verified") != std::string::npos);
  }
  SECTION("unverifiable Perl in the baseline") {
    auto r = run.diff("postinst-perl.deb", "upgrade-clean-v2.deb");
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::InternalAnalyzerUnavailable);
    CHECK(r.error().error.message.find("baseline (old) package: control/postinst") !=
          std::string::npos);
  }
  SECTION("a decompression bomb on either side") {
    for (const auto& [old_name, new_name, side] :
         {std::tuple{"upgrade-clean-v1.deb", "bomb.deb", "candidate (new) package"},
          std::tuple{"bomb.deb", "upgrade-clean-v1.deb", "baseline (old) package"}}) {
      INFO(old_name << " -> " << new_name);
      auto r = run.diff(old_name, new_name);
      REQUIRE_FALSE(r.has_value());
      CHECK(r.error().error.code == ErrorCode::ContainerDecompressionBomb);
      CHECK(r.error().exit_code() == ExitCode::SecurityAbort);
      CHECK(r.error().error.message.starts_with(side));
    }
  }
  CHECK(run.workspaces_empty());
}

TEST_CASE("Diff findings are allow-listed by the new member's digest", "[diff][backend]") {
  rules::Policy policy;
  policy.allowlist.push_back(rules::AllowlistEntry{
      "DIFF-ELF-001", sha256_buffer(corpus::elf_fixtures::exec_stack()).value(),
      std::string("packguard-fixture"), "reviewed"});
  DiffRun run{policy};
  auto r = run.diff("upgrade-clean-v1.deb", "upgrade-execstack-v2.deb");
  REQUIRE(r.has_value());
  CHECK(r->assessment.exit_code == ExitCode::Medium);  // ELF-HARD-001 still counts
  const auto* reg = find(*r, "DIFF-ELF-001", rules::DeltaKind::Added);
  REQUIRE(reg != nullptr);
  CHECK(reg->suppressed());
  CHECK(r->diff->counts.suppressed == 1);
}

TEST_CASE("Workers report one ELF summary per ELF candidate", "[diff][backend][elf]") {
  BackendConfig config;
  config.sandbox = test::test_sandbox_settings();
  test::TempDir workspaces;
  config.workspace_base = workspaces.path();
  SandboxedAnalysisBackend backend(config);
  for (const auto& [name, kind, weaknesses] :
       {std::tuple{"upgrade-clean-v1.deb", analyzers::ElfObjectKind::PieExecutable, 0U},
        std::tuple{"upgrade-execstack-v2.deb", analyzers::ElfObjectKind::PieExecutable,
                   bit(analyzers::ElfWeakness::ExecutableStack)},
        std::tuple{"upgrade-nopie-v2.deb", analyzers::ElfObjectKind::Executable,
                   bit(analyzers::ElfWeakness::NoPie)}}) {
    INFO(name);
    const fs::path path = upgrade_dir() / name;
    auto run = backend.run_container_analysis(ArtifactKind::DebPackage, path,
                                              sha256_file(path).value(), rules::Limits{});
    REQUIRE(run.has_value());
    REQUIRE(run->elf_summaries.size() == run->manifest.elf_candidates.size());
    REQUIRE(run->elf_summaries.size() == 1);
    CHECK(run->elf_summaries[0].kind == kind);
    CHECK(run->elf_summaries[0].weaknesses == weaknesses);
    CHECK(run->elf_summaries[0].userland);
  }
  CHECK(fs::is_empty(workspaces.path()));
}

TEST_CASE("Diff reports from real runs conform to the schema and to SARIF's shape",
          "[diff][backend][schema]") {
  const test::JsonSchemaValidator validator{load_schema()};
  DiffRun run;
  for (const auto& [old_name, new_name] :
       {std::pair{"upgrade-clean-v1.deb", "upgrade-clean-v2.deb"},
        std::pair{"upgrade-unchanged-v1.deb", "upgrade-escalated-v2.deb"},
        std::pair{"upgrade-clean-v1.deb", "upgrade-persistence-v2.deb"},
        std::pair{"upgrade-clean-v1.pkg.tar.zst", "upgrade-install-v2.pkg.tar.zst"}}) {
    INFO(old_name << " -> " << new_name);
    auto r = run.diff(old_name, new_name);
    REQUIRE(r.has_value());
    const nlohmann::json doc = reporting::build_json(*r);
    const auto errors = validator.validate(doc);
    for (const auto& e : errors) {
      UNSCOPED_INFO(e);
    }
    CHECK(errors.empty());
    const nlohmann::json sarif = reporting::build_sarif(*r);
    const auto& results = sarif.at("runs").at(0).at("results");
    CHECK(results.size() == r->assessment.findings.size());
    for (const auto& res : results) {
      CHECK(res.contains("baselineState"));
    }
  }
  auto gated = run.diff("upgrade-clean-v1.deb", "upgrade-python-v2.deb");
  REQUIRE_FALSE(gated.has_value());
  CHECK(validator.validate(reporting::build_json(gated.error())).empty());
}
