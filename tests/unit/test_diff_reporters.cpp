// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 4C: diff reports in the terminal, JSON (schema 1.0, diff branch) and
// SARIF 2.1.0 reporters.

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>

#include <catch2/catch_test_macros.hpp>

#include <packguard/diff/diff_engine.hpp>
#include <packguard/reporting/json_reporter.hpp>
#include <packguard/reporting/sarif_reporter.hpp>
#include <packguard/reporting/terminal_reporter.hpp>
#include <packguard/rules/scorer.hpp>

#include "corpus_builder.hpp"
#include "diff_test_support.hpp"
#include "json_schema_validator.hpp"
#include "phase4_test_support.hpp"

using nlohmann::json;
using namespace packguard;
using analyzers::ElfObjectKind;
using analyzers::ElfWeakness;
using ingestion::EntryStream;
using packguard::test::digest_of;
using packguard::test::finding_at;

namespace {

json load_schema() {
  const auto path =
      std::filesystem::path(PACKGUARD_SOURCE_DIR) / "schema" / "report-1.0.schema.json";
  std::ifstream in(path);
  REQUIRE(in.good());
  return json::parse(in);
}

std::vector<std::string> schema_errors(const json& doc) {
  static const test::JsonSchemaValidator validator{load_schema()};
  return validator.validate(doc);
}

void require_schema_valid(const json& doc) {
  const auto errors = schema_errors(doc);
  for (const auto& e : errors) {
    UNSCOPED_INFO(e);
  }
  CHECK(errors.empty());
}

const Sha256Digest& old_artifact() {
  static const Sha256Digest d = digest_of("old package bytes");
  return d;
}
const Sha256Digest& new_artifact() {
  static const Sha256Digest d = digest_of("new package bytes");
  return d;
}

diff::PackageSnapshot snapshot(test::Phase4Manifest& b, const Sha256Digest& artifact,
                               const std::string& version) {
  diff::PackageSnapshot s;
  s.manifest = b.done();
  s.manifest.artifact_sha256 = artifact;
  s.manifest.metadata.version = version;
  for (const std::uint32_t index : s.manifest.script_entries) {
    analyzers::ScriptCoverage c;
    c.entry_index = index;
    c.status = analyzers::CoverageStatus::Analyzed;
    s.script_coverage.push_back(c);
  }
  for (const std::uint32_t index : s.manifest.elf_candidates) {
    s.elf_summaries.push_back(test::elf_record(index, ElfObjectKind::PieExecutable));
  }
  return s;
}

// A diff with every kind of finding delta and attack-surface item, and
// hostile member names.
reporting::ScanReport sample_diff(bool hostile = false) {
  test::Phase4Manifest bm;
  bm.in(EntryStream::DebControl).file("./postinst", "#!/bin/sh\ncurl x\n", 0755);
  bm.in(EntryStream::DebData).file("./usr/bin/hello", corpus::minimal_elf(), 0755);
  test::Phase4Manifest cm;
  cm.in(EntryStream::DebControl).file("./postinst", "#!/bin/sh\n\ncurl x\nwget y\n", 0755);
  cm.in(EntryStream::DebData).file("./usr/bin/hello", corpus::elf_fixtures::exec_stack(), 04755);
  const std::string odd = hostile ? "./etc/cron.d/\x1b]0;pwned\x07\xe2\x80\xae" : "./etc/cron.d/job";
  cm.file(odd, "* * * * * root true\n");
  cm.dir("./var/lib/state/", 0777);
  diff::PackageSnapshot b = snapshot(bm, old_artifact(), "1.0-1");
  diff::PackageSnapshot c = snapshot(cm, new_artifact(), "2.0-1");
  c.elf_summaries[0].weaknesses = bit(ElfWeakness::ExecutableStack);
  b.manifest.metadata.relations = {
      ingestion::PackageRelation{ingestion::RelationField::Depends, "libc6 (>= 2.34)"}};
  c.manifest.metadata.relations = {
      ingestion::PackageRelation{ingestion::RelationField::Depends, "libc6 (>= 2.36)"}};
  const Sha256Digest bs = *b.manifest.entries[0].sha256;
  const Sha256Digest cs = *c.manifest.entries[0].sha256;
  const Sha256Digest be = *b.manifest.entries[1].sha256;
  const Sha256Digest ce = *c.manifest.entries[1].sha256;
  b.findings = {
      finding_at("AST-NET-001", Category::Script, Severity::High, "control/postinst", "curl x", bs,
                 SourceLocation{2, 1}),
      finding_at("ELF-HARD-003", Category::Elf, Severity::Low, "data/usr/bin/hello", "no PIE", be),
      finding_at("AST-PERSIST-003", Category::Script, Severity::High, "control/postinst", "cron",
                 bs, SourceLocation{3, 1})};
  c.findings = {
      finding_at("AST-NET-001", Category::Script, Severity::High, "control/postinst", "curl x", cs,
                 SourceLocation{3, 1}),
      finding_at("AST-NET-001", Category::Script, Severity::High, "control/postinst", "wget y", cs,
                 SourceLocation{4, 1}),
      finding_at("ELF-HARD-003", Category::Elf, Severity::Medium, "data/usr/bin/hello",
                 "no PIE; the file is privileged (setuid root)", ce)};
  if (hostile) {
    c.findings[1].evidence = "wget \x1b[2J\x1b]8;;http://evil\x07y";
  }
  diff::DiffResult result = diff::compare(b, c);

  rules::Policy policy;
  policy.source = "/etc/packguard/policy.toml";
  rules::ScoringOptions candidate;
  candidate.package_name = "packguard-fixture";
  rules::ScoringOptions baseline = candidate;
  auto a = rules::assess_diff(std::move(result.findings), policy, candidate, baseline);
  REQUIRE(a.has_value());

  reporting::TargetInfo target;
  target.path = "/tmp/demo_2.0-1_amd64.deb";
  target.kind = ArtifactKind::PackageDiff;
  target.sha256 = new_artifact();
  target.baseline_path = "/tmp/demo_1.0-1_amd64.deb";
  target.baseline_sha256 = old_artifact();
  target.package_name = "packguard-fixture";
  reporting::ScanReport report{target, policy.source, std::move(*a)};
  reporting::DiffReport d;
  d.identical = result.identical;
  d.counts = rules::count_deltas(report.assessment);
  d.diff_findings_omitted = result.diff_findings_omitted;
  d.metadata = std::move(result.metadata);
  d.surface = std::move(result.surface);
  report.diff = std::move(d);
  return report;
}

std::size_t count_kind(const json& findings, std::string_view kind) {
  std::size_t n = 0;
  for (const json& f : findings) {
    n += f.at("delta").at("kind") == kind ? 1U : 0U;
  }
  return n;
}

}  // namespace

TEST_CASE("JSON diff report conforms to schema 1.0", "[diff][json][schema]") {
  const reporting::ScanReport report = sample_diff();
  const json doc = reporting::build_json(report);
  require_schema_valid(doc);
  CHECK(doc.at("schema_version") == "1.0");
  CHECK(doc.at("status") == "completed");
  CHECK(doc.at("target").at("kind") == "diff");
  CHECK(doc.at("target").at("baseline_sha256") == old_artifact().to_hex());
  CHECK(doc.at("exit_code") == to_int(report.assessment.exit_code));
  CHECK(doc.at("exit_code") == 30);  // DIFF-ELF-001: a privileged binary lost NX

  const json& findings = doc.at("findings");
  CHECK(count_kind(findings, "added") == 3);  // wget, DIFF-ELF-001, DIFF-PERSIST-001
  CHECK(count_kind(findings, "escalated") == 1);
  CHECK(count_kind(findings, "unchanged") == 1);
  CHECK(count_kind(findings, "resolved") == 1);
  for (const json& f : findings) {
    const json& delta = f.at("delta");
    if (delta.at("kind") == "escalated") {
      CHECK(f.at("rule_id") == "ELF-HARD-003");
      CHECK(delta.at("baseline_severity") == "low");
      CHECK(f.at("severity") == "medium");
    }
    if (delta.at("kind") == "unchanged") {
      CHECK(f.at("rule_id") == "AST-NET-001");
      CHECK(delta.at("baseline_location").at("line") == 2);
      CHECK(f.at("location").at("line") == 3);
    }
    if (delta.at("kind") == "resolved") {
      CHECK(f.at("rule_id") == "AST-PERSIST-003");
      CHECK(delta.at("baseline_severity").is_null());
    }
  }

  const json& d = doc.at("diff");
  CHECK(d.at("identical") == false);
  CHECK(d.at("delta_counts").at("escalated") == 1);
  CHECK(d.at("metadata").at("version_order") == "newer");
  CHECK(d.at("metadata").at("baseline").at("version") == "1.0-1");
  CHECK(d.at("metadata").at("relations").at(0).at("field") == "depends");
  CHECK(d.at("metadata").at("relations").at(0).at("added").at(0) == "libc6 (>= 2.36)");
  const json& surface = d.at("attack_surface");
  CHECK(surface.at("privileged").at("items").at(0).at("candidate_mode") == "4755");
  CHECK(surface.at("privileged").at("items").at(0).at("baseline_mode") == "0755");
  CHECK(surface.at("world_writable").at("items").at(0).at("type") == "directory");
  CHECK(surface.at("persistence").at("items").at(0).at("mechanism") == "cron job");
  CHECK(surface.at("elf_regressions").at("items").at(0).at("privileged") == true);
  CHECK(surface.at("elf_regressions").at("items").at(0).at("severity") == "critical");
  CHECK(surface.at("elf_objects").at("items").at(0).at("change") == "modified");
  CHECK(surface.at("elf_objects").at("items").at(0).at("weaknesses").at(0) == "executable stack");
  CHECK(surface.at("scripts").at("items").at(0).at("candidate_analyzer") == "shell");

  // The summary covers only what the candidate introduces.
  const json& summary = doc.at("summary");
  CHECK(summary.at("total_findings") == findings.size());
  CHECK(summary.at("counts").at("high").get<int>() + summary.at("counts").at("critical").get<int>() +
            summary.at("counts").at("medium").get<int>() + summary.at("counts").at("low").get<int>() ==
        static_cast<int>(count_kind(findings, "added") + count_kind(findings, "escalated")));
}

TEST_CASE("The schema keeps scan and diff reports apart", "[diff][json][schema]") {
  const json diff_doc = reporting::build_json(sample_diff());
  SECTION("a diff finding without a delta") {
    json broken = diff_doc;
    broken["findings"][0].erase("delta");
    CHECK_FALSE(schema_errors(broken).empty());
  }
  SECTION("a diff report without the diff object") {
    json broken = diff_doc;
    broken.erase("diff");
    CHECK_FALSE(schema_errors(broken).empty());
  }
  SECTION("an unknown delta kind") {
    json broken = diff_doc;
    broken["findings"][0]["delta"]["kind"] = "moved";
    CHECK_FALSE(schema_errors(broken).empty());
  }
  SECTION("a diff report with a scan target") {
    json broken = diff_doc;
    broken["target"]["kind"] = "deb";
    CHECK_FALSE(schema_errors(broken).empty());
  }
  SECTION("a scan report never carries diff data") {
    auto a = rules::assess({finding_at("AST-NET-001", Category::Script, Severity::High, "x", "e",
                                       new_artifact())},
                           rules::Policy{}, {});
    REQUIRE(a.has_value());
    reporting::TargetInfo target;
    target.path = "p.deb";
    target.kind = ArtifactKind::DebPackage;
    const json scan = reporting::build_json(reporting::ScanReport{target, "p", std::move(*a)});
    require_schema_valid(scan);
    CHECK_FALSE(scan.contains("diff"));
    CHECK_FALSE(scan.at("findings").at(0).contains("delta"));
    json broken = scan;
    broken["findings"][0]["delta"] = diff_doc.at("findings").at(0).at("delta");
    CHECK_FALSE(schema_errors(broken).empty());
  }
}

TEST_CASE("SARIF diff report uses baselineState", "[diff][sarif]") {
  const reporting::ScanReport report = sample_diff();
  const json doc = reporting::build_sarif(report);
  CHECK(doc.at("version") == "2.1.0");
  const json& run = doc.at("runs").at(0);
  CHECK(run.at("originalUriBaseIds").contains("BASELINEROOT"));
  REQUIRE(run.at("artifacts").size() == 2);
  CHECK(run.at("artifacts").at(1).at("hashes").at("sha-256") == old_artifact().to_hex());
  CHECK(run.at("artifacts").at(1).at("properties").at("kind") == "baseline");
  CHECK(run.at("invocations").at(0).at("exitCode") == 30);
  CHECK(run.at("properties").at("packguard").at("diff").at("delta_counts").at("resolved") == 1);
  CHECK(run.at("automationDetails").at("id") == "packguard/diff/");
  std::map<std::string, int> states;
  for (const json& r : run.at("results")) {
    const std::string state = r.at("baselineState");
    ++states[state];
    CHECK(r.at("properties").contains("delta"));
    const json& loc = r.at("locations").at(0).at("physicalLocation").at("artifactLocation");
    if (state == "absent") {
      CHECK(r.at("kind") == "pass");
      CHECK(r.at("level") == "none");
      CHECK(loc.at("uriBaseId") == "BASELINEROOT");
    } else {
      CHECK_FALSE(r.contains("kind"));
      CHECK(loc.at("uriBaseId") == "PACKAGEROOT");
    }
    if (state == "updated") {
      CHECK(r.at("properties").at("baseline_severity") == "low");
    }
  }
  CHECK(states["new"] >= 2);
  CHECK(states["updated"] == 1);
  CHECK(states["unchanged"] == 1);
  CHECK(states["absent"] == 1);
  // ruleIndex points at the rule of the same id.
  for (const json& r : run.at("results")) {
    CHECK(run.at("tool").at("driver").at("rules").at(r.at("ruleIndex").get<std::size_t>()).at("id") ==
          r.at("ruleId"));
  }
}

TEST_CASE("SARIF scan reports are unchanged by Phase 4C", "[diff][sarif]") {
  auto a = rules::assess({finding_at("AST-NET-001", Category::Script, Severity::High, "x", "e",
                                     new_artifact())},
                         rules::Policy{}, {});
  REQUIRE(a.has_value());
  reporting::TargetInfo target;
  target.path = "p.deb";
  target.kind = ArtifactKind::DebPackage;
  const json doc = reporting::build_sarif(reporting::ScanReport{target, "p", std::move(*a)});
  const json& run = doc.at("runs").at(0);
  CHECK_FALSE(run.at("originalUriBaseIds").contains("BASELINEROOT"));
  CHECK(run.at("artifacts").size() == 1);
  CHECK_FALSE(run.at("results").at(0).contains("baselineState"));
  CHECK_FALSE(run.contains("automationDetails"));
  CHECK_FALSE(run.at("properties").at("packguard").contains("diff"));
}

TEST_CASE("Terminal diff report groups findings by delta", "[diff][terminal]") {
  std::ostringstream os;
  reporting::render_terminal(os, sample_diff(), reporting::TerminalOptions{});
  const std::string out = os.str();
  INFO(out);
  CHECK(out.find("diff report") != std::string::npos);
  CHECK(out.find("Baseline  /tmp/demo_1.0-1_amd64.deb") != std::string::npos);
  CHECK(out.find("packguard-fixture 1.0-1 (amd64) -> packguard-fixture 2.0-1 (amd64)  [upgrade]") !=
        std::string::npos);
  CHECK(out.find("Exit code 30") != std::string::npos);
  CHECK(out.find("Attack surface") != std::string::npos);
  CHECK(out.find("+ privileged       data/usr/bin/hello: setuid root (mode 0755 -> 4755") !=
        std::string::npos);
  CHECK(out.find("+ world-writable   data/var/lib/state/ (directory, new, mode 0777)") !=
        std::string::npos);
  CHECK(out.find("! ELF regression   data/usr/bin/hello lost NX") != std::string::npos);
  CHECK(out.find("~ depends          +libc6 (>= 2.36)  -libc6 (>= 2.34)") != std::string::npos);
  const auto introduced = out.find("Introduced findings");
  const auto pre = out.find("Pre-existing findings");
  const auto resolved = out.find("Resolved findings");
  REQUIRE(introduced != std::string::npos);
  REQUIRE(pre != std::string::npos);
  REQUIRE(resolved != std::string::npos);
  CHECK(introduced < pre);
  CHECK(pre < resolved);
  CHECK(out.find("[ESCALATED]") != std::string::npos);
  CHECK(out.find("[UNCHANGED]") != std::string::npos);
  CHECK(out.find("[RESOLVED]") != std::string::npos);
  CHECK(out.find("baseline  high at line 2") != std::string::npos);
  CHECK(out.find("baseline  low, sha256 ") != std::string::npos);
  CHECK(out.find('\x1b') == std::string::npos);  // no colour requested
}

TEST_CASE("Terminal diff report neutralises hostile member names and evidence",
          "[diff][terminal]") {
  std::ostringstream os;
  reporting::TerminalOptions colour;
  colour.color = true;
  reporting::render_terminal(os, sample_diff(true), colour);
  const std::string out = os.str();
  // Escape sequences only come from the palette (SGR "\x1b[...m").
  for (std::size_t at = out.find('\x1b'); at != std::string::npos; at = out.find('\x1b', at + 1)) {
    REQUIRE(at + 1 < out.size());
    CHECK(out[at + 1] == '[');
    const std::size_t end = out.find('m', at);
    REQUIRE(end != std::string::npos);
    for (std::size_t i = at + 2; i < end; ++i) {
      CHECK(((out[i] >= '0' && out[i] <= '9') || out[i] == ';'));
    }
  }
  CHECK(out.find("\\x1B]0;pwned\\x07") != std::string::npos);
  CHECK(out.find("\\u{202E}") != std::string::npos);
  CHECK(out.find("\\x1B[2J") != std::string::npos);
  CHECK(out.find('\x07') == std::string::npos);
}

TEST_CASE("A diff without changes says so", "[diff][terminal]") {
  test::Phase4Manifest bm;
  diff::PackageSnapshot b = snapshot(bm, old_artifact(), "1.0-1");
  diff::DiffResult result = diff::compare(b, b);
  auto a = rules::assess_diff(std::move(result.findings), rules::Policy{}, {}, {});
  REQUIRE(a.has_value());
  reporting::TargetInfo target;
  target.path = "a.deb";
  target.kind = ArtifactKind::PackageDiff;
  target.sha256 = old_artifact();
  target.baseline_path = "a.deb";
  target.baseline_sha256 = old_artifact();
  reporting::ScanReport report{target, "p", std::move(*a)};
  reporting::DiffReport d;
  d.identical = result.identical;
  d.metadata = std::move(result.metadata);
  d.surface = std::move(result.surface);
  report.diff = std::move(d);
  std::ostringstream os;
  reporting::render_terminal(os, report, {});
  const std::string out = os.str();
  CHECK(out.find("both files are identical") != std::string::npos);
  CHECK(out.find("[same version]") != std::string::npos);
  CHECK(out.find("no install-script, privilege, persistence, ELF or relation changes") !=
        std::string::npos);
  CHECK(out.find("No findings in either package.") != std::string::npos);
  require_schema_valid(reporting::build_json(report));
}
