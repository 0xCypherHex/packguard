// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/reporting/json_reporter.hpp>
#include <packguard/reporting/sanitize.hpp>
#include <packguard/reporting/sarif_reporter.hpp>
#include <packguard/reporting/terminal_reporter.hpp>
#include <packguard/rules/scorer.hpp>

#include "json_schema_validator.hpp"
#include "test_support.hpp"

using nlohmann::json;
using packguard::Confidence;
using packguard::ErrorCode;
using packguard::Severity;
using packguard::reporting::ErrorReport;
using packguard::reporting::ScanReport;
using packguard::test::make_finding;

namespace {

json load_schema() {
  const auto path =
      std::filesystem::path(PACKGUARD_SOURCE_DIR) / "schema" / "report-1.0.schema.json";
  std::ifstream in(path);
  REQUIRE(in.good());
  return json::parse(in);
}

void require_schema_valid(const json& doc) {
  static const packguard::test::JsonSchemaValidator validator{load_schema()};
  const auto errors = validator.validate(doc);
  for (const auto& e : errors) {
    UNSCOPED_INFO(e);
  }
  CHECK(errors.empty());
}

ScanReport sample_report(bool with_suppression = true, bool hostile = false) {
  packguard::rules::Policy policy;
  policy.profile = packguard::rules::Profile::Balanced;
  policy.source = "/etc/packguard/policy.toml";
  policy.allowlist.push_back(packguard::rules::AllowlistEntry{
      "PG-ELF-002", packguard::test::digest_of("lib"), std::nullopt, "reviewed"});

  std::vector<packguard::Finding> findings = {
      make_finding("PG-SCRIPT-001", Severity::Critical),
      make_finding("PG-FS-010", Severity::Medium, Confidence::Medium),
  };
  findings[1].location.reset();
  if (with_suppression) {
    findings.push_back(make_finding("PG-ELF-002", Severity::High, Confidence::High, 1.0, "lib"));
  }
  if (hostile) {
    findings[0].evidence = "rm -rf / \x1b]0;pwned\x07 \x1b[2J \xff\xfe \xe2\x80\xae txt.exe";
    findings[0].artifact_path = "usr/bin/\x1b[31mevil";
  }

  packguard::rules::ScoringOptions options;
  options.package_name = "demo-pkg";
  auto assessment = packguard::rules::assess(findings, policy, options);
  REQUIRE(assessment.has_value());

  packguard::reporting::TargetInfo target;
  target.path = "/var/cache/apt/archives/demo-pkg_1.0_amd64.deb";
  target.kind = packguard::ArtifactKind::DebPackage;
  target.sha256 = packguard::test::digest_of("package bytes");
  target.package_name = "demo-pkg";
  return ScanReport{target, policy.source, std::move(*assessment)};
}

ErrorReport sample_error() {
  packguard::reporting::TargetInfo target;
  target.path = "bomb.pkg.tar.zst";
  target.kind = packguard::ArtifactKind::ArchPackage;
  target.sha256 = packguard::test::digest_of("bomb");
  return ErrorReport{packguard::Error{ErrorCode::ContainerDecompressionBomb,
                                      "compression ratio 5000:1 exceeds limit 100:1"},
                     target, "/etc/packguard/policy.toml"};
}

}  // namespace

// --- JSON -------------------------------------------------------------------

TEST_CASE("JSON report conforms to schema 1.0", "[json][schema]") {
  const ScanReport report = sample_report();
  const json doc = packguard::reporting::build_json(report);
  require_schema_valid(doc);

  CHECK(doc.at("schema_version") == "1.0");
  CHECK(doc.at("status") == "completed");
  CHECK(doc.at("exit_code") == 30);
  CHECK(doc.at("target").at("kind") == "deb");
  CHECK(doc.at("target").at("package_name") == "demo-pkg");
  CHECK(doc.at("policy").at("profile") == "balanced");
  const json& summary = doc.at("summary");
  CHECK(summary.at("verdict") == "block");
  CHECK(summary.at("max_severity") == "critical");
  CHECK(summary.at("risk_score") == 80 + 8);
  CHECK(summary.at("counts").at("critical") == 1);
  CHECK(summary.at("counts").at("medium") == 1);
  CHECK(summary.at("counts").at("high") == 0);
  CHECK(summary.at("suppressed") == 1);
  CHECK(summary.at("total_findings") == 3);

  const json& findings = doc.at("findings");
  REQUIRE(findings.size() == 3);
  CHECK(findings[0].at("rule_id") == "PG-SCRIPT-001");
  CHECK(findings[0].at("location").at("line") == 12);
  CHECK(findings[1].at("location").is_null());
  CHECK(findings[2].at("suppressed") == true);
  CHECK(findings[2].at("suppression").at("reason") == "reviewed");
  CHECK(findings[2].at("suppression").at("allowlist_index") == 0);
}

TEST_CASE("JSON report for an empty result conforms to the schema", "[json][schema]") {
  auto assessment = packguard::rules::assess({}, packguard::rules::Policy{}, {});
  REQUIRE(assessment.has_value());
  packguard::reporting::TargetInfo target;
  target.path = "dir";
  target.kind = packguard::ArtifactKind::Pkgbuild;
  const ScanReport report{target, "<built-in defaults>", std::move(*assessment)};
  const json doc = packguard::reporting::build_json(report);
  require_schema_valid(doc);
  CHECK(doc.at("summary").at("max_severity").is_null());
  CHECK(doc.at("summary").at("verdict") == "allow");
  CHECK(doc.at("exit_code") == 0);
  CHECK(doc.at("target").at("sha256").is_null());
}

TEST_CASE("JSON error report conforms to the schema", "[json][schema]") {
  const json doc = packguard::reporting::build_json(sample_error());
  require_schema_valid(doc);
  CHECK(doc.at("status") == "error");
  CHECK(doc.at("exit_code") == 2);
  CHECK(doc.at("error").at("code") == "container_decompression_bomb");
  CHECK(doc.at("error").at("category") == "container");

  const ErrorReport no_target{packguard::Error{ErrorCode::PolicyParseError, "bad"}, std::nullopt,
                              ""};
  const json doc2 = packguard::reporting::build_json(no_target);
  require_schema_valid(doc2);
  CHECK(doc2.at("exit_code") == 1);
  CHECK(doc2.at("target").is_null());
  CHECK(doc2.at("policy_source").is_null());
}

TEST_CASE("Schema validator rejects non-conforming documents", "[json][schema]") {
  const packguard::test::JsonSchemaValidator validator{load_schema()};
  json doc = packguard::reporting::build_json(sample_report());
  REQUIRE(validator.validate(doc).empty());

  json extra = doc;
  extra["unexpected"] = 1;
  CHECK_FALSE(validator.validate(extra).empty());

  json missing = doc;
  missing.erase("findings");
  CHECK_FALSE(validator.validate(missing).empty());

  json bad_severity = doc;
  bad_severity["findings"][0]["severity"] = "severe";
  CHECK_FALSE(validator.validate(bad_severity).empty());

  json bad_hash = doc;
  bad_hash["findings"][0]["artifact_sha256"] = "ABC";
  CHECK_FALSE(validator.validate(bad_hash).empty());

  json bad_exit = doc;
  bad_exit["exit_code"] = 3;
  CHECK_FALSE(validator.validate(bad_exit).empty());
}

TEST_CASE("JSON serialisation survives invalid UTF-8 from hostile packages", "[json]") {
  const ScanReport report = sample_report(false, true);
  std::string text;
  REQUIRE_NOTHROW(text = packguard::reporting::render_json(report));
  const json reparsed = json::parse(text);
  require_schema_valid(reparsed);
  const std::string evidence = reparsed.at("findings")[0].at("evidence").get<std::string>();
  CHECK(evidence.find("\xef\xbf\xbd") != std::string::npos);  // U+FFFD replacement
  CHECK(text.back() == '\n');
}

// --- Terminal ---------------------------------------------------------------

TEST_CASE("Terminal sanitiser neutralises control and bidi characters", "[terminal][sanitize]") {
  using packguard::reporting::sanitize_for_terminal;
  CHECK(sanitize_for_terminal("plain text") == "plain text");
  CHECK(sanitize_for_terminal("a\x1b[31mb") == "a\\x1B[31mb");
  CHECK(sanitize_for_terminal("line1\nline2\ttab\r") == "line1\\nline2\\ttab\\r");
  CHECK(sanitize_for_terminal("back\\slash") == "back\\\\slash");
  CHECK(sanitize_for_terminal(std::string("nul\0byte", 8)) == "nul\\x00byte");
  CHECK(sanitize_for_terminal("del\x7f") == "del\\x7F");
  CHECK(sanitize_for_terminal("\xc2\x9b"
                              "31m") == "\\u{009B}31m");                    // C1 CSI
  CHECK(sanitize_for_terminal("abc\xe2\x80\xaetxt") == "abc\\u{202E}txt");  // RLO
  CHECK(sanitize_for_terminal("\xe2\x81\xa6x") == "\\u{2066}x");            // LRI
  CHECK(sanitize_for_terminal("caf\xc3\xa9 \xe6\x97\xa5\xf0\x9f\x94\x92") ==
        "caf\xc3\xa9 \xe6\x97\xa5\xf0\x9f\x94\x92");  // printable UTF-8 kept
  CHECK(sanitize_for_terminal("\xff\xfe") == "\\xFF\\xFE");
  CHECK(sanitize_for_terminal("\xc0\xaf") == "\\xC0\\xAF");           // overlong '/'
  CHECK(sanitize_for_terminal("\xed\xa0\x80") == "\\xED\\xA0\\x80");  // surrogate
  CHECK(sanitize_for_terminal("\xe2\x82") == "\\xE2\\x82");           // truncated sequence
}

TEST_CASE("Terminal sanitiser truncates on character boundaries", "[terminal][sanitize]") {
  using packguard::reporting::sanitize_for_terminal;
  const std::string out = sanitize_for_terminal(std::string(100, 'x'), 10);
  CHECK(out == "xxxxxxxxxx...[truncated]");
  const std::string utf = sanitize_for_terminal("\xc3\xa9\xc3\xa9\xc3\xa9", 5);
  CHECK(utf == "\xc3\xa9\xc3\xa9...[truncated]");
  const std::string esc = sanitize_for_terminal("ab\x1b", 4);
  CHECK(esc == "ab...[truncated]");
}

TEST_CASE("Colour decision honours TTY, NO_COLOR and TERM", "[terminal]") {
  using packguard::reporting::should_use_color;
  CHECK(should_use_color(true, nullptr, "xterm-256color"));
  CHECK(should_use_color(true, "", "xterm"));  // empty NO_COLOR does not disable
  CHECK_FALSE(should_use_color(false, nullptr, "xterm"));
  CHECK_FALSE(should_use_color(true, "1", "xterm"));
  CHECK_FALSE(should_use_color(true, nullptr, "dumb"));
  CHECK(should_use_color(true, nullptr, nullptr));
}

TEST_CASE("Terminal report content without colour", "[terminal]") {
  std::ostringstream os;
  packguard::reporting::render_terminal(os, sample_report(), {false, 240});
  const std::string out = os.str();
  CHECK(out.find('\x1b') == std::string::npos);
  CHECK(out.find("VERDICT: BLOCK") != std::string::npos);
  CHECK(out.find("Risk score 88") != std::string::npos);
  CHECK(out.find("Exit code 30") != std::string::npos);
  CHECK(out.find("1 critical, 0 high, 1 medium, 0 low, 0 info") != std::string::npos);
  CHECK(out.find("(1 suppressed by allowlist)") != std::string::npos);
  CHECK(out.find("[CRITICAL] PG-SCRIPT-001") != std::string::npos);
  CHECK(out.find("control/postinst:12:5") != std::string::npos);
  CHECK(out.find("[SUPPRESSED HIGH] PG-ELF-002") != std::string::npos);
  CHECK(out.find("reviewed") != std::string::npos);
  CHECK(out.find("profile: balanced") != std::string::npos);
  CHECK(out.find("prompt escalated") == std::string::npos);
}

TEST_CASE("Terminal report uses colour only when enabled", "[terminal]") {
  std::ostringstream os;
  packguard::reporting::render_terminal(os, sample_report(), {true, 240});
  CHECK(os.str().find("\x1b[") != std::string::npos);
}

TEST_CASE("Terminal report never forwards hostile escape sequences", "[terminal][security]") {
  for (const bool color : {false, true}) {
    std::ostringstream os;
    packguard::reporting::render_terminal(os, sample_report(false, true), {color, 4096});
    const std::string out = os.str();
    // Only SGR sequences emitted by the reporter itself may appear: no OSC
    // (ESC ]), no screen clear (ESC [2J), no raw BEL, no bidi override.
    CHECK(out.find("\x1b]") == std::string::npos);
    CHECK(out.find("\x1b[2J") == std::string::npos);
    CHECK(out.find('\x07') == std::string::npos);
    CHECK(out.find("\xe2\x80\xae") == std::string::npos);
    CHECK(out.find("\x1b[31mevil") == std::string::npos);
    CHECK(out.find("\\x1B]0;pwned\\x07") != std::string::npos);
  }
}

TEST_CASE("Terminal error report", "[terminal]") {
  std::ostringstream os;
  packguard::reporting::render_terminal_error(os, sample_error(), {false, 240});
  const std::string out = os.str();
  CHECK(out.find("container_decompression_bomb") != std::string::npos);
  CHECK(out.find("Exit code 2") != std::string::npos);
  CHECK(out.find("must be treated as unsafe") != std::string::npos);
  CHECK(out.find("bomb.pkg.tar.zst") != std::string::npos);
}

TEST_CASE("Terminal report notes prompt escalation", "[terminal]") {
  packguard::rules::Policy policy;
  auto assessment = packguard::rules::assess({make_finding("PG-H-1", Severity::High)}, policy, {});
  REQUIRE(assessment.has_value());
  REQUIRE(assessment->prompt_escalated);
  packguard::reporting::TargetInfo target;
  target.path = "x.deb";
  std::ostringstream os;
  packguard::reporting::render_terminal(os, ScanReport{target, "p", std::move(*assessment)},
                                        {false, 240});
  CHECK(os.str().find("prompt escalated to block") != std::string::npos);
}

// --- SARIF ------------------------------------------------------------------

TEST_CASE("SARIF 2.1.0 report structure", "[sarif]") {
  const json doc = packguard::reporting::build_sarif(sample_report());
  CHECK(doc.at("version") == "2.1.0");
  CHECK(doc.at("$schema") == packguard::reporting::kSarifSchemaUri);
  REQUIRE(doc.at("runs").size() == 1);
  const json& run = doc.at("runs")[0];
  CHECK(run.at("tool").at("driver").at("name") == "PackGuard");

  const json& rules = run.at("tool").at("driver").at("rules");
  REQUIRE(rules.size() == 3);
  const json& results = run.at("results");
  REQUIRE(results.size() == 3);
  for (const json& r : results) {
    const auto idx = r.at("ruleIndex").get<std::size_t>();
    REQUIRE(idx < rules.size());
    CHECK(rules[idx].at("id") == r.at("ruleId"));
  }
  CHECK(results[0].at("level") == "error");
  CHECK(results[1].at("level") == "warning");
  CHECK(results[0].at("locations")[0].at("physicalLocation").at("region").at("startLine") == 12);
  CHECK_FALSE(results[1].at("locations")[0].at("physicalLocation").contains("region"));
  CHECK_FALSE(results[0].contains("suppressions"));
  REQUIRE(results[2].contains("suppressions"));
  CHECK(results[2].at("suppressions")[0].at("kind") == "external");
  CHECK(results[2].at("suppressions")[0].at("justification") == "reviewed");
  CHECK(run.at("invocations")[0].at("exitCode") == 30);
  CHECK(run.at("invocations")[0].at("executionSuccessful") == true);
  CHECK(run.at("properties").at("packguard").at("verdict") == "block");
  CHECK(run.at("artifacts")[0].at("hashes").at("sha-256") ==
        packguard::test::digest_of("package bytes").to_hex());
}

TEST_CASE("SARIF error report", "[sarif]") {
  const json doc = packguard::reporting::build_sarif(sample_error());
  const json& inv = doc.at("runs")[0].at("invocations")[0];
  CHECK(inv.at("executionSuccessful") == false);
  CHECK(inv.at("exitCode") == 2);
  CHECK(inv.at("toolExecutionNotifications")[0].at("descriptor").at("id") ==
        "container_decompression_bomb");
  CHECK(doc.at("runs")[0].at("results").empty());
}

TEST_CASE("SARIF URIs are percent-encoded", "[sarif]") {
  using packguard::reporting::percent_encode_path;
  CHECK(percent_encode_path("usr/bin/tool") == "usr/bin/tool");
  CHECK(percent_encode_path("a b#c?d%") == "a%20b%23c%3Fd%25");
  CHECK(percent_encode_path("caf\xc3\xa9") == "caf%C3%A9");
}
