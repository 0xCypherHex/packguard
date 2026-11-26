// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Declarative script rules: the TOML loader, validation, the bounded regex
// engine and the IPC frames that carry rules, findings and coverage.

#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/analyzers/ast_analyzer.hpp>
#include <packguard/rules/bounded_regex.hpp>
#include <packguard/rules/rule_pack.hpp>
#include <packguard/rules/toml_rule_loader.hpp>
#include <packguard/sandbox/ipc.hpp>

#include "test_support.hpp"

using namespace packguard;
using namespace packguard::rules;

namespace {

constexpr std::string_view kMinimalRule = R"(
schema_version = 1
[[rule]]
id = "ORG-NET-1"
title = "t"
severity = "high"
confidence = "high"
rationale = "r"
[rule.match]
on = "command"
commands = ["socat"]
)";

std::string rule_with(std::string_view rule_lines, std::string_view match_lines) {
  return "schema_version = 1\n[[rule]]\nid = \"ORG-1\"\nseverity = \"high\"\nconfidence = "
         "\"high\"\n"
         "rationale = \"r\"\n" +
         std::string(rule_lines) + "\n[rule.match]\n" + std::string(match_lines) + "\n";
}

ErrorCode error_of(std::string_view toml) {
  auto r = parse_rule_pack(toml, "t.toml");
  REQUIRE_FALSE(r.has_value());
  return r.error().code;
}

}  // namespace

TEST_CASE("The embedded default rule pack is valid and complete", "[rules][default]") {
  auto pack = load_default_rule_pack();
  REQUIRE(pack.has_value());
  CHECK(pack->sources == std::vector<std::string>{std::string(kBuiltinRulesSource)});
  CHECK(pack->rules.size() >= 40);
  CHECK(validate_rule_pack(*pack).has_value());
  for (const ScriptRule& r : pack->rules) {
    INFO(r.id);
    CHECK(r.id.starts_with("AST-"));
    CHECK_FALSE(r.title.empty());
    CHECK_FALSE(r.rationale.empty());
    CHECK_FALSE(r.remediation.empty());
  }
  // The installed reference copy is the embedded text, byte for byte.
  CHECK(test::read_file(std::filesystem::path(PACKGUARD_SOURCE_DIR) /
                        "rules/default/ast_rules.toml") == embedded_default_rules());
  CHECK(analyzers::CompiledRulePack::compile(*pack).has_value());
}

TEST_CASE("Rule packs parse strictly", "[rules][toml]") {
  auto ok = parse_rule_pack(kMinimalRule, "t.toml");
  REQUIRE(ok.has_value());
  REQUIRE(ok->size() == 1);
  const ScriptRule& r = ok->front();
  CHECK(r.id == "ORG-NET-1");
  CHECK(r.severity == Severity::High);
  CHECK(r.on == MatchOn::Command);
  CHECK(r.commands == std::vector<std::string>{"socat"});
  CHECK(r.scopes == kAllScriptScopes);
  CHECK(r.contexts == kAllScriptContexts);
  CHECK(r.source == "t.toml");

  auto scoped = parse_rule_pack(
      rule_with("scope = [\"arch_pkgbuild\"]\ncontext = [\"function\"]\nscore_weight = 0",
                "on = \"file_operation\"\noperations = \"write\"\npath_prefix = \"/etc/\"\n"
                "include_staged = true"),
      "t.toml");
  REQUIRE(scoped.has_value());
  CHECK(scoped->front().scopes == static_cast<std::uint8_t>(ScriptScope::ArchPkgbuild));
  CHECK(scoped->front().contexts == kAnyFunctionContext);
  CHECK(scoped->front().score_weight == 0.0);
  CHECK(scoped->front().include_staged);

  CHECK(parse_rule_pack("schema_version = 1\n", "t.toml")->empty());

  SECTION("syntax and schema errors") {
    CHECK(error_of("schema_version = 1\n[[rule]\n") == ErrorCode::PolicyParseError);
    CHECK(error_of("[[rule]]\nid = \"X\"\n") == ErrorCode::PolicyInvalidValue);  // no version
    CHECK(error_of("schema_version = 2\n") == ErrorCode::PolicyInvalidValue);
    CHECK(error_of("schema_version = \"1\"\n") == ErrorCode::PolicyInvalidValue);
    CHECK(error_of("schema_version = 1\nrules = []\n") == ErrorCode::PolicyUnknownKey);
    CHECK(error_of(rule_with("colour = \"red\"", "on = \"command\"\ncommands = \"x\"")) ==
          ErrorCode::PolicyUnknownKey);
    CHECK(error_of(rule_with("", "on = \"command\"\ncommand = \"x\"")) ==
          ErrorCode::PolicyUnknownKey);
    CHECK(error_of("schema_version = 1\n[[rule]]\nid = \"ORG-1\"\n") ==
          ErrorCode::PolicyInvalidValue);  // missing required keys
  }
  SECTION("value errors") {
    const auto bad = [](std::string_view rule, std::string_view match) {
      return error_of(rule_with(rule, match)) == ErrorCode::PolicyInvalidValue;
    };
    const std::string_view cmd = "on = \"command\"\ncommands = \"x\"";
    CHECK(bad("score_weight = 10.5", cmd));
    CHECK(bad("score_weight = -1", cmd));
    CHECK(bad("score_weight = nan", cmd));
    CHECK(bad("scope = \"debian\"", cmd));
    CHECK(bad("scope = []", cmd));
    CHECK(bad("context = \"main\"", cmd));
    CHECK(bad("title = \"a\\u0007b\"", cmd));
    CHECK(bad("title = \"" + std::string(kMaxRuleTitleBytes + 1, 't') + "\"", cmd));
    CHECK(bad("", "on = \"everything\""));
    CHECK(bad("", "on = \"command\""));                     // no matcher
    CHECK(bad("", "on = \"command\"\ncommands = []"));      // empty matcher
    CHECK(bad("", "on = \"command\"\nargs_any = \"-x\""));  // args without commands
    CHECK(bad("", "on = \"command\"\ncommands = \"x\"\npath_exact = \"/etc\""));  // mixed
    CHECK(bad("", "on = \"file_operation\"\npath_exact = \"/etc\""));             // no operations
    CHECK(bad("", "on = \"file_operation\"\noperations = \"chmod\"\npath_exact = \"/x\""));
    CHECK(bad("", "on = \"file_operation\"\noperations = \"write\"\npath_exact = \"etc\""));
    CHECK(bad("", "on = \"string\"\ncontains = \"x\"\nskip_own_package = true"));
    CHECK(bad("", "on = \"string\"\nregex = \"(unclosed\""));
    CHECK(
        bad("", "on = \"string\"\nregex = \"" + std::string(kMaxRulePatternBytes + 1, 'a') + "\""));
    CHECK(bad("", "on = \"command\"\ncommands = \"" + std::string(kMaxRuleListItemBytes + 1, 'c') +
                      "\""));
    std::string many = "on = \"command\"\ncommands = [";
    for (std::size_t i = 0; i <= kMaxRuleListItems; ++i) {
      many += "\"c" + std::to_string(i) + "\",";
    }
    many += "]";
    CHECK(bad("", many));
  }
  SECTION("identifiers") {
    for (const char* id : {"", "lower", "1ABC", "A B", "ÄBC"}) {
      INFO(id);
      std::string t = std::string(kMinimalRule);
      t.replace(t.find("ORG-NET-1"), 9, id);
      CHECK(error_of(t) == ErrorCode::PolicyInvalidValue);
    }
    CHECK(error_of(std::string(kMinimalRule)
                       .replace(std::string(kMinimalRule).find("ORG-NET-1"), 9,
                                std::string(65, 'A'))) == ErrorCode::PolicyInvalidValue);
  }
  SECTION("oversized files") {
    CHECK(error_of(std::string(kMaxRuleFileBytes + 1, '#')) == ErrorCode::IoTooLarge);
  }
}

TEST_CASE("Rule packs reject duplicate and built-in identifiers", "[rules][validate]") {
  RulePack pack;
  pack.sources = {"a.toml"};
  pack.rules = *parse_rule_pack(kMinimalRule, "a.toml");
  CHECK(validate_rule_pack(pack).has_value());
  pack.rules.push_back(pack.rules.front());
  CHECK(validate_rule_pack(pack).error().code == ErrorCode::PolicyInvalidValue);
  for (const std::string_view builtin : builtin_script_rule_ids()) {
    RulePack p;
    p.sources = {"a.toml"};
    p.rules = *parse_rule_pack(kMinimalRule, "a.toml");
    p.rules.front().id = std::string(builtin);
    CHECK_FALSE(validate_rule_pack(p).has_value());
  }
  // Reusing a default-pack identifier collides when the packs are merged.
  auto merged = load_default_rule_pack();
  REQUIRE(merged.has_value());
  auto dup = *parse_rule_pack(kMinimalRule, "b.toml");
  dup.front().id = "AST-PERSIST-001";
  merged->rules.push_back(dup.front());
  merged->sources.push_back("b.toml");
  CHECK_FALSE(validate_rule_pack(*merged).has_value());
}

TEST_CASE("Rule directories load sorted, regular, non-hidden *.toml files", "[rules][dir]") {
  test::TempDir dir;
  test::write_file(dir / "20-b.toml", std::string(kMinimalRule));
  std::string second = std::string(kMinimalRule);
  second.replace(second.find("ORG-NET-1"), 9, "ORG-NET-0");
  test::write_file(dir / "10-a.toml", second);
  test::write_file(dir / ".hidden.toml", "not toml at all [[[");
  test::write_file(dir / "README", "ignored");
  test::write_file(dir / "x.toml.dpkg-old", "ignored [[[");

  auto pack = load_effective_rule_pack(dir.path(), "/nonexistent", PermissionCheck::Skip);
  REQUIRE(pack.has_value());
  const std::size_t defaults = load_default_rule_pack()->rules.size();
  REQUIRE(pack->rules.size() == defaults + 2);
  CHECK(pack->rules[defaults].id == "ORG-NET-0");
  CHECK(pack->rules[defaults + 1].id == "ORG-NET-1");
  REQUIRE(pack->sources.size() == 3);
  CHECK(pack->sources[1] == (dir / "10-a.toml").string());

  SECTION("a missing default directory is fine, a missing explicit one is not") {
    CHECK(load_effective_rule_pack(std::nullopt, dir / "absent", PermissionCheck::Skip)
              ->rules.size() == defaults);
    CHECK_FALSE(load_effective_rule_pack(dir / "absent", "/nonexistent", PermissionCheck::Skip)
                    .has_value());
  }
  SECTION("any invalid file fails the whole load") {
    test::write_file(dir / "30-bad.toml",
                     rule_with("score_weight = 11", "on = \"command\"\ncommands = \"x\""));
    auto bad = load_effective_rule_pack(dir.path(), "/nonexistent", PermissionCheck::Skip);
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error().code == ErrorCode::PolicyInvalidValue);
    CHECK(bad.error().message.find("30-bad.toml") != std::string::npos);
  }
  SECTION("symlinked rule files are refused") {
    std::filesystem::create_symlink(dir / "10-a.toml", dir / "40-link.toml");
    auto linked = load_effective_rule_pack(dir.path(), "/nonexistent", PermissionCheck::Skip);
    REQUIRE_FALSE(linked.has_value());
    CHECK(linked.error().code == ErrorCode::PolicyInsecurePermissions);
  }
  SECTION("writable rule files are refused when permissions are enforced") {
    REQUIRE(::chmod((dir / "10-a.toml").c_str(), 0666) == 0);
    auto writable = load_effective_rule_pack(dir.path(), "/nonexistent", PermissionCheck::Enforce);
    REQUIRE_FALSE(writable.has_value());
    CHECK(writable.error().code == ErrorCode::PolicyInsecurePermissions);
    REQUIRE(::chmod(dir.path().c_str(), 0777) == 0);
    auto open_dir = load_effective_rule_pack(dir.path(), "/nonexistent", PermissionCheck::Enforce);
    REQUIRE_FALSE(open_dir.has_value());
    CHECK(open_dir.error().code == ErrorCode::PolicyInsecurePermissions);
    REQUIRE(::chmod(dir.path().c_str(), 0700) == 0);
  }
  SECTION("duplicate identifiers across files") {
    test::write_file(dir / "50-dup.toml", std::string(kMinimalRule));
    CHECK(
        load_effective_rule_pack(dir.path(), "/nonexistent", PermissionCheck::Skip).error().code ==
        ErrorCode::PolicyInvalidValue);
  }
}

TEST_CASE("Bounded regular expressions", "[rules][regex]") {
  auto re = BoundedRegex::compile("^/etc/(cron\\.d|crontab)(/|$)");
  REQUIRE(re.has_value());
  CHECK(re->search("/etc/cron.d/x").value());
  CHECK_FALSE(re->search("/etc/cron.daily").value());
  CHECK(BoundedRegex::compile("(?!x)y").has_value());  // lookahead allowed
  CHECK_FALSE(BoundedRegex::compile("(").has_value());
  CHECK_FALSE(BoundedRegex::compile("\\C").has_value());      // never \C
  CHECK_FALSE(BoundedRegex::compile("(*UTF)x").has_value());  // never UTF mode
  CHECK_FALSE(BoundedRegex::compile(std::string(kMaxRegexPatternBytes + 1, 'a')).has_value());
  std::string nested;
  for (std::uint32_t i = 0; i <= kRegexParensNestLimit; ++i) {
    nested += "(";
  }
  nested += "a";
  for (std::uint32_t i = 0; i <= kRegexParensNestLimit; ++i) {
    nested += ")";
  }
  CHECK_FALSE(BoundedRegex::compile(nested).has_value());
  // Catastrophic backtracking is cut off and reported, never silently false.
  auto evil = BoundedRegex::compile("^(a+)+$");
  REQUIRE(evil.has_value());
  const auto r = evil->search(std::string(64, 'a') + "!");
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::InternalAnalyzerUnavailable);
  // Bytes, not characters: invalid UTF-8 subjects are fine.
  auto bytes = BoundedRegex::compile("\\xff");
  REQUIRE(bytes.has_value());
  CHECK(bytes->search("a\xff").value());
}

TEST_CASE("Rule packs round-trip over IPC and are re-validated", "[rules][ipc]") {
  auto pack = load_default_rule_pack();
  REQUIRE(pack.has_value());
  const auto wire = sandbox::ipc::encode(*pack);
  CHECK(wire.size() <= sandbox::ipc::kMaxRulePackWireBytes);
  auto decoded = sandbox::ipc::decode_rule_pack(wire);
  REQUIRE(decoded.has_value());
  CHECK(*decoded == *pack);

  // A pack the loader would reject is rejected by the worker too.
  RulePack bad = *pack;
  bad.rules.front().score_weight = 42.0;
  auto rejected = sandbox::ipc::decode_rule_pack(sandbox::ipc::encode(bad));
  REQUIRE_FALSE(rejected.has_value());
  CHECK(rejected.error().code == ErrorCode::InternalProtocol);

  // Truncation anywhere, trailing bytes and a wrong version are protocol errors.
  for (std::size_t cut : {std::size_t{0}, std::size_t{3}, wire.size() / 2, wire.size() - 1}) {
    INFO(cut);
    CHECK_FALSE(sandbox::ipc::decode_rule_pack(std::span(wire).first(cut)).has_value());
  }
  auto trailing = wire;
  trailing.push_back(std::byte{0});
  CHECK_FALSE(sandbox::ipc::decode_rule_pack(trailing).has_value());
  auto version = wire;
  version[0] = std::byte{0x7f};
  CHECK_FALSE(sandbox::ipc::decode_rule_pack(version).has_value());
}

TEST_CASE("Findings travel in bounded batches", "[rules][ipc][findings]") {
  using namespace sandbox::ipc;
  std::vector<Finding> findings;
  for (int i = 0; i < 3000; ++i) {
    Finding f = test::make_finding("AST-NET-001", Severity::High);
    f.evidence = std::string(1000, static_cast<char>('a' + i % 26));
    findings.push_back(std::move(f));
  }
  const std::vector<Frame> frames = encode_findings(findings);
  CHECK(frames.size() >= 1);
  std::vector<Finding> back;
  for (const Frame& frame : frames) {
    CHECK(frame.type == FrameType::WorkerFindings);
    CHECK(frame.payload.size() <= kFindingsBatchBytes);
    auto batch = decode_findings_batch(frame.payload, kMaxWorkerFindings);
    REQUIRE(batch.has_value());
    back.insert(back.end(), batch->begin(), batch->end());
  }
  REQUIRE(back.size() == findings.size());
  CHECK(back.back().evidence == findings.back().evidence);
  CHECK(encode_findings({}).empty());

  // A batch larger than the receiver allows is a protocol error.
  CHECK_FALSE(decode_findings_batch(frames.front().payload, 1).has_value());
  // Truncated batches are protocol errors.
  const auto& p = frames.front().payload;
  CHECK_FALSE(
      decode_findings_batch(std::span(p).first(p.size() - 1), kMaxWorkerFindings).has_value());
}

TEST_CASE("Worker responses carry the batch count and coverage", "[rules][ipc][coverage]") {
  using namespace sandbox::ipc;
  WorkerResponse response;
  response.batched_findings = 17;
  response.script_coverage = {{3, analyzers::CoverageStatus::Analyzed, ""},
                              {5, analyzers::CoverageStatus::Unanalyzable, "perl"}};
  auto decoded = decode_worker_response(encode(response));
  REQUIRE(decoded.has_value());
  CHECK(decoded->batched_findings == 17);
  REQUIRE(decoded->script_coverage.size() == 2);
  CHECK(decoded->script_coverage[1].entry_index == 5);
  CHECK(decoded->script_coverage[1].status == analyzers::CoverageStatus::Unanalyzable);
  CHECK(decoded->script_coverage[1].detail == "perl");

  // An error response must not carry analysis results.
  WorkerResponse error;
  error.error = Error{ErrorCode::ContainerMalformed, "bad"};
  error.batched_findings = 1;
  CHECK_FALSE(decode_worker_response(encode(error)).has_value());
  error.batched_findings = 0;
  error.script_coverage = response.script_coverage;
  CHECK_FALSE(decode_worker_response(encode(error)).has_value());

  // Details are clipped to the wire bound by the sender...
  WorkerResponse big = response;
  big.script_coverage[1].detail = std::string(analyzers::kMaxCoverageDetailBytes + 100, 'x');
  auto clipped = decode_worker_response(encode(big));
  REQUIRE(clipped.has_value());
  CHECK(clipped->script_coverage[1].detail.size() == analyzers::kMaxCoverageDetailBytes);
  // ...and an out-of-range status is rejected by the receiver.
  WorkerResponse status = response;
  status.script_coverage[0].status = static_cast<analyzers::CoverageStatus>(9);
  CHECK_FALSE(decode_worker_response(encode(status)).has_value());
}
