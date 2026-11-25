// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <cmath>
#include <limits>
#include <optional>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <packguard/rules/scorer.hpp>

#include "test_support.hpp"

using packguard::Confidence;
using packguard::ErrorCode;
using packguard::ExitCode;
using packguard::Finding;
using packguard::Severity;
using packguard::rules::assess;
using packguard::rules::Policy;
using packguard::rules::Profile;
using packguard::rules::ScoringOptions;
using packguard::rules::Verdict;
using packguard::test::make_finding;

namespace {

Policy policy_with(Profile profile) {
  Policy p;
  p.profile = profile;
  return p;
}

ScoringOptions interactive(bool value) {
  ScoringOptions o;
  o.interactive = value;
  return o;
}

std::vector<Finding> repeat(const Finding& f, std::size_t n) {
  std::vector<Finding> out;
  for (std::size_t i = 0; i < n; ++i) {
    Finding copy = f;
    copy.artifact_path = "file" + std::to_string(i);
    out.push_back(copy);
  }
  return out;
}

}  // namespace

TEST_CASE("Verdict and exit-code matrix across all profiles", "[scorer][matrix]") {
  struct Row {
    std::optional<Severity> severity;  // nullopt: no findings at all
    Verdict permissive;
    Verdict balanced;
    Verdict strict;
    ExitCode exit;
  };
  const Row rows[] = {
      {std::nullopt, Verdict::Allow, Verdict::Allow, Verdict::Allow, ExitCode::Clean},
      {Severity::Info, Verdict::Allow, Verdict::Allow, Verdict::Allow, ExitCode::Clean},
      {Severity::Low, Verdict::Allow, Verdict::Allow, Verdict::Warn, ExitCode::Clean},
      {Severity::Medium, Verdict::Warn, Verdict::Warn, Verdict::Prompt, ExitCode::Medium},
      {Severity::High, Verdict::Warn, Verdict::Prompt, Verdict::Block, ExitCode::High},
      {Severity::Critical, Verdict::Prompt, Verdict::Block, Verdict::Block, ExitCode::Critical},
  };

  for (const Row& row : rows) {
    std::vector<Finding> findings;
    if (row.severity.has_value()) {
      findings.push_back(make_finding("PG-TEST-001", *row.severity));
    }
    for (const auto& [profile, expected] :
         {std::pair{Profile::Permissive, row.permissive},
          std::pair{Profile::Balanced, row.balanced}, std::pair{Profile::Strict, row.strict}}) {
      INFO("severity=" << (row.severity ? packguard::to_string(*row.severity) : "none")
                       << " profile=" << packguard::rules::to_string(profile));

      const auto inter = assess(findings, policy_with(profile), interactive(true));
      REQUIRE(inter.has_value());
      CHECK(inter->verdict == expected);
      CHECK_FALSE(inter->prompt_escalated);
      CHECK(inter->exit_code == row.exit);
      CHECK(inter->profile == profile);

      // Non-interactive runs never leave a decision open: prompt -> block.
      const auto batch = assess(findings, policy_with(profile), interactive(false));
      REQUIRE(batch.has_value());
      const Verdict batch_expected = expected == Verdict::Prompt ? Verdict::Block : expected;
      CHECK(batch->verdict == batch_expected);
      CHECK(batch->prompt_escalated == (expected == Verdict::Prompt));
      CHECK(batch->exit_code == row.exit);  // exit code is profile-independent
    }
  }
}

TEST_CASE("Exit code follows the most severe finding", "[scorer]") {
  std::vector<Finding> findings = {
      make_finding("PG-A-1", Severity::Low),
      make_finding("PG-B-1", Severity::High),
      make_finding("PG-C-1", Severity::Medium),
  };
  const auto a = assess(findings, policy_with(Profile::Balanced), {});
  REQUIRE(a.has_value());
  REQUIRE(a->max_severity.has_value());
  CHECK(*a->max_severity == Severity::High);
  CHECK(a->exit_code == ExitCode::High);
  CHECK(a->counts.of(Severity::Low) == 1);
  CHECK(a->counts.of(Severity::Medium) == 1);
  CHECK(a->counts.of(Severity::High) == 1);
  CHECK(a->counts.total_active() == 3);
  CHECK(a->risk_score == 2 + 30 + 10);
}

TEST_CASE("Score contributions combine severity, confidence and weight", "[scorer]") {
  using packguard::rules::score_contribution;
  CHECK(score_contribution(make_finding("PG-X-1", Severity::Info)) == 0);
  CHECK(score_contribution(make_finding("PG-X-1", Severity::Low)) == 2);
  CHECK(score_contribution(make_finding("PG-X-1", Severity::Medium, Confidence::Low)) == 5);
  CHECK(score_contribution(make_finding("PG-X-1", Severity::Medium, Confidence::Medium)) == 8);
  CHECK(score_contribution(make_finding("PG-X-1", Severity::High, Confidence::Medium, 2.5)) == 60);
  CHECK(score_contribution(make_finding("PG-X-1", Severity::Critical, Confidence::High, 10.0)) ==
        800);
  CHECK(score_contribution(make_finding("PG-X-1", Severity::Critical, Confidence::High, 0.0)) == 0);
}

TEST_CASE("Cumulative score raises verdicts but never the exit code", "[scorer]") {
  SECTION("balanced: many mediums escalate warn -> prompt -> block") {
    const Finding medium = make_finding("PG-M-1", Severity::Medium);
    auto a = assess(repeat(medium, 3), policy_with(Profile::Balanced), interactive(true));
    REQUIRE(a.has_value());
    CHECK(a->risk_score == 30);
    CHECK(a->verdict == Verdict::Warn);

    a = assess(repeat(medium, 4), policy_with(Profile::Balanced), interactive(true));
    REQUIRE(a.has_value());
    CHECK(a->risk_score == 40);
    CHECK(a->verdict == Verdict::Prompt);

    a = assess(repeat(medium, 12), policy_with(Profile::Balanced), interactive(true));
    REQUIRE(a.has_value());
    CHECK(a->risk_score == 120);
    CHECK(a->verdict == Verdict::Block);
    CHECK(a->exit_code == ExitCode::Medium);
  }
  SECTION("strict: many low findings prompt while the exit code stays clean") {
    const auto a = assess(repeat(make_finding("PG-L-1", Severity::Low), 10),
                          policy_with(Profile::Strict), interactive(true));
    REQUIRE(a.has_value());
    CHECK(a->risk_score == 20);
    CHECK(a->verdict == Verdict::Prompt);
    CHECK(a->exit_code == ExitCode::Clean);
  }
  SECTION("permissive: score floor turns low findings into a warning") {
    const auto a = assess(repeat(make_finding("PG-L-1", Severity::Low), 13),
                          policy_with(Profile::Permissive), interactive(true));
    REQUIRE(a.has_value());
    CHECK(a->risk_score == 26);
    CHECK(a->verdict == Verdict::Warn);
  }
  SECTION("permissive: heavily weighted high findings reach block") {
    const auto a = assess(repeat(make_finding("PG-H-1", Severity::High, Confidence::High, 9.0), 1),
                          policy_with(Profile::Permissive), interactive(true));
    REQUIRE(a.has_value());
    CHECK(a->risk_score == 270);
    CHECK(a->verdict == Verdict::Block);
  }
}

TEST_CASE("Invalid findings fail the whole assessment closed", "[scorer][validation]") {
  auto expect_protocol_error = [](Finding f) {
    const auto a = assess({std::move(f)}, policy_with(Profile::Permissive), {});
    REQUIRE_FALSE(a.has_value());
    CHECK(a.error().code == ErrorCode::InternalProtocol);
    CHECK(packguard::exit_code_for(a.error()) == ExitCode::SecurityAbort);
  };

  Finding f = make_finding("PG-X-1", Severity::Low);

  SECTION("NaN weight") {
    f.score_weight = std::numeric_limits<double>::quiet_NaN();
    expect_protocol_error(f);
  }
  SECTION("infinite weight") {
    f.score_weight = std::numeric_limits<double>::infinity();
    expect_protocol_error(f);
  }
  SECTION("negative weight") {
    f.score_weight = -0.5;
    expect_protocol_error(f);
  }
  SECTION("weight above maximum") {
    f.score_weight = 10.5;
    expect_protocol_error(f);
  }
  SECTION("malformed rule id") {
    f.rule_id = "pg script";
    expect_protocol_error(f);
  }
  SECTION("empty artifact path") {
    f.artifact_path.clear();
    expect_protocol_error(f);
  }
  SECTION("NUL in artifact path") {
    f.artifact_path = std::string("a\0b", 3);
    expect_protocol_error(f);
  }
  SECTION("empty rationale") {
    f.rationale.clear();
    expect_protocol_error(f);
  }
  SECTION("oversized evidence") {
    f.evidence = std::string(packguard::kMaxEvidenceLength + 1, 'e');
    expect_protocol_error(f);
  }
  SECTION("zero line number") {
    f.location = packguard::SourceLocation{0, 1};
    expect_protocol_error(f);
  }
  SECTION("out-of-range severity value") {
    f.severity = static_cast<Severity>(9);
    expect_protocol_error(f);
  }
  SECTION("invalid package name from the analyzer") {
    ScoringOptions o;
    o.package_name = "../../etc";
    const auto a = assess({make_finding("PG-X-1", Severity::Low)}, Policy{}, o);
    REQUIRE_FALSE(a.has_value());
    CHECK(a.error().code == ErrorCode::InternalProtocol);
  }
}

TEST_CASE("Findings are ordered deterministically", "[scorer]") {
  Finding low = make_finding("PG-B-1", Severity::Low);
  Finding crit = make_finding("PG-Z-9", Severity::Critical);
  Finding high_b = make_finding("PG-B-2", Severity::High);
  Finding high_a = make_finding("PG-A-2", Severity::High);
  Finding high_a_line1 = high_a;
  high_a_line1.location = packguard::SourceLocation{1, 1};

  const auto a = assess({low, high_b, crit, high_a, high_a_line1}, Policy{}, {});
  REQUIRE(a.has_value());
  REQUIRE(a->findings.size() == 5);
  CHECK(a->findings[0].finding.rule_id == "PG-Z-9");
  CHECK(a->findings[1].finding.rule_id == "PG-A-2");
  CHECK(a->findings[1].finding.location->line == 1);
  CHECK(a->findings[2].finding.rule_id == "PG-A-2");
  CHECK(a->findings[2].finding.location->line == 12);
  CHECK(a->findings[3].finding.rule_id == "PG-B-2");
  CHECK(a->findings[4].finding.rule_id == "PG-B-1");
}

TEST_CASE("Profile threshold tables are monotonic", "[scorer]") {
  const auto profile = GENERATE(Profile::Permissive, Profile::Balanced, Profile::Strict);
  const auto& t = packguard::rules::thresholds_for(profile);
  CHECK(t.warn_score < t.prompt_score);
  CHECK(t.prompt_score < t.block_score);
  for (std::size_t i = 1; i < t.verdict_for_severity.size(); ++i) {
    CHECK(t.verdict_for_severity[i] >= t.verdict_for_severity[i - 1]);
  }
  CHECK(t.verdict_for_severity[static_cast<std::size_t>(Severity::Info)] == Verdict::Allow);
  // Critical findings are never silently allowed in any profile.
  CHECK(t.verdict_for_severity[static_cast<std::size_t>(Severity::Critical)] >= Verdict::Prompt);
}

TEST_CASE("Profiles are ordered from permissive to strict", "[scorer]") {
  const auto& p = packguard::rules::thresholds_for(Profile::Permissive);
  const auto& b = packguard::rules::thresholds_for(Profile::Balanced);
  const auto& s = packguard::rules::thresholds_for(Profile::Strict);
  for (std::size_t i = 0; i < packguard::kSeverityCount; ++i) {
    CHECK(p.verdict_for_severity[i] <= b.verdict_for_severity[i]);
    CHECK(b.verdict_for_severity[i] <= s.verdict_for_severity[i]);
  }
  CHECK(p.block_score > b.block_score);
  CHECK(b.block_score > s.block_score);
}

TEST_CASE("Finding-count limit", "[scorer]") {
  std::vector<Finding> many(packguard::rules::kMaxFindingsPerArtifact + 1,
                            make_finding("PG-X-1", Severity::Info));
  const auto a = assess(std::move(many), Policy{}, {});
  REQUIRE_FALSE(a.has_value());
  CHECK(a.error().code == ErrorCode::InternalProtocol);
}
