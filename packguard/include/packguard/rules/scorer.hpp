// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Scoring & verdict engine.
//
//   contribution(f) = round(severity_points(f.severity)
//                           * confidence_factor(f.confidence)
//                           * f.score_weight)
//   risk_score      = sum of contributions of UNSUPPRESSED findings
//
//   verdict = max(profile.verdict_for[max_unsuppressed_severity],
//                 profile score floor for risk_score)
//   Prompt is escalated to Block when the run is non-interactive.
//
//   exit code = exit_code_for(max_unsuppressed_severity)   (see exit_codes.hpp)
//
// The exit code depends only on severities so that it keeps the documented
// meaning (0 = INFO/LOW only, 10/20/30 = MEDIUM/HIGH/CRITICAL). The profile
// and the cumulative score drive the verdict that hooks act upon.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/exit_codes.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/core/result.hpp>
#include <packguard/rules/policy.hpp>

namespace packguard::rules {

// Ordered: a larger enumerator is a stricter outcome.
enum class Verdict : std::uint8_t { Allow = 0, Warn = 1, Prompt = 2, Block = 3 };

[[nodiscard]] std::string_view to_string(Verdict verdict) noexcept;

inline constexpr std::size_t kMaxFindingsPerArtifact = 100'000;

struct ProfileThresholds {
  // Indexed by Severity (Info..Critical).
  std::array<Verdict, kSeverityCount> verdict_for_severity;
  std::uint64_t warn_score;
  std::uint64_t prompt_score;
  std::uint64_t block_score;
};

[[nodiscard]] const ProfileThresholds& thresholds_for(Profile profile) noexcept;

[[nodiscard]] std::uint32_t severity_points(Severity severity) noexcept;
[[nodiscard]] double confidence_factor(Confidence confidence) noexcept;

// Computes the score contribution of a single (validated) finding.
[[nodiscard]] std::uint32_t score_contribution(const Finding& finding) noexcept;

struct Suppression {
  std::size_t allowlist_index{0};
  std::string reason;
};

struct ScoredFinding {
  Finding finding;
  std::uint32_t score_contribution{0};  // computed even when suppressed, for audit
  std::optional<Suppression> suppression;

  [[nodiscard]] bool suppressed() const noexcept { return suppression.has_value(); }
};

struct SeverityCounts {
  std::array<std::uint32_t, kSeverityCount> active{};  // unsuppressed, by severity
  std::uint32_t suppressed{0};

  [[nodiscard]] std::uint32_t of(Severity severity) const noexcept {
    return active[static_cast<std::size_t>(severity)];
  }
  [[nodiscard]] std::uint32_t total_active() const noexcept;
};

struct ScoringOptions {
  bool interactive{false};
  std::optional<std::string> package_name;  // for package-scoped allowlist entries
};

struct Assessment {
  Profile profile{Profile::Balanced};
  // Sorted: unsuppressed first, then severity (desc), rule_id, path, location.
  std::vector<ScoredFinding> findings;
  SeverityCounts counts;
  std::uint64_t risk_score{0};
  std::optional<Severity> max_severity;  // over unsuppressed findings
  Verdict verdict{Verdict::Allow};
  bool prompt_escalated{false};  // Prompt turned into Block (non-interactive)
  ExitCode exit_code{ExitCode::Clean};
};

// Validates, filters, scores and resolves the verdict. Any invalid finding is
// an InternalProtocol error: the whole assessment fails closed.
[[nodiscard]] Result<Assessment> assess(std::vector<Finding> findings, const Policy& policy,
                                        const ScoringOptions& options);

}  // namespace packguard::rules
