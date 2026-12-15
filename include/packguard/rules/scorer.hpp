// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Scoring & verdict engine.
//
//   contribution(f) = round(severity_points(f.severity)
//                           * confidence_factor(f.confidence)
//                           * f.score_weight)
//   1.0.1: within each rule_id, the contributions of the counted findings
//   (UNSUPPRESSED; for a diff, Added or Escalated) are ranked largest first
//   (ties in report order) and the k-th becomes round(contribution * 0.5^(k-1))
//   risk_score      = sum of those decayed contributions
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
#include <packguard/core/sha256.hpp>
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

// Phase 4C: how a finding of `packguard diff` relates to the baseline (old)
// package. Only Added and Escalated findings are introduced by the candidate
// (new) package; they alone decide the exit code and the verdict of a diff.
enum class DeltaKind : std::uint8_t {
  Added = 0,      // only in the candidate (or a diff finding)
  Escalated = 1,  // in both, more severe in the candidate
  Unchanged = 2,  // in both, as severe or less severe in the candidate (pre-existing)
  Resolved = 3,   // only in the baseline; the finding is the baseline's
};

[[nodiscard]] std::string_view to_string(DeltaKind kind) noexcept;

struct FindingDelta {
  DeltaKind kind{DeltaKind::Added};
  // Escalated/Unchanged: the matching baseline finding. Resolved: the
  // finding itself is the baseline finding, so these stay empty.
  std::optional<Severity> baseline_severity;
  std::optional<Sha256Digest> baseline_sha256;
  std::optional<SourceLocation> baseline_location;

  friend bool operator==(const FindingDelta&, const FindingDelta&) = default;
};

struct ScoredFinding {
  Finding finding;
  // Counted findings: the decayed contribution (they sum to risk_score).
  // Others (suppressed, unchanged, resolved): the finding's own contribution,
  // kept for audit; they are not ranked and never add to the score.
  std::uint32_t score_contribution{0};
  std::optional<Suppression> suppression;
  std::optional<FindingDelta> delta{};  // diff reports only

  [[nodiscard]] bool suppressed() const noexcept { return suppression.has_value(); }
  // Whether the finding decides the exit code and verdict: unsuppressed, and
  // for a diff introduced by the candidate (Added or Escalated).
  [[nodiscard]] bool counted() const noexcept {
    return !suppressed() && (!delta.has_value() || delta->kind == DeltaKind::Added ||
                             delta->kind == DeltaKind::Escalated);
  }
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
  // Diff assessments: counted (added/escalated) first, then unchanged, then
  // resolved, then suppressed; each group by severity (desc), rule, path.
  std::vector<ScoredFinding> findings;
  // Over unsuppressed findings; for a diff over counted findings only
  // (counts.suppressed always counts every suppressed finding).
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

// Phase 4C: a classified finding of `packguard diff`.
struct DeltaFinding {
  Finding finding;
  FindingDelta delta;
};

struct DeltaCounts {
  std::uint32_t added{0};
  std::uint32_t escalated{0};
  std::uint32_t unchanged{0};
  std::uint32_t resolved{0};
  std::uint32_t suppressed{0};  // of the added and escalated findings

  friend bool operator==(const DeltaCounts&, const DeltaCounts&) = default;
};

[[nodiscard]] DeltaCounts count_deltas(const Assessment& assessment) noexcept;

// Diff assessment: every finding is validated and matched against the
// allowlist (resolved findings with `baseline` options, all others with
// `candidate` options), but only counted findings (unsuppressed Added or
// Escalated) contribute to counts, risk score, maximum severity, verdict
// and exit code. Unchanged and resolved findings stay in the report.
[[nodiscard]] Result<Assessment> assess_diff(std::vector<DeltaFinding> findings,
                                             const Policy& policy,
                                             const ScoringOptions& candidate,
                                             const ScoringOptions& baseline);

}  // namespace packguard::rules
