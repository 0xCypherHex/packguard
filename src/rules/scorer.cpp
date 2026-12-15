// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <map>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include <packguard/rules/allowlist.hpp>
#include <packguard/rules/scorer.hpp>

namespace packguard::rules {

namespace {

// Base verdict by maximum severity, plus cumulative-score floors.
//                                 info           low            medium          high critical
constexpr ProfileThresholds kPermissive{
    {Verdict::Allow, Verdict::Allow, Verdict::Warn, Verdict::Warn, Verdict::Prompt}, 25, 100, 250};
constexpr ProfileThresholds kBalanced{
    {Verdict::Allow, Verdict::Allow, Verdict::Warn, Verdict::Prompt, Verdict::Block}, 10, 40, 120};
constexpr ProfileThresholds kStrict{
    {Verdict::Allow, Verdict::Warn, Verdict::Prompt, Verdict::Block, Verdict::Block}, 5, 20, 60};

Verdict score_floor(std::uint64_t score, const ProfileThresholds& t) noexcept {
  if (score >= t.block_score) {
    return Verdict::Block;
  }
  if (score >= t.prompt_score) {
    return Verdict::Prompt;
  }
  if (score >= t.warn_score) {
    return Verdict::Warn;
  }
  return Verdict::Allow;
}

bool finding_order(const ScoredFinding& a, const ScoredFinding& b) {
  using Key = std::tuple<bool, int, const std::string&, const std::string&, SourceLocation>;
  const auto key = [](const ScoredFinding& s) {
    return Key{s.suppressed(), -static_cast<int>(s.finding.severity), s.finding.rule_id,
               s.finding.artifact_path, s.finding.location.value_or(SourceLocation{})};
  };
  return key(a) < key(b);
}

// Phase 4C diff order: counted, unchanged, resolved, suppressed; then by
// severity (desc), rule, path and location.
int delta_rank(const ScoredFinding& s) noexcept {
  if (s.suppressed()) {
    return 3;
  }
  if (!s.delta.has_value()) {
    return 0;
  }
  switch (s.delta->kind) {
    case DeltaKind::Added:
    case DeltaKind::Escalated:
      return 0;
    case DeltaKind::Unchanged:
      return 1;
    case DeltaKind::Resolved:
      return 2;
  }
  return 2;
}

bool diff_order(const ScoredFinding& a, const ScoredFinding& b) {
  using Key = std::tuple<int, int, const std::string&, const std::string&, SourceLocation>;
  const auto key = [](const ScoredFinding& s) {
    return Key{delta_rank(s), -static_cast<int>(s.finding.severity), s.finding.rule_id,
               s.finding.artifact_path, s.finding.location.value_or(SourceLocation{})};
  };
  return key(a) < key(b);
}

// 1.0.1 (S1): diminishing returns for repetitions of one rule. Within each
// rule_id, the contributions of the findings that count (unsuppressed; in a
// diff, Added or Escalated) are ranked from largest to smallest, ties in
// report order, and the k-th is multiplied by 0.5^(k-1) and rounded to the
// nearest integer (std::lround). Each counted finding carries its decayed
// contribution, and the risk score is their sum. Findings that do not count
// are not ranked and keep the contribution they would have on their own (for
// audit); they never add to the score. Severities, the maximum severity, the
// exit code, the thresholds and the prompt -> block escalation are untouched:
// six HIGH setuid programs score 30+15+8+4+2+1 = 60 (prompt) instead of 180
// (block), while findings of *different* rules still add up in full.
std::uint64_t apply_repeat_decay(std::vector<ScoredFinding>& findings) {
  // Keys view the findings' own rule_id strings, which outlive the map.
  std::map<std::string_view, std::vector<std::size_t>> by_rule;
  for (std::size_t i = 0; i < findings.size(); ++i) {
    if (findings[i].counted()) {
      by_rule[findings[i].finding.rule_id].push_back(i);
    }
  }
  std::uint64_t total = 0;
  for (auto& [rule, ranked] : by_rule) {
    static_cast<void>(rule);
    std::stable_sort(ranked.begin(), ranked.end(), [&](std::size_t a, std::size_t b) {
      return findings[a].score_contribution > findings[b].score_contribution;
    });
    for (std::size_t k = 0; k < ranked.size(); ++k) {
      ScoredFinding& s = findings[ranked[k]];
      // k < kMaxFindingsPerArtifact, so the exponent fits an int.
      const double decayed =
          std::ldexp(static_cast<double>(s.score_contribution), -static_cast<int>(k));
      s.score_contribution = static_cast<std::uint32_t>(std::lround(decayed));
      total += s.score_contribution;
    }
  }
  return total;
}

void resolve_verdict(Assessment& out, const Policy& policy, const ScoringOptions& options) {
  const ProfileThresholds& t = thresholds_for(policy.profile);
  const Verdict base =
      t.verdict_for_severity[static_cast<std::size_t>(out.max_severity.value_or(Severity::Info))];
  out.verdict = std::max(base, score_floor(out.risk_score, t));
  if (out.verdict == Verdict::Prompt && !options.interactive) {
    out.verdict = Verdict::Block;
    out.prompt_escalated = true;
  }
  out.exit_code = exit_code_for(out.max_severity);
}

}  // namespace

std::string_view to_string(DeltaKind kind) noexcept {
  switch (kind) {
    case DeltaKind::Added:
      return "added";
    case DeltaKind::Escalated:
      return "escalated";
    case DeltaKind::Unchanged:
      return "unchanged";
    case DeltaKind::Resolved:
      return "resolved";
  }
  return "added";
}

std::string_view to_string(Verdict verdict) noexcept {
  switch (verdict) {
    case Verdict::Allow:
      return "allow";
    case Verdict::Warn:
      return "warn";
    case Verdict::Prompt:
      return "prompt";
    case Verdict::Block:
      return "block";
  }
  return "block";
}

const ProfileThresholds& thresholds_for(Profile profile) noexcept {
  switch (profile) {
    case Profile::Permissive:
      return kPermissive;
    case Profile::Balanced:
      return kBalanced;
    case Profile::Strict:
      return kStrict;
  }
  return kStrict;  // out-of-range value: fail towards the strictest profile
}

std::uint32_t severity_points(Severity severity) noexcept {
  switch (severity) {
    case Severity::Info:
      return 0;
    case Severity::Low:
      return 2;
    case Severity::Medium:
      return 10;
    case Severity::High:
      return 30;
    case Severity::Critical:
      return 80;
  }
  return 80;
}

double confidence_factor(Confidence confidence) noexcept {
  switch (confidence) {
    case Confidence::Low:
      return 0.5;
    case Confidence::Medium:
      return 0.8;
    case Confidence::High:
      return 1.0;
  }
  return 1.0;
}

std::uint32_t score_contribution(const Finding& finding) noexcept {
  const double raw = static_cast<double>(severity_points(finding.severity)) *
                     confidence_factor(finding.confidence) * finding.score_weight;
  if (!std::isfinite(raw) || raw <= 0.0) {
    return 0;
  }
  // Bounded by validate_finding: 80 * 1.0 * 10.0 = 800.
  return static_cast<std::uint32_t>(std::lround(raw));
}

std::uint32_t SeverityCounts::total_active() const noexcept {
  std::uint32_t total = 0;
  for (const std::uint32_t n : active) {
    total += n;
  }
  return total;
}

Result<Assessment> assess(std::vector<Finding> findings, const Policy& policy,
                          const ScoringOptions& options) {
  if (findings.size() > kMaxFindingsPerArtifact) {
    return fail(ErrorCode::InternalProtocol,
                "analyzer reported " + std::to_string(findings.size()) +
                    " findings, exceeding the limit of " + std::to_string(kMaxFindingsPerArtifact));
  }
  if (options.package_name.has_value() && !is_valid_package_name(*options.package_name)) {
    return fail(ErrorCode::InternalProtocol, "analyzer reported an invalid package name");
  }

  Assessment out;
  out.profile = policy.profile;
  out.findings.reserve(findings.size());

  std::optional<std::string_view> package_name;
  if (options.package_name.has_value()) {
    package_name = *options.package_name;
  }

  for (Finding& finding : findings) {
    if (auto valid = validate_finding(finding); !valid) {
      return fail(std::move(valid).error());
    }
    ScoredFinding scored;
    scored.score_contribution = score_contribution(finding);
    if (const auto match = find_allowlist_match(policy.allowlist, finding, package_name)) {
      scored.suppression = Suppression{*match, policy.allowlist[*match].reason};
      ++out.counts.suppressed;
    } else {
      ++out.counts.active[static_cast<std::size_t>(finding.severity)];
      if (!out.max_severity.has_value() || finding.severity > *out.max_severity) {
        out.max_severity = finding.severity;
      }
    }
    scored.finding = std::move(finding);
    out.findings.push_back(std::move(scored));
  }

  std::stable_sort(out.findings.begin(), out.findings.end(), finding_order);
  out.risk_score = apply_repeat_decay(out.findings);
  resolve_verdict(out, policy, options);
  return out;
}

DeltaCounts count_deltas(const Assessment& assessment) noexcept {
  DeltaCounts c;
  for (const ScoredFinding& s : assessment.findings) {
    if (!s.delta.has_value()) {
      continue;
    }
    switch (s.delta->kind) {
      case DeltaKind::Added:
        ++c.added;
        break;
      case DeltaKind::Escalated:
        ++c.escalated;
        break;
      case DeltaKind::Unchanged:
        ++c.unchanged;
        break;
      case DeltaKind::Resolved:
        ++c.resolved;
        break;
    }
    if (s.suppressed() &&
        (s.delta->kind == DeltaKind::Added || s.delta->kind == DeltaKind::Escalated)) {
      ++c.suppressed;
    }
  }
  return c;
}

Result<Assessment> assess_diff(std::vector<DeltaFinding> findings, const Policy& policy,
                               const ScoringOptions& candidate, const ScoringOptions& baseline) {
  if (findings.size() > kMaxFindingsPerArtifact) {
    return fail(ErrorCode::InternalProtocol,
                "diff reported " + std::to_string(findings.size()) +
                    " findings, exceeding the limit of " + std::to_string(kMaxFindingsPerArtifact));
  }
  for (const ScoringOptions* o : {&candidate, &baseline}) {
    if (o->package_name.has_value() && !is_valid_package_name(*o->package_name)) {
      return fail(ErrorCode::InternalProtocol, "analyzer reported an invalid package name");
    }
  }
  const auto name_of = [](const ScoringOptions& o) -> std::optional<std::string_view> {
    if (o.package_name.has_value()) {
      return std::string_view(*o.package_name);
    }
    return std::nullopt;
  };

  Assessment out;
  out.profile = policy.profile;
  out.findings.reserve(findings.size());
  for (DeltaFinding& d : findings) {
    if (auto valid = validate_finding(d.finding); !valid) {
      return fail(std::move(valid).error());
    }
    if (static_cast<std::uint8_t>(d.delta.kind) > static_cast<std::uint8_t>(DeltaKind::Resolved)) {
      return fail(ErrorCode::InternalInvariant, "diff finding with an invalid delta kind");
    }
    ScoredFinding scored;
    scored.score_contribution = score_contribution(d.finding);
    const bool resolved = d.delta.kind == DeltaKind::Resolved;
    if (const auto match = find_allowlist_match(policy.allowlist, d.finding,
                                                name_of(resolved ? baseline : candidate))) {
      scored.suppression = Suppression{*match, policy.allowlist[*match].reason};
      ++out.counts.suppressed;
    }
    scored.delta = std::move(d.delta);
    if (scored.counted()) {
      ++out.counts.active[static_cast<std::size_t>(d.finding.severity)];
      if (!out.max_severity.has_value() || d.finding.severity > *out.max_severity) {
        out.max_severity = d.finding.severity;
      }
    }
    scored.finding = std::move(d.finding);
    out.findings.push_back(std::move(scored));
  }
  std::stable_sort(out.findings.begin(), out.findings.end(), diff_order);
  out.risk_score = apply_repeat_decay(out.findings);
  resolve_verdict(out, policy, candidate);
  return out;
}

}  // namespace packguard::rules
