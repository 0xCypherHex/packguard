// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <cmath>
#include <string>

#include <packguard/core/finding.hpp>

namespace packguard {

std::string_view to_string(Category value) noexcept {
  switch (value) {
    case Category::Container:
      return "container";
    case Category::Script:
      return "script";
    case Category::Filesystem:
      return "filesystem";
    case Category::Elf:
      return "elf";
    case Category::SupplyChain:
      return "supply_chain";
    case Category::Diff:
      return "diff";
  }
  return "invalid";
}

std::string_view to_string(Severity value) noexcept {
  switch (value) {
    case Severity::Info:
      return "info";
    case Severity::Low:
      return "low";
    case Severity::Medium:
      return "medium";
    case Severity::High:
      return "high";
    case Severity::Critical:
      return "critical";
  }
  return "invalid";
}

std::string_view to_string(Confidence value) noexcept {
  switch (value) {
    case Confidence::Low:
      return "low";
    case Confidence::Medium:
      return "medium";
    case Confidence::High:
      return "high";
  }
  return "invalid";
}

std::optional<Category> parse_category(std::string_view text) noexcept {
  for (const Category c : {Category::Container, Category::Script, Category::Filesystem,
                           Category::Elf, Category::SupplyChain, Category::Diff}) {
    if (to_string(c) == text) {
      return c;
    }
  }
  return std::nullopt;
}

std::optional<Severity> parse_severity(std::string_view text) noexcept {
  for (const Severity s :
       {Severity::Info, Severity::Low, Severity::Medium, Severity::High, Severity::Critical}) {
    if (to_string(s) == text) {
      return s;
    }
  }
  return std::nullopt;
}

std::optional<Confidence> parse_confidence(std::string_view text) noexcept {
  for (const Confidence c : {Confidence::Low, Confidence::Medium, Confidence::High}) {
    if (to_string(c) == text) {
      return c;
    }
  }
  return std::nullopt;
}

bool is_valid_rule_id(std::string_view rule_id) noexcept {
  if (rule_id.empty() || rule_id.size() > kMaxRuleIdLength) {
    return false;
  }
  if (rule_id.front() < 'A' || rule_id.front() > 'Z') {
    return false;
  }
  for (const char c : rule_id) {
    const bool ok =
        (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
    if (!ok) {
      return false;
    }
  }
  return true;
}

namespace {

Unexpected<Error> protocol_error(const Finding& f, std::string_view what) {
  std::string msg = "invalid finding";
  if (is_valid_rule_id(f.rule_id)) {
    msg += " '" + f.rule_id + "'";
  }
  msg += ": ";
  msg += what;
  return fail(ErrorCode::InternalProtocol, std::move(msg));
}

}  // namespace

Result<void> validate_finding(const Finding& f) {
  if (!is_valid_rule_id(f.rule_id)) {
    return protocol_error(f, "rule_id is empty, too long or contains invalid characters");
  }
  if (static_cast<std::uint8_t>(f.category) > static_cast<std::uint8_t>(Category::Diff)) {
    return protocol_error(f, "category out of range");
  }
  if (static_cast<std::uint8_t>(f.severity) > static_cast<std::uint8_t>(Severity::Critical)) {
    return protocol_error(f, "severity out of range");
  }
  if (static_cast<std::uint8_t>(f.confidence) > static_cast<std::uint8_t>(Confidence::High)) {
    return protocol_error(f, "confidence out of range");
  }
  if (!std::isfinite(f.score_weight) || f.score_weight < 0.0 || f.score_weight > kMaxScoreWeight) {
    return protocol_error(f, "score_weight must be a finite number in [0, 10]");
  }
  if (f.artifact_path.empty() || f.artifact_path.size() > kMaxArtifactPathLength) {
    return protocol_error(f, "artifact_path is empty or exceeds 4096 bytes");
  }
  if (f.artifact_path.find('\0') != std::string::npos) {
    return protocol_error(f, "artifact_path contains a NUL byte");
  }
  if (f.location.has_value() && f.location->line == 0) {
    return protocol_error(f, "source location line numbers are 1-based");
  }
  if (f.evidence.size() > kMaxEvidenceLength) {
    return protocol_error(f, "evidence exceeds 4096 bytes");
  }
  if (f.rationale.empty() || f.rationale.size() > kMaxRationaleLength) {
    return protocol_error(f, "rationale is empty or exceeds 4096 bytes");
  }
  if (f.remediation.size() > kMaxRemediationLength) {
    return protocol_error(f, "remediation exceeds 4096 bytes");
  }
  return ok();
}

}  // namespace packguard
