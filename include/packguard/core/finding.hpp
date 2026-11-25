// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// The typed security finding emitted by analyzers.
#pragma once

#include <compare>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <packguard/core/result.hpp>
#include <packguard/core/sha256.hpp>

namespace packguard {

enum class Category : std::uint8_t { Container, Script, Filesystem, Elf, SupplyChain, Diff };

// Ordered: a larger enumerator value is strictly more severe.
enum class Severity : std::uint8_t { Info = 0, Low = 1, Medium = 2, High = 3, Critical = 4 };

enum class Confidence : std::uint8_t { Low = 0, Medium = 1, High = 2 };

inline constexpr std::size_t kSeverityCount = 5;

struct SourceLocation {
  std::uint32_t line{0};    // 1-based
  std::uint32_t column{0};  // 1-based; 0 means "column unknown"

  friend constexpr auto operator<=>(const SourceLocation&, const SourceLocation&) = default;
};

struct Finding {
  std::string rule_id;  // e.g. "PG-SCRIPT-001"
  Category category{Category::Container};
  Severity severity{Severity::Info};
  Confidence confidence{Confidence::Low};
  double score_weight{1.0};   // rule-specific multiplier, [0, kMaxScoreWeight]
  std::string artifact_path;  // path of the offending member inside the package
  std::optional<SourceLocation> location;
  std::string evidence;          // untrusted excerpt; sanitised by every reporter
  std::string rationale;         // why this matters
  std::string remediation;       // what an operator should do
  Sha256Digest artifact_sha256;  // digest of the artifact the finding is bound to
};

// --- Boundary limits enforced on every finding entering the scorer ----------
inline constexpr std::size_t kMaxRuleIdLength = 64;
inline constexpr std::size_t kMaxArtifactPathLength = 4096;
inline constexpr std::size_t kMaxEvidenceLength = 4096;
inline constexpr std::size_t kMaxRationaleLength = 4096;
inline constexpr std::size_t kMaxRemediationLength = 4096;
inline constexpr double kMaxScoreWeight = 10.0;

[[nodiscard]] std::string_view to_string(Category value) noexcept;
[[nodiscard]] std::string_view to_string(Severity value) noexcept;
[[nodiscard]] std::string_view to_string(Confidence value) noexcept;

[[nodiscard]] std::optional<Category> parse_category(std::string_view text) noexcept;
[[nodiscard]] std::optional<Severity> parse_severity(std::string_view text) noexcept;
[[nodiscard]] std::optional<Confidence> parse_confidence(std::string_view text) noexcept;

// Rule identifiers: an uppercase ASCII letter followed by up to 63 characters
// from [A-Z0-9_.-]. No wildcards, whitespace or lowercase letters.
[[nodiscard]] bool is_valid_rule_id(std::string_view rule_id) noexcept;

// Validates every field against the limits above. Analyzer output crosses a
// trust boundary, so any violation is an InternalProtocol error (fail closed).
[[nodiscard]] Result<void> validate_finding(const Finding& finding);

}  // namespace packguard
