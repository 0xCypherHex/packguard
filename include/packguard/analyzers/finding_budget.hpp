// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Bounded, severity-preserving finding collection for the Phase 4A
// analyzers (ELF, filesystem, supply chain).
//
// Each analyzer has a fixed share of the static-analysis worker's finding
// budget (ipc::kMaxWorkerFindings): at most `per_rule` findings per rule
// and a known number of rules, checked with static_assert next to the
// analyzer. When a rule overflows, a newcomer that is MORE severe than the
// least severe finding kept for that rule replaces it, so the most severe
// occurrences - the ones that decide the exit code - are never dropped by
// the cap. The last kept finding of an overflowing rule states how many
// occurrences were omitted. Nothing fails because a package is noisy.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include <packguard/core/finding.hpp>

namespace packguard::analyzers {

class FindingBudget {
 public:
  explicit FindingBudget(std::size_t per_rule) noexcept : per_rule_(per_rule) {}

  void add(Finding finding);

  // Kept findings in arrival order, with omission notes appended.
  [[nodiscard]] std::vector<Finding> take();

  [[nodiscard]] std::size_t kept() const noexcept { return kept_count_; }
  [[nodiscard]] std::size_t omitted() const noexcept { return omitted_count_; }

 private:
  struct Slot {
    std::uint64_t sequence{0};
    Finding finding;
  };
  std::size_t per_rule_;
  std::uint64_t sequence_{0};
  std::size_t kept_count_{0};
  std::size_t omitted_count_{0};
  std::map<std::string, std::vector<Slot>> rules_;
  std::map<std::string, std::size_t> omitted_by_rule_;
};

// Appends " [N more occurrence(s) of RULE omitted]" to the evidence,
// clipping it to kMaxEvidenceLength.
void note_omitted(Finding& finding, std::size_t count);

}  // namespace packguard::analyzers
