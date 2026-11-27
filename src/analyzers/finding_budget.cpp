// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <utility>

#include <packguard/analyzers/finding_budget.hpp>

namespace packguard::analyzers {

void note_omitted(Finding& finding, std::size_t count) {
  if (count == 0) {
    return;
  }
  const std::string note =
      " [" + std::to_string(count) + " more occurrence(s) of " + finding.rule_id + " omitted]";
  if (note.size() >= kMaxEvidenceLength) {
    return;
  }
  if (finding.evidence.size() + note.size() > kMaxEvidenceLength) {
    finding.evidence.resize(kMaxEvidenceLength - note.size());
  }
  finding.evidence += note;
}

void FindingBudget::add(Finding finding) {
  std::vector<Slot>& slots = rules_[finding.rule_id];
  if (slots.size() < per_rule_) {
    slots.push_back(Slot{sequence_++, std::move(finding)});
    ++kept_count_;
    return;
  }
  ++omitted_count_;
  ++omitted_by_rule_[finding.rule_id];
  if (slots.empty()) {
    return;  // per_rule_ == 0
  }
  // Replace the least severe kept finding (the latest among equals) when the
  // newcomer is strictly more severe.
  auto weakest = slots.begin();
  for (auto it = slots.begin(); it != slots.end(); ++it) {
    if (it->finding.severity < weakest->finding.severity ||
        (it->finding.severity == weakest->finding.severity && it->sequence > weakest->sequence)) {
      weakest = it;
    }
  }
  if (finding.severity > weakest->finding.severity) {
    *weakest = Slot{sequence_++, std::move(finding)};
  }
}

std::vector<Finding> FindingBudget::take() {
  std::vector<Slot> all;
  all.reserve(kept_count_);
  for (auto& [rule, slots] : rules_) {
    if (slots.empty()) {
      continue;
    }
    const auto omitted = omitted_by_rule_.find(rule);
    if (omitted != omitted_by_rule_.end()) {
      auto last = std::max_element(slots.begin(), slots.end(), [](const Slot& a, const Slot& b) {
        return a.sequence < b.sequence;
      });
      note_omitted(last->finding, omitted->second);
    }
    for (Slot& s : slots) {
      all.push_back(std::move(s));
    }
  }
  std::sort(all.begin(), all.end(),
            [](const Slot& a, const Slot& b) { return a.sequence < b.sequence; });
  std::vector<Finding> out;
  out.reserve(all.size());
  for (Slot& s : all) {
    out.push_back(std::move(s.finding));
  }
  rules_.clear();
  omitted_by_rule_.clear();
  kept_count_ = 0;
  omitted_count_ = 0;
  return out;
}

}  // namespace packguard::analyzers
