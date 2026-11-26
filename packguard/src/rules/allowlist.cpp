// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <packguard/rules/allowlist.hpp>

namespace packguard::rules {

std::optional<std::size_t> find_allowlist_match(
    std::span<const AllowlistEntry> entries, const Finding& finding,
    std::optional<std::string_view> package_name) noexcept {
  for (std::size_t i = 0; i < entries.size(); ++i) {
    const AllowlistEntry& entry = entries[i];
    if (entry.rule_id != finding.rule_id) {
      continue;
    }
    if (entry.sha256 != finding.artifact_sha256) {
      continue;
    }
    if (entry.package_name.has_value()) {
      if (!package_name.has_value() || *package_name != *entry.package_name) {
        continue;
      }
    }
    return i;
  }
  return std::nullopt;
}

}  // namespace packguard::rules
