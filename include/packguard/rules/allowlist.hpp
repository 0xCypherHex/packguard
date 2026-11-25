// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Hash-pinned allowlist matching.
#pragma once

#include <cstddef>
#include <optional>
#include <span>
#include <string_view>

#include <packguard/core/finding.hpp>
#include <packguard/rules/policy.hpp>

namespace packguard::rules {

// Returns the index of the first entry that suppresses `finding`, or nullopt.
//
// An entry matches only if ALL of the following hold:
//   * entry.rule_id == finding.rule_id         (exact, case-sensitive)
//   * entry.sha256  == finding.artifact_sha256 (all 32 bytes)
//   * entry.package_name is unset, or equals `package_name` — if the entry
//     names a package but the package name is unknown, it does NOT match.
//
// Any change to the artifact therefore invalidates its exceptions.
[[nodiscard]] std::optional<std::size_t> find_allowlist_match(
    std::span<const AllowlistEntry> entries, const Finding& finding,
    std::optional<std::string_view> package_name) noexcept;

}  // namespace packguard::rules
