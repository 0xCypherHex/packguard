// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// TOML policy loading. The policy is administrator configuration, not package
// content, but it is still parsed defensively: bounded size, strict schema
// (unknown keys are errors), range-checked limits and, when running as root,
// ownership/permission checks so that an unprivileged user cannot weaken it.
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/file_io.hpp>
#include <packguard/core/result.hpp>
#include <packguard/rules/policy.hpp>

namespace packguard::rules {

inline constexpr std::size_t kMaxPolicyFileBytes = 1024 * 1024;
inline constexpr std::int64_t kPolicySchemaVersion = 1;
// Phase 5A: the standalone allowlist file (allowlist.toml).
inline constexpr std::int64_t kAllowlistSchemaVersion = 1;

enum class PermissionCheck : std::uint8_t {
  Auto,     // enforce when the effective UID is 0
  Enforce,  // always enforce
  Skip,     // never enforce (tests, fuzzing)
};

// Parses policy text. `source_name` is used in diagnostics and recorded as
// Policy::source.
[[nodiscard]] Result<Policy> parse_policy(std::string_view toml_text, std::string_view source_name);

// Verifies that a policy file cannot be modified by unprivileged users:
// owned by root (or by `expected_owner`), and not group/world writable.
[[nodiscard]] Result<void> check_policy_permissions(const FileInfo& info,
                                                    const std::filesystem::path& path,
                                                    uid_t expected_owner);

// Loads and parses a policy file.
[[nodiscard]] Result<Policy> load_policy_file(const std::filesystem::path& path,
                                              PermissionCheck check = PermissionCheck::Auto);

// Resolves the effective policy:
//  * explicit path given  -> it must load successfully;
//  * otherwise, if `default_path` exists -> it must load successfully;
//  * otherwise -> built-in defaults (balanced profile, empty allowlist).
[[nodiscard]] Result<Policy> load_effective_policy(
    const std::optional<std::filesystem::path>& explicit_path,
    const std::filesystem::path& default_path, PermissionCheck check = PermissionCheck::Auto);

// --- Phase 5A: the administrator allowlist file -------------------------------------------
//
// /etc/packguard/allowlist.toml (kDefaultAllowlistPath) keeps hash-pinned
// exceptions apart from the policy, so that reviewers can maintain them
// without touching profile or limits:
//
//     schema_version = 1          # required
//     [[allowlist]]               # same entry schema as in policy.toml
//     rule_id = "..."  sha256 = "..."  package_name = "..."  reason = "..."
//
// Unknown keys, duplicates and malformed entries are errors (exit 1).
[[nodiscard]] Result<std::vector<AllowlistEntry>> parse_allowlist_file(
    std::string_view toml_text, std::string_view source_name);

// Same safeguards as load_policy_file(): regular file, at most
// kMaxPolicyFileBytes and, when enforced (euid 0 with PermissionCheck::Auto),
// owned by root, not group/world-writable, in a directory that is not
// world-writable without the sticky bit.
[[nodiscard]] Result<std::vector<AllowlistEntry>> load_allowlist_file(
    const std::filesystem::path& path, PermissionCheck check = PermissionCheck::Auto);

struct AllowlistFileLoad {
  std::optional<std::filesystem::path> path;  // the file that was read, if any
  std::vector<AllowlistEntry> entries;
  // Set when the default file exists but an unprivileged caller cannot read
  // it: the scan runs without it, which can only reveal more findings.
  std::optional<std::string> warning;
};

// Resolves the administrator allowlist:
//  * explicit path given -> it must load successfully;
//  * otherwise, if `default_path` exists -> it must load successfully, except
//    that a non-root caller without read permission gets a warning instead;
//  * otherwise -> no entries.
[[nodiscard]] Result<AllowlistFileLoad> load_effective_allowlist(
    const std::optional<std::filesystem::path>& explicit_path,
    const std::filesystem::path& default_path, PermissionCheck check = PermissionCheck::Auto);

// Appends `entries` (read from `source`) to policy.allowlist. An entry that
// duplicates one already present (same rule_id, sha256 and package_name)
// and more than kMaxAllowlistEntries entries in total are errors.
[[nodiscard]] Result<void> merge_allowlist(Policy& policy, std::vector<AllowlistEntry> entries,
                                           std::string_view source);

}  // namespace packguard::rules
