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
#include <string_view>

#include <packguard/core/file_io.hpp>
#include <packguard/core/result.hpp>
#include <packguard/rules/policy.hpp>

namespace packguard::rules {

inline constexpr std::size_t kMaxPolicyFileBytes = 1024 * 1024;
inline constexpr std::int64_t kPolicySchemaVersion = 1;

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

}  // namespace packguard::rules
