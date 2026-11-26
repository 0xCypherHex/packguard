// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Loads declarative script rule packs (TOML) in the supervisor, before any
// worker is spawned: the analysis worker's Landlock domain cannot reach
// /etc/packguard/rules.d or any configuration directory, so it receives the
// validated pack over IPC instead.
//
//   1. the default pack, rules/default/ast_rules.toml, compiled into the
//      binary (so it cannot go missing or be swapped at runtime);
//   2. every *.toml file in the rules directory: --rules-dir DIR when given
//      (it must exist), otherwise /etc/packguard/rules.d (optional). Files
//      are read in byte order of their names; hidden files are ignored.
//
// Rule packs are administrator configuration and are validated as strictly
// as the policy: unknown keys, malformed TOML, bad regular expressions,
// invalid severities or confidences, weights outside [0, 10] and duplicate
// identifiers are all policy errors (exit code 1). When running as root,
// the directory and every file must be owned by root and not writable by
// group or others.
//
// Document format (schema_version 1):
//
//   schema_version = 1
//
//   [[rule]]
//   id           = "SITE-NET-001"          # required, [A-Z][A-Z0-9_.-]{0,63}
//   title        = "Short summary"         # optional
//   severity     = "high"                  # required: info|low|medium|high|critical
//   confidence   = "medium"                # required: low|medium|high
//   score_weight = 1.0                     # optional, [0, 10], default 1.0
//   scope        = ["debian_maintainer"]   # optional: debian_maintainer, arch_pkgbuild,
//                                          #   arch_install, any_script (default)
//   context      = ["top_level"]           # optional: top_level, function, pkgbuild_prepare,
//                                          #   pkgbuild_build, pkgbuild_check, pkgbuild_package,
//                                          #   pkgbuild_pkgver, install_hook, other_function
//   rationale    = "Why it matters"        # required
//   remediation  = "What to do"            # optional
//
//   [rule.match]                           # required
//   on = "command"                         # command | file_operation | string
//   ...                                    # see packguard/rules/rule_pack.hpp
#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/result.hpp>
#include <packguard/rules/policy_loader.hpp>
#include <packguard/rules/rule_pack.hpp>

namespace packguard::rules {

inline constexpr std::int64_t kRuleSchemaVersion = 1;
inline constexpr std::string_view kBuiltinRulesSource = "<built-in rules/default/ast_rules.toml>";

// Bytes of rules/default/ast_rules.toml (generated at build time).
[[nodiscard]] std::string_view embedded_default_rules() noexcept;

// Parses one rule-pack document. Each rule's `source` is `source_name`.
[[nodiscard]] Result<std::vector<ScriptRule>> parse_rule_pack(std::string_view toml_text,
                                                              std::string_view source_name);

// The compiled-in default pack.
[[nodiscard]] Result<RulePack> load_default_rule_pack();

// Appends every *.toml file of `directory` to `pack` (rules and sources).
[[nodiscard]] Result<void> load_rule_directory(const std::filesystem::path& directory,
                                               PermissionCheck check, RulePack& pack);

// Default pack plus the administrator rules directory, fully validated:
//  * explicit_dir given  -> it must exist and load;
//  * otherwise, default_dir is loaded when it exists.
[[nodiscard]] Result<RulePack> load_effective_rule_pack(
    const std::optional<std::filesystem::path>& explicit_dir,
    const std::filesystem::path& default_dir, PermissionCheck check = PermissionCheck::Auto);

}  // namespace packguard::rules
