// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Helpers shared by the CLI subcommands: configuration resolution (policy,
// administrator allowlist, rule packs), pipeline construction and error
// printing. Every configuration file is loaded and validated here, in the
// supervisor, before any worker is spawned; as euid 0 each one must be owned
// by root and must not be group- or world-writable (see policy_loader.hpp
// and toml_rule_loader.hpp).
#pragma once

#include <memory>
#include <string>
#include <string_view>

#include <CLI/CLI.hpp>

#include <packguard/core/result.hpp>
#include <packguard/orchestrator/pipeline.hpp>
#include <packguard/rules/policy.hpp>
#include <packguard/rules/rule_pack.hpp>

namespace packguard::cli {

struct PolicyOptions {
  std::string policy_path;
  std::string profile;
  std::string rules_dir;
  std::string allowlist_path;  // Phase 5A
};

void add_policy_options(CLI::App* cmd, PolicyOptions& opts);

// Prints "packguard: <code>: <message>" (sanitised) to stderr.
void print_error(const Error& error);
// Prints "packguard: warning: <text>" (sanitised) to stderr.
void print_warning(std::string_view text);

// Phase 5B: distribution packages install the system configuration as
// root:_packguard 0640 (rules.d 0750), so an unprivileged user may be unable
// to read a default file. For such a caller (euid != 0) an
// io_permission_denied error gets a hint naming `option`; the error code,
// and therefore exit code 1, are unchanged. Other errors pass through.
[[nodiscard]] Error explain_unreadable_default(Error error, std::string_view option);

// The effective policy: --policy (or the default file, or built-in
// defaults), the --profile override, then the administrator allowlist
// (--allowlist, or the default file when it exists) merged into it.
[[nodiscard]] Result<rules::Policy> resolve_policy(const PolicyOptions& opts);

// Default rule pack plus the administrator rules directory (--rules-dir, or
// the default directory when it exists).
[[nodiscard]] Result<std::shared_ptr<const rules::RulePack>> resolve_rules(
    const PolicyOptions& opts);

// A pipeline whose artifacts are analysed by unprivileged, sandboxed
// workers. Tolerated sandbox degradations are printed as warnings.
[[nodiscard]] orchestrator::Pipeline make_pipeline(rules::Policy policy,
                                                   std::shared_ptr<const rules::RulePack> rules);

}  // namespace packguard::cli
