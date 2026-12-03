// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include "cli/cli_support.hpp"

#include <unistd.h>

#include <filesystem>
#include <iostream>
#include <optional>
#include <utility>

#include <packguard/reporting/sanitize.hpp>
#include <packguard/rules/policy_loader.hpp>
#include <packguard/rules/toml_rule_loader.hpp>
#include <packguard/sandbox/backend.hpp>
#include <packguard/version.hpp>

namespace packguard::cli {
namespace fs = std::filesystem;

void add_policy_options(CLI::App* cmd, PolicyOptions& opts) {
  cmd->add_option("--policy", opts.policy_path,
                  "Policy file (default: " + std::string(kDefaultPolicyPath) + ")");
  cmd->add_option("--profile", opts.profile, "Override the policy profile")
      ->check(CLI::IsMember({"permissive", "balanced", "strict"}));
  cmd->add_option("--rules-dir", opts.rules_dir,
                  "Directory of additional TOML script rule packs (default: " +
                      std::string(kDefaultRulesDir) + ")");
  cmd->add_option("--allowlist", opts.allowlist_path,
                  "Allowlist file of hash-pinned exceptions (default: " +
                      std::string(kDefaultAllowlistPath) + ", when present)");
}

void print_error(const Error& error) {
  std::cerr << "packguard: " << reporting::sanitize_for_terminal(error.describe(), 4096) << '\n';
}

void print_warning(std::string_view text) {
  std::cerr << "packguard: warning: " << reporting::sanitize_for_terminal(text, 2048) << '\n';
}

Error explain_unreadable_default(Error error, std::string_view option) {
  if (error.code == ErrorCode::IoPermissionDenied && ::geteuid() != 0) {
    error.message +=
        " (the system configuration is readable only by root and the _packguard group; run as "
        "root or pass ";
    error.message += option;
    error.message += ')';
  }
  return error;
}

Result<rules::Policy> resolve_policy(const PolicyOptions& opts) {
  std::optional<fs::path> explicit_path;
  if (!opts.policy_path.empty()) {
    explicit_path = fs::path(opts.policy_path);
  }
  auto policy =
      rules::load_effective_policy(explicit_path, fs::path(std::string(kDefaultPolicyPath)));
  if (!policy) {
    if (!explicit_path.has_value()) {
      return fail(explain_unreadable_default(std::move(policy).error(), "--policy FILE"));
    }
    return policy;
  }
  if (!opts.profile.empty()) {
    const auto profile = rules::parse_profile(opts.profile);
    if (!profile) {
      return fail(ErrorCode::CliInvalidArgument, "invalid profile '" + opts.profile + "'");
    }
    policy->profile = *profile;
  }

  // Phase 5A: the administrator allowlist, validated with the same ownership
  // and permission rules as the policy before anything else runs.
  std::optional<fs::path> explicit_allowlist;
  if (!opts.allowlist_path.empty()) {
    explicit_allowlist = fs::path(opts.allowlist_path);
  }
  auto allowlist = rules::load_effective_allowlist(explicit_allowlist,
                                                   fs::path(std::string(kDefaultAllowlistPath)));
  if (!allowlist) {
    return fail(std::move(allowlist).error());
  }
  if (allowlist->warning.has_value()) {
    print_warning(*allowlist->warning);
  }
  if (allowlist->path.has_value()) {
    if (auto r = rules::merge_allowlist(*policy, std::move(allowlist->entries),
                                        allowlist->path->string());
        !r) {
      return fail(std::move(r).error());
    }
  }
  return policy;
}

Result<std::shared_ptr<const rules::RulePack>> resolve_rules(const PolicyOptions& opts) {
  std::optional<fs::path> explicit_dir;
  if (!opts.rules_dir.empty()) {
    explicit_dir = fs::path(opts.rules_dir);
  }
  auto pack =
      rules::load_effective_rule_pack(explicit_dir, fs::path(std::string(kDefaultRulesDir)));
  if (!pack) {
    if (!explicit_dir.has_value()) {
      return fail(explain_unreadable_default(std::move(pack).error(), "--rules-dir DIR"));
    }
    return fail(std::move(pack).error());
  }
  return std::make_shared<const rules::RulePack>(std::move(*pack));
}

orchestrator::Pipeline make_pipeline(rules::Policy policy,
                                     std::shared_ptr<const rules::RulePack> rule_pack) {
  sandbox::BackendConfig config;
  config.profile = policy.profile;
  config.sandbox = policy.sandbox;
  config.rules = std::move(rule_pack);
  auto backend = std::make_unique<sandbox::SandboxedAnalysisBackend>(
      std::move(config), [](std::string_view warning) {
        std::cerr << "packguard: warning: sandbox degraded: "
                  << reporting::sanitize_for_terminal(warning, 2048) << '\n';
      });
  return orchestrator::Pipeline{std::move(policy), std::move(backend)};
}

}  // namespace packguard::cli
