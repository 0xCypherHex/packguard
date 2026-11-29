// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Declarative script rules. A RulePack is loaded and fully validated by the
// supervisor (toml_rule_loader.hpp), serialised over IPC to the
// static-analysis worker, re-validated there, and evaluated by the AST
// analyzer against the normalised (deobfuscated) script model.
//
// A rule matches one of three things:
//   command         a normalised command invocation (after wrappers such as
//                   sudo/nohup/env are removed): its name, arguments, the
//                   normalised command line and later pipeline stages;
//   file_operation  a derived effect on a file: write, append, delete, link,
//                   permission change, truncation, directory creation or
//                   download, with its lexically normalised target path and,
//                   when statically known, the written content;
//   string          any string literal or here-document body.
// All conditions given in a rule must hold. Within file_operation the three
// path conditions (path_exact, path_prefix, path_regex) are alternatives.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/finding.hpp>
#include <packguard/core/result.hpp>

namespace packguard::rules {

// --- Scopes: which install-time script classes a rule applies to -----------------
enum class ScriptScope : std::uint8_t {
  DebianMaintainer = 1U << 0U,  // control/{preinst,postinst,prerm,postrm,config}
  ArchPkgbuild = 1U << 1U,      // PKGBUILD
  ArchInstall = 1U << 2U,       // .INSTALL, top-level *.install
};
inline constexpr std::uint8_t kAllScriptScopes = 0x07U;

// --- Contexts: where in a script a command runs -----------------------------------
enum class ScriptContext : std::uint16_t {
  TopLevel = 1U << 0U,         // outside any function
  PkgbuildPrepare = 1U << 1U,  // PKGBUILD prepare()
  PkgbuildBuild = 1U << 2U,    // PKGBUILD build()
  PkgbuildCheck = 1U << 3U,    // PKGBUILD check()
  PkgbuildPackage = 1U << 4U,  // PKGBUILD package(), package_*()
  PkgbuildPkgver = 1U << 5U,   // PKGBUILD pkgver()
  InstallHook = 1U << 6U,      // pre_/post_install, _upgrade, _remove in .install
  OtherFunction = 1U << 7U,    // any other function
};
inline constexpr std::uint16_t kAllScriptContexts = 0xFFU;
inline constexpr std::uint16_t kAnyFunctionContext = 0xFEU;

enum class MatchOn : std::uint8_t { Command = 1, FileOperation = 2, String = 3 };

enum class FileOperation : std::uint8_t {
  Write = 1U << 0U,
  Append = 1U << 1U,
  Delete = 1U << 2U,
  Link = 1U << 3U,
  Permission = 1U << 4U,
  Truncate = 1U << 5U,
  Mkdir = 1U << 6U,
  Download = 1U << 7U,
};

[[nodiscard]] std::string_view to_string(ScriptScope scope) noexcept;
[[nodiscard]] std::string_view to_string(ScriptContext context) noexcept;
[[nodiscard]] std::string_view to_string(MatchOn on) noexcept;
[[nodiscard]] std::string_view to_string(FileOperation operation) noexcept;
[[nodiscard]] std::optional<ScriptScope> parse_script_scope(std::string_view text) noexcept;
// "function" expands to every function context.
[[nodiscard]] std::optional<std::uint16_t> parse_script_contexts(std::string_view text) noexcept;
[[nodiscard]] std::optional<MatchOn> parse_match_on(std::string_view text) noexcept;
[[nodiscard]] std::optional<FileOperation> parse_file_operation(std::string_view text) noexcept;

struct ScriptRule {
  std::string id;
  std::string title;
  Severity severity{Severity::Medium};
  Confidence confidence{Confidence::Medium};
  double score_weight{1.0};
  std::uint8_t scopes{kAllScriptScopes};
  std::uint16_t contexts{kAllScriptContexts};
  std::string rationale;
  std::string remediation;
  MatchOn on{MatchOn::Command};

  // on = command
  std::vector<std::string> commands;       // normalised command basenames (exact)
  std::vector<std::string> args_any;       // some argument equals one of these
  std::vector<std::string> args_prefix;    // some argument starts with one of these
  std::vector<std::string> args_contains;  // some argument contains one of these
  std::string args_regex;                  // some argument matches (empty: unused)
  std::string line_regex;                  // the normalised command line matches
  std::vector<std::string> piped_to;       // a later pipeline stage runs one of these

  // on = file_operation
  std::uint8_t operations{0};            // FileOperation bits
  std::vector<std::string> path_exact;   // target equals one of these
  std::vector<std::string> path_prefix;  // target is below one of these ("/etc/cron.d/")
  std::string path_regex;                // target matches
  std::string content_regex;             // statically known written content matches
  bool include_staged{false};            // also match $pkgdir/$srcdir staging paths

  // on = string
  std::string regex;
  std::vector<std::string> contains;

  // command / file_operation: ignore matches that name the scanned package
  // itself (an argument equal to it or to "<name>.<suffix>", or a path
  // component starting with it), e.g. a package stopping its own service.
  bool skip_own_package{false};

  std::string source;  // file the rule came from (diagnostics only)

  friend bool operator==(const ScriptRule&, const ScriptRule&) = default;
};

struct RulePack {
  std::vector<ScriptRule> rules;
  std::vector<std::string> sources;  // rule-pack files in load order

  friend bool operator==(const RulePack&, const RulePack&) = default;
};

// --- Bounds (enforced by the loader, the IPC decoder and the worker) ---------------
inline constexpr std::size_t kMaxScriptRules = 1024;
inline constexpr std::size_t kMaxRulePackFiles = 64;
inline constexpr std::size_t kMaxRuleFileBytes = std::size_t{1} * 1024U * 1024U;
inline constexpr std::size_t kMaxRulePatternBytes = 1024;
inline constexpr std::size_t kMaxRuleListItems = 128;
inline constexpr std::size_t kMaxRuleListItemBytes = 256;
inline constexpr std::size_t kMaxRuleTitleBytes = 160;
inline constexpr std::size_t kMaxRuleTextBytes = 2048;
inline constexpr std::size_t kMaxRuleSourceBytes = 1024;

// Rule identifiers implemented in C++ by the AST analyzer. Declarative rules
// may not reuse them, so an allowlist entry always names one rule.
[[nodiscard]] std::span<const std::string_view> builtin_script_rule_ids() noexcept;
// Rule identifiers of the container, ELF, filesystem and supply-chain
// analyzers; reserved in the same way.
[[nodiscard]] std::span<const std::string_view> builtin_analyzer_rule_ids() noexcept;
// Phase 4C: rule identifiers of the diff engine (DIFF-*); reserved likewise.
[[nodiscard]] std::span<const std::string_view> builtin_diff_rule_ids() noexcept;

// Structural validation of one rule: identifier grammar, enumerations,
// bounds, a complete matcher, and regular expressions that compile within
// the bounded-regex limits. PolicyInvalidValue on any violation.
[[nodiscard]] Result<void> validate_rule(const ScriptRule& rule);

// validate_rule for every rule, plus the pack-wide bounds and unique
// identifiers (also distinct from builtin_script_rule_ids(),
// builtin_analyzer_rule_ids() and builtin_diff_rule_ids()).
[[nodiscard]] Result<void> validate_rule_pack(const RulePack& pack);

}  // namespace packguard::rules
