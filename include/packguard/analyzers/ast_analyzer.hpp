// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// AST script analyzer. Runs inside the static-analysis worker (Worker B) over
// every install-time script listed in PackageManifest::script_entries:
//
//   Debian   control/{preinst,postinst,prerm,postrm,config}   (by shebang;
//            no shebang means /bin/sh, as dpkg's execvp does)
//   Arch     .INSTALL and top-level *.install                (always bash)
//            PKGBUILD                                         (always bash;
//            top level vs prepare/build/check/package/pkgver)
//
// Each script is read from its workspace blob, re-hashed against the
// manifest digest, scanned for invisible Unicode, parsed and verified
// (bash_ast.hpp), normalised (shell_model.hpp) and checked by the built-in
// detectors below plus every declarative rule of the RulePack.
//
//   AST-UNI-001      critical  bidi controls / hidden zero-width characters
//   AST-OBF-001      high/crit decode-to-exec (base64 -d | sh, xxd -r, rev,
//                              openssl enc -d, gzip -d, ...) and decoded
//                              payloads that are executed
//   AST-OBF-002      high      eval / source <(...) / sh -c on dynamic input;
//                              static code that cannot be parsed
//   AST-OBF-003      med/high  inline interpreters (python -c, perl -e, ...)
//   AST-OBF-004      medium    high-entropy literals (> 4.8 bits/char, >= 48
//                              bytes; checksum arrays in PKGBUILD excluded)
//   AST-NET-001      high/crit network tools, /dev/tcp, DNS exfiltration;
//                              critical when the download is executed
//   AST-PERSIST-007  med/high  systemd units, timers, drop-ins, generators,
//                              enabling links (context-aware: units the
//                              package ships itself are not flagged)
//
// Findings are bound to the SHA-256 of the script member (entry.sha256): a
// hash-pinned allowlist entry survives package rebuilds that keep the script
// byte-identical and stops applying on any change to it.
//
// Output is bounded so it always fits the IPC contract: at most
// kMaxScriptFindingsPerRulePerScript findings per rule and script,
// kMaxFindingsPerRule per rule, kMaxScriptFindings overall, evidence of at
// most kMaxScriptEvidenceBytes. Surplus occurrences are counted in the last
// kept finding of the rule; nothing fails because a script is noisy.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/analyzers/bash_ast.hpp>
#include <packguard/analyzers/container_analyzer.hpp>
#include <packguard/analyzers/coverage.hpp>
#include <packguard/analyzers/perl_lexer.hpp>
#include <packguard/analyzers/shell_model.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/core/result.hpp>
#include <packguard/ingestion/manifest.hpp>
#include <packguard/rules/bounded_regex.hpp>
#include <packguard/rules/rule_pack.hpp>

namespace packguard::analyzers {

inline constexpr std::string_view kRuleInvisibleUnicode = "AST-UNI-001";
inline constexpr std::string_view kRuleDecodeExec = "AST-OBF-001";
inline constexpr std::string_view kRuleDynamicEval = "AST-OBF-002";
inline constexpr std::string_view kRuleInlineInterpreter = "AST-OBF-003";
inline constexpr std::string_view kRuleHighEntropy = "AST-OBF-004";
inline constexpr std::string_view kRuleNetwork = "AST-NET-001";
inline constexpr std::string_view kRuleSystemd = "AST-PERSIST-007";

inline constexpr std::size_t kMaxScriptFindingsPerRulePerScript = 64;
inline constexpr std::size_t kMaxScriptFindings = 4096;
inline constexpr std::size_t kMaxScriptEvidenceBytes = 1024;

// How the evidence begins of AST-NET-001 for text that is not known to be code,
// and of AST-OBF-002 for code in the comments of the script (1.0.4).
inline constexpr std::string_view kTextWithDownload =
    "text with a command that downloads or decodes code and runs it";
inline constexpr std::string_view kOwnTextRuns = "text of the script itself is executed";
inline constexpr double kEntropyThreshold = 4.8;
inline constexpr std::size_t kEntropyMinLength = 48;

// A rule pack with its regular expressions compiled (once per worker).
class CompiledRulePack {
 public:
  struct Rule {
    rules::ScriptRule rule;
    std::optional<rules::BoundedRegex> args_regex;
    std::optional<rules::BoundedRegex> line_regex;
    std::optional<rules::BoundedRegex> path_regex;
    std::optional<rules::BoundedRegex> content_regex;
    std::optional<rules::BoundedRegex> regex;
  };

  // Validates (validate_rule_pack) and compiles.
  [[nodiscard]] static Result<CompiledRulePack> compile(const rules::RulePack& pack);

  [[nodiscard]] const std::vector<Rule>& rules() const noexcept { return rules_; }

 private:
  std::vector<Rule> rules_;
};

struct ScriptAnalysisOptions {
  std::optional<std::string> package_name;
  // Absolute paths of files the package ships ("/usr/lib/systemd/system/x.service").
  std::set<std::string> shipped_paths;
  bash::ParseLimits parse_limits;
  shell::ModelLimits model_limits;
  // Phase 4B: Perl maintainer scripts (perl_analyzer.hpp).
  perl::Limits perl_limits;
  // 1.0.4 (autorun.hpp): evaluate only these declarative rules (unset: all of
  // them) and return the shell model of an analysed script.
  std::optional<std::span<const std::string_view>> only_rules;
  bool keep_model{false};
  // Text of another script: files that it writes are not searched for code.
  bool nested{false};
  // Set: a download that is made executable, or stored in a path for which
  // this is true, counts as executed (shell::FlowOptions).
  std::function<bool(std::string_view path)> system_runs;
};

struct ScriptAnalysis {
  std::vector<Finding> findings;
  std::vector<ScriptCoverage> coverage;  // one per manifest.script_entries item, same order
};

// Script class of a manifest script entry, nullopt for entries that are not
// regular files with a stored blob (the coverage gate keeps those).
[[nodiscard]] std::optional<shell::ScriptKind> script_kind_of(
    const ingestion::ManifestEntry& entry);

// Payload paths of a binary package, as installed ("/usr/bin/x").
[[nodiscard]] std::set<std::string> shipped_paths(const ingestion::PackageManifest& manifest);

// Analyses every script entry. Fails (InternalProtocol) only when the
// workspace does not match the manifest; content problems are reported per
// script in `coverage`. Debian maintainer scripts whose #! line names perl
// are analysed by the Perl analyzer (perl_analyzer.hpp) and reported with
// ScriptAnalyzer::Perl; every other script by the shell analyzer.
[[nodiscard]] Result<ScriptAnalysis> analyze_scripts(const ingestion::PackageManifest& manifest,
                                                     BlobSource& blobs,
                                                     const CompiledRulePack& rules,
                                                     const ScriptAnalysisOptions& options);

// One script given as text (tests, fuzzing, and analyze_scripts itself).
struct ScriptInput {
  std::string_view source;
  shell::ScriptKind kind{shell::ScriptKind::DebianMaintainer};
  std::string artifact_path;
  Sha256Digest digest;
};

struct ScriptResult {
  std::vector<Finding> findings;  // uncapped across scripts; capped per rule
  CoverageStatus status{CoverageStatus::Unanalyzable};
  std::string detail;
  // 1.0.4: Unanalyzable because of a bound (size, nesting, nodes, time, model
  // or pattern-matching limits) or a NUL byte, not because of the syntax.
  bool limit_exceeded{false};
  // With ScriptAnalysisOptions::keep_model: the model of the script, and
  // those with other values of its variables (ScriptModel::alternatives).
  std::vector<shell::ScriptModel> models;
};

// 1.0.4: the program a command hands to an interpreter inline (python -c,
// perl -e, ..., or a here-document on its standard input); nullopt when it
// runs a file or nothing is known about its input.
[[nodiscard]] std::optional<std::string> inline_interpreter_code(const shell::Command& command);

[[nodiscard]] ScriptResult analyze_script_text(const ScriptInput& input,
                                               const CompiledRulePack& rules,
                                               const ScriptAnalysisOptions& options,
                                               bash::BashParser* parser);

}  // namespace packguard::analyzers
