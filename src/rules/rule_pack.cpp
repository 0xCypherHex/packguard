// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <array>
#include <cmath>
#include <set>
#include <string>

#include <packguard/rules/bounded_regex.hpp>
#include <packguard/rules/rule_pack.hpp>

namespace packguard::rules {

namespace {

// Phase 4B: the Perl analyzer's own detectors are script rules too.
constexpr std::array<std::string_view, 11> kBuiltinIds = {
    "AST-UNI-001",   "AST-OBF-001",   "AST-OBF-002",  "AST-OBF-003",
    "AST-OBF-004",   "AST-NET-001",   "AST-PERSIST-007", "PERL-EXEC-001",
    "PERL-EXEC-002", "PERL-NET-001",  "PERL-OBF-001",
};

// Rules of the non-script analyzers (container, ELF, filesystem, supply
// chain). An allowlist entry names exactly one rule, so declarative rules may
// not reuse these identifiers either.
constexpr std::array<std::string_view, 18> kAnalyzerIds = {
    "CONT-ZIPSLIP-001", "CONT-SHADOW-001", "CONT-DEV-001", "CONT-POLYGLOT-001", "CONT-MAGIC-001",
    "CONT-BOMB-001",    "ELF-HARD-001",    "ELF-HARD-002", "ELF-HARD-003",      "ELF-PACK-001",
    "ELF-MALFORM-001",  "FS-PERM-001",     "FS-PERM-002",  "FS-PERM-003",       "FS-PATH-001",
    "FS-CAP-001",       "SUP-SRC-001",     "SUP-META-001",
};

// Phase 4C: rules of the supervisor-side diff engine (packguard diff).
constexpr std::array<std::string_view, 5> kDiffIds = {
    "DIFF-ELF-001", "DIFF-PERSIST-001", "DIFF-SCRIPT-001", "DIFF-META-001", "DIFF-META-002",
};

constexpr std::array<std::pair<ScriptScope, std::string_view>, 3> kScopes{{
    {ScriptScope::DebianMaintainer, "debian_maintainer"},
    {ScriptScope::ArchPkgbuild, "arch_pkgbuild"},
    {ScriptScope::ArchInstall, "arch_install"},
}};

constexpr std::array<std::pair<ScriptContext, std::string_view>, 8> kContexts{{
    {ScriptContext::TopLevel, "top_level"},
    {ScriptContext::PkgbuildPrepare, "pkgbuild_prepare"},
    {ScriptContext::PkgbuildBuild, "pkgbuild_build"},
    {ScriptContext::PkgbuildCheck, "pkgbuild_check"},
    {ScriptContext::PkgbuildPackage, "pkgbuild_package"},
    {ScriptContext::PkgbuildPkgver, "pkgbuild_pkgver"},
    {ScriptContext::InstallHook, "install_hook"},
    {ScriptContext::OtherFunction, "other_function"},
}};

constexpr std::array<std::pair<FileOperation, std::string_view>, 8> kOperations{{
    {FileOperation::Write, "write"},
    {FileOperation::Append, "append"},
    {FileOperation::Delete, "delete"},
    {FileOperation::Link, "link"},
    {FileOperation::Permission, "permission"},
    {FileOperation::Truncate, "truncate"},
    {FileOperation::Mkdir, "mkdir"},
    {FileOperation::Download, "download"},
}};

Unexpected<Error> invalid(const ScriptRule& rule, std::string_view what) {
  std::string msg = "rule";
  if (is_valid_rule_id(rule.id)) {
    msg += " '" + rule.id + "'";
  }
  if (!rule.source.empty()) {
    msg += " (" + rule.source.substr(0, 256) + ")";
  }
  msg += ": ";
  msg += what;
  return fail(ErrorCode::PolicyInvalidValue, std::move(msg));
}

bool has_control(std::string_view s) noexcept {
  return std::any_of(s.begin(), s.end(), [](char c) {
    const auto u = static_cast<unsigned char>(c);
    return u < 0x20U || u == 0x7FU;
  });
}

// Free text may contain newlines and tabs (rendered by the sanitising
// reporters), but no other control characters.
bool has_disallowed_control(std::string_view s) noexcept {
  return std::any_of(s.begin(), s.end(), [](char c) {
    const auto u = static_cast<unsigned char>(c);
    return (u < 0x20U && c != '\n' && c != '\t') || u == 0x7FU;
  });
}

Result<void> check_list(const ScriptRule& rule, const std::vector<std::string>& list,
                        std::string_view name) {
  if (list.size() > kMaxRuleListItems) {
    return invalid(rule, "'" + std::string(name) + "' has more than " +
                             std::to_string(kMaxRuleListItems) + " items");
  }
  for (const std::string& item : list) {
    if (item.empty() || item.size() > kMaxRuleListItemBytes || has_control(item)) {
      return invalid(rule, "'" + std::string(name) + "' items must be 1-" +
                               std::to_string(kMaxRuleListItemBytes) +
                               " bytes without control characters");
    }
  }
  return ok();
}

Result<void> check_regex(const ScriptRule& rule, const std::string& pattern,
                         std::string_view name) {
  if (pattern.empty()) {
    return ok();
  }
  if (pattern.size() > kMaxRulePatternBytes) {
    return invalid(rule, "'" + std::string(name) + "' exceeds " +
                             std::to_string(kMaxRulePatternBytes) + " bytes");
  }
  auto compiled = BoundedRegex::compile(pattern);
  if (!compiled) {
    return invalid(rule, "'" + std::string(name) + "': " + compiled.error().message);
  }
  return ok();
}

}  // namespace

std::string_view to_string(ScriptScope scope) noexcept {
  for (const auto& [s, name] : kScopes) {
    if (s == scope) {
      return name;
    }
  }
  return "invalid";
}

std::string_view to_string(ScriptContext context) noexcept {
  for (const auto& [c, name] : kContexts) {
    if (c == context) {
      return name;
    }
  }
  return "invalid";
}

std::string_view to_string(MatchOn on) noexcept {
  switch (on) {
    case MatchOn::Command:
      return "command";
    case MatchOn::FileOperation:
      return "file_operation";
    case MatchOn::String:
      return "string";
  }
  return "invalid";
}

std::string_view to_string(FileOperation operation) noexcept {
  for (const auto& [o, name] : kOperations) {
    if (o == operation) {
      return name;
    }
  }
  return "invalid";
}

std::optional<ScriptScope> parse_script_scope(std::string_view text) noexcept {
  for (const auto& [s, name] : kScopes) {
    if (name == text) {
      return s;
    }
  }
  return std::nullopt;
}

std::optional<std::uint16_t> parse_script_contexts(std::string_view text) noexcept {
  if (text == "function") {
    return kAnyFunctionContext;
  }
  for (const auto& [c, name] : kContexts) {
    if (name == text) {
      return static_cast<std::uint16_t>(c);
    }
  }
  return std::nullopt;
}

std::optional<MatchOn> parse_match_on(std::string_view text) noexcept {
  for (const MatchOn on : {MatchOn::Command, MatchOn::FileOperation, MatchOn::String}) {
    if (to_string(on) == text) {
      return on;
    }
  }
  return std::nullopt;
}

std::optional<FileOperation> parse_file_operation(std::string_view text) noexcept {
  for (const auto& [o, name] : kOperations) {
    if (name == text) {
      return o;
    }
  }
  return std::nullopt;
}

std::span<const std::string_view> builtin_script_rule_ids() noexcept {
  return kBuiltinIds;
}

std::span<const std::string_view> builtin_analyzer_rule_ids() noexcept {
  return kAnalyzerIds;
}

std::span<const std::string_view> builtin_diff_rule_ids() noexcept {
  return kDiffIds;
}

Result<void> validate_rule(const ScriptRule& rule) {
  if (!is_valid_rule_id(rule.id)) {
    return invalid(rule,
                   "'id' must be an uppercase letter followed by up to 63 characters "
                   "from [A-Z0-9_.-]");
  }
  if (rule.title.size() > kMaxRuleTitleBytes || has_control(rule.title)) {
    return invalid(rule, "'title' must be at most " + std::to_string(kMaxRuleTitleBytes) +
                             " bytes without control characters");
  }
  if (static_cast<std::uint8_t>(rule.severity) > static_cast<std::uint8_t>(Severity::Critical)) {
    return invalid(rule, "'severity' out of range");
  }
  if (static_cast<std::uint8_t>(rule.confidence) > static_cast<std::uint8_t>(Confidence::High)) {
    return invalid(rule, "'confidence' out of range");
  }
  if (!std::isfinite(rule.score_weight) || rule.score_weight < 0.0 ||
      rule.score_weight > kMaxScoreWeight) {
    return invalid(rule, "'score_weight' must be a number in [0, 10]");
  }
  if (rule.scopes == 0 || (rule.scopes & ~kAllScriptScopes) != 0) {
    return invalid(rule, "'scope' must name at least one valid script scope");
  }
  if (rule.contexts == 0 || (rule.contexts & ~kAllScriptContexts) != 0) {
    return invalid(rule, "'context' must name at least one valid context");
  }
  if (rule.rationale.empty() || rule.rationale.size() > kMaxRuleTextBytes ||
      has_disallowed_control(rule.rationale)) {
    return invalid(rule, "'rationale' is required and must be at most " +
                             std::to_string(kMaxRuleTextBytes) + " bytes");
  }
  if (rule.remediation.size() > kMaxRuleTextBytes || has_disallowed_control(rule.remediation)) {
    return invalid(rule,
                   "'remediation' must be at most " + std::to_string(kMaxRuleTextBytes) + " bytes");
  }
  if (rule.source.size() > kMaxRuleSourceBytes || has_control(rule.source)) {
    return invalid(rule, "rule source name is too long");
  }
  for (const auto& [list, name] :
       {std::pair{&rule.commands, "commands"}, std::pair{&rule.args_any, "args_any"},
        std::pair{&rule.args_prefix, "args_prefix"},
        std::pair{&rule.args_contains, "args_contains"}, std::pair{&rule.piped_to, "piped_to"},
        std::pair{&rule.path_exact, "path_exact"}, std::pair{&rule.path_prefix, "path_prefix"},
        std::pair{&rule.contains, "contains"}}) {
    if (auto r = check_list(rule, *list, name); !r) {
      return r;
    }
  }
  // File targets are normalised absolute paths: a relative path could never
  // match, and a rule that silently never fires is a configuration error.
  for (const auto& [list, name] :
       {std::pair{&rule.path_exact, "path_exact"}, std::pair{&rule.path_prefix, "path_prefix"}}) {
    for (const std::string& path : *list) {
      if (!path.starts_with('/')) {
        return invalid(rule, std::string(name) + " entries must be absolute paths: '" + path + "'");
      }
    }
  }
  for (const auto& [pattern, name] :
       {std::pair{&rule.args_regex, "args_regex"}, std::pair{&rule.line_regex, "line_regex"},
        std::pair{&rule.path_regex, "path_regex"}, std::pair{&rule.content_regex, "content_regex"},
        std::pair{&rule.regex, "regex"}}) {
    if (auto r = check_regex(rule, *pattern, name); !r) {
      return r;
    }
  }

  const bool command_fields = !rule.commands.empty() || !rule.args_any.empty() ||
                              !rule.args_prefix.empty() || !rule.args_contains.empty() ||
                              !rule.args_regex.empty() || !rule.line_regex.empty() ||
                              !rule.piped_to.empty();
  const bool file_fields = rule.operations != 0 || !rule.path_exact.empty() ||
                           !rule.path_prefix.empty() || !rule.path_regex.empty() ||
                           !rule.content_regex.empty() || rule.include_staged;
  const bool string_fields = !rule.regex.empty() || !rule.contains.empty();
  if (rule.skip_own_package && rule.on == MatchOn::String) {
    return invalid(rule, "'skip_own_package' applies to command and file_operation matchers");
  }
  switch (rule.on) {
    case MatchOn::Command:
      if (rule.commands.empty()) {
        return invalid(rule, "a command matcher requires 'commands'");
      }
      if (file_fields || string_fields) {
        return invalid(rule, "a command matcher may only use command conditions");
      }
      break;
    case MatchOn::FileOperation:
      if (rule.operations == 0) {
        return invalid(rule, "a file_operation matcher requires 'operations'");
      }
      if (rule.path_exact.empty() && rule.path_prefix.empty() && rule.path_regex.empty()) {
        return invalid(rule,
                       "a file_operation matcher requires path_exact, path_prefix or "
                       "path_regex");
      }
      if (command_fields || string_fields) {
        return invalid(rule, "a file_operation matcher may only use file conditions");
      }
      break;
    case MatchOn::String:
      if (rule.regex.empty() && rule.contains.empty()) {
        return invalid(rule, "a string matcher requires 'regex' or 'contains'");
      }
      if (command_fields || file_fields) {
        return invalid(rule, "a string matcher may only use 'regex' and 'contains'");
      }
      break;
    default:
      return invalid(rule, "'on' must be command, file_operation or string");
  }
  return ok();
}

Result<void> validate_rule_pack(const RulePack& pack) {
  if (pack.rules.size() > kMaxScriptRules) {
    return fail(ErrorCode::PolicyInvalidValue,
                "rule packs define more than " + std::to_string(kMaxScriptRules) + " rules");
  }
  if (pack.sources.size() > kMaxRulePackFiles + 1) {
    return fail(ErrorCode::PolicyInvalidValue, "too many rule-pack files");
  }
  for (const std::string& s : pack.sources) {
    if (s.empty() || s.size() > kMaxRuleSourceBytes || has_control(s)) {
      return fail(ErrorCode::PolicyInvalidValue, "invalid rule-pack source name");
    }
  }
  std::set<std::string_view> ids;
  for (const ScriptRule& rule : pack.rules) {
    if (auto r = validate_rule(rule); !r) {
      return r;
    }
    const auto builtins = builtin_script_rule_ids();
    const auto analyzers = builtin_analyzer_rule_ids();
    const auto diffs = builtin_diff_rule_ids();
    if (std::find(builtins.begin(), builtins.end(), rule.id) != builtins.end() ||
        std::find(analyzers.begin(), analyzers.end(), rule.id) != analyzers.end() ||
        std::find(diffs.begin(), diffs.end(), rule.id) != diffs.end()) {
      return invalid(rule, "the identifier is reserved for a built-in analyzer rule");
    }
    if (!ids.insert(rule.id).second) {
      return invalid(rule, "duplicate rule identifier");
    }
  }
  return ok();
}

}  // namespace packguard::rules
