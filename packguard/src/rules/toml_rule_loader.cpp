// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <memory>
#include <string>
#include <utility>

#include <toml++/toml.hpp>

#include <packguard/core/file_io.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/core/unique_fd.hpp>
#include <packguard/rules/toml_rule_loader.hpp>

namespace packguard::rules {
namespace fs = std::filesystem;

namespace {

std::string where(std::string_view source, const toml::source_region& region) {
  return std::string(source) + ":" + std::to_string(region.begin.line) + ":" +
         std::to_string(region.begin.column);
}

Unexpected<Error> error_at(ErrorCode code, std::string_view source, const toml::node& node,
                           std::string_view message) {
  return fail(code, where(source, node.source()) + ": " + std::string(message));
}

Unexpected<Error> unknown_key(std::string_view source, std::string_view section,
                              const toml::key& key) {
  return fail(ErrorCode::PolicyUnknownKey, where(source, key.source()) + ": unknown key '" +
                                               std::string(section) + std::string(key.str()) + "'");
}

Result<std::string> get_string(const toml::node& node, std::string_view source,
                               std::string_view key) {
  const auto* value = node.as_string();
  if (value == nullptr) {
    return error_at(ErrorCode::PolicyInvalidValue, source, node,
                    "'" + std::string(key) + "' must be a string");
  }
  return value->get();
}

// A string or an array of strings.
Result<std::vector<std::string>> get_string_list(const toml::node& node, std::string_view source,
                                                 std::string_view key) {
  std::vector<std::string> out;
  if (const auto* s = node.as_string(); s != nullptr) {
    out.push_back(s->get());
    return out;
  }
  const toml::array* arr = node.as_array();
  if (arr == nullptr) {
    return error_at(ErrorCode::PolicyInvalidValue, source, node,
                    "'" + std::string(key) + "' must be a string or an array of strings");
  }
  if (arr->size() > kMaxRuleListItems) {
    return error_at(
        ErrorCode::PolicyInvalidValue, source, node,
        "'" + std::string(key) + "' has more than " + std::to_string(kMaxRuleListItems) + " items");
  }
  for (const toml::node& element : *arr) {
    const auto* s = element.as_string();
    if (s == nullptr) {
      return error_at(ErrorCode::PolicyInvalidValue, source, element,
                      "'" + std::string(key) + "' must contain only strings");
    }
    out.push_back(s->get());
  }
  return out;
}

Result<double> get_weight(const toml::node& node, std::string_view source) {
  double value = 0.0;
  if (const auto* f = node.as_floating_point(); f != nullptr) {
    value = f->get();
  } else if (const auto* i = node.as_integer(); i != nullptr) {
    if (i->get() < 0 || i->get() > 10) {
      return error_at(ErrorCode::PolicyInvalidValue, source, node,
                      "'score_weight' must be in [0, 10]");
    }
    value = static_cast<double>(i->get());
  } else {
    return error_at(ErrorCode::PolicyInvalidValue, source, node, "'score_weight' must be a number");
  }
  if (!(value >= 0.0 && value <= kMaxScoreWeight)) {
    return error_at(ErrorCode::PolicyInvalidValue, source, node,
                    "'score_weight' must be in [0, 10]");
  }
  return value;
}

#define PG_TRY(lhs, expr)                    \
  do {                                       \
    auto pg_r_ = (expr);                     \
    if (!pg_r_) {                            \
      return fail(std::move(pg_r_).error()); \
    }                                        \
    (lhs) = std::move(*pg_r_);               \
  } while (false)

Result<void> parse_match(const toml::node& node, std::string_view source, ScriptRule& rule) {
  const toml::table* tbl = node.as_table();
  if (tbl == nullptr) {
    return error_at(ErrorCode::PolicyInvalidValue, source, node, "'match' must be a table");
  }
  bool have_on = false;
  for (auto&& [key, value] : *tbl) {
    const std::string_view k = key.str();
    if (k == "on") {
      std::string text;
      PG_TRY(text, get_string(value, source, "match.on"));
      const auto on = parse_match_on(text);
      if (!on) {
        return error_at(ErrorCode::PolicyInvalidValue, source, value,
                        "'match.on' must be command, file_operation or string");
      }
      rule.on = *on;
      have_on = true;
    } else if (k == "commands") {
      PG_TRY(rule.commands, get_string_list(value, source, "match.commands"));
    } else if (k == "args_any") {
      PG_TRY(rule.args_any, get_string_list(value, source, "match.args_any"));
    } else if (k == "args_prefix") {
      PG_TRY(rule.args_prefix, get_string_list(value, source, "match.args_prefix"));
    } else if (k == "args_contains") {
      PG_TRY(rule.args_contains, get_string_list(value, source, "match.args_contains"));
    } else if (k == "args_regex") {
      PG_TRY(rule.args_regex, get_string(value, source, "match.args_regex"));
    } else if (k == "line_regex") {
      PG_TRY(rule.line_regex, get_string(value, source, "match.line_regex"));
    } else if (k == "piped_to") {
      PG_TRY(rule.piped_to, get_string_list(value, source, "match.piped_to"));
    } else if (k == "operations") {
      std::vector<std::string> ops;
      PG_TRY(ops, get_string_list(value, source, "match.operations"));
      for (const std::string& op : ops) {
        const auto parsed = parse_file_operation(op);
        if (!parsed) {
          return error_at(ErrorCode::PolicyInvalidValue, source, value,
                          "unknown file operation '" + op.substr(0, 64) +
                              "' (write, append, delete, link, permission, truncate, mkdir, "
                              "download)");
        }
        rule.operations =
            static_cast<std::uint8_t>(rule.operations | static_cast<std::uint8_t>(*parsed));
      }
    } else if (k == "path_exact") {
      PG_TRY(rule.path_exact, get_string_list(value, source, "match.path_exact"));
    } else if (k == "path_prefix") {
      PG_TRY(rule.path_prefix, get_string_list(value, source, "match.path_prefix"));
    } else if (k == "path_regex") {
      PG_TRY(rule.path_regex, get_string(value, source, "match.path_regex"));
    } else if (k == "content_regex") {
      PG_TRY(rule.content_regex, get_string(value, source, "match.content_regex"));
    } else if (k == "include_staged") {
      const auto* b = value.as_boolean();
      if (b == nullptr) {
        return error_at(ErrorCode::PolicyInvalidValue, source, value,
                        "'match.include_staged' must be a boolean");
      }
      rule.include_staged = b->get();
    } else if (k == "skip_own_package") {
      const auto* b = value.as_boolean();
      if (b == nullptr) {
        return error_at(ErrorCode::PolicyInvalidValue, source, value,
                        "'match.skip_own_package' must be a boolean");
      }
      rule.skip_own_package = b->get();
    } else if (k == "regex") {
      PG_TRY(rule.regex, get_string(value, source, "match.regex"));
    } else if (k == "contains") {
      PG_TRY(rule.contains, get_string_list(value, source, "match.contains"));
    } else {
      return unknown_key(source, "rule.match.", key);
    }
  }
  if (!have_on) {
    return error_at(ErrorCode::PolicyInvalidValue, source, node, "'match.on' is required");
  }
  return ok();
}

Result<ScriptRule> parse_rule(const toml::node& node, std::string_view source, std::size_t index) {
  const toml::table* tbl = node.as_table();
  const std::string label = "rule[" + std::to_string(index) + "]";
  if (tbl == nullptr) {
    return error_at(ErrorCode::PolicyInvalidValue, source, node, label + " must be a table");
  }
  ScriptRule rule;
  rule.source = std::string(source.substr(0, kMaxRuleSourceBytes));
  bool have_id = false;
  bool have_severity = false;
  bool have_confidence = false;
  bool have_rationale = false;
  bool have_match = false;
  for (auto&& [key, value] : *tbl) {
    const std::string_view k = key.str();
    if (k == "id") {
      PG_TRY(rule.id, get_string(value, source, "id"));
      have_id = true;
    } else if (k == "title") {
      PG_TRY(rule.title, get_string(value, source, "title"));
    } else if (k == "severity") {
      std::string text;
      PG_TRY(text, get_string(value, source, "severity"));
      const auto s = parse_severity(text);
      if (!s) {
        return error_at(ErrorCode::PolicyInvalidValue, source, value,
                        "'severity' must be info, low, medium, high or critical");
      }
      rule.severity = *s;
      have_severity = true;
    } else if (k == "confidence") {
      std::string text;
      PG_TRY(text, get_string(value, source, "confidence"));
      const auto c = parse_confidence(text);
      if (!c) {
        return error_at(ErrorCode::PolicyInvalidValue, source, value,
                        "'confidence' must be low, medium or high");
      }
      rule.confidence = *c;
      have_confidence = true;
    } else if (k == "score_weight") {
      PG_TRY(rule.score_weight, get_weight(value, source));
    } else if (k == "scope") {
      std::vector<std::string> scopes;
      PG_TRY(scopes, get_string_list(value, source, "scope"));
      if (scopes.empty()) {
        return error_at(ErrorCode::PolicyInvalidValue, source, value, "'scope' must not be empty");
      }
      rule.scopes = 0;
      for (const std::string& s : scopes) {
        if (s == "any_script") {
          rule.scopes = kAllScriptScopes;
          continue;
        }
        const auto parsed = parse_script_scope(s);
        if (!parsed) {
          return error_at(ErrorCode::PolicyInvalidValue, source, value,
                          "unknown scope '" + s.substr(0, 64) +
                              "' (debian_maintainer, arch_pkgbuild, arch_install, any_script)");
        }
        rule.scopes = static_cast<std::uint8_t>(rule.scopes | static_cast<std::uint8_t>(*parsed));
      }
    } else if (k == "context") {
      std::vector<std::string> contexts;
      PG_TRY(contexts, get_string_list(value, source, "context"));
      if (contexts.empty()) {
        return error_at(ErrorCode::PolicyInvalidValue, source, value,
                        "'context' must not be empty");
      }
      rule.contexts = 0;
      for (const std::string& c : contexts) {
        const auto parsed = parse_script_contexts(c);
        if (!parsed) {
          return error_at(ErrorCode::PolicyInvalidValue, source, value,
                          "unknown context '" + c.substr(0, 64) + "'");
        }
        rule.contexts = static_cast<std::uint16_t>(rule.contexts | *parsed);
      }
    } else if (k == "rationale") {
      PG_TRY(rule.rationale, get_string(value, source, "rationale"));
      have_rationale = true;
    } else if (k == "remediation") {
      PG_TRY(rule.remediation, get_string(value, source, "remediation"));
    } else if (k == "match") {
      if (auto r = parse_match(value, source, rule); !r) {
        return fail(std::move(r).error());
      }
      have_match = true;
    } else {
      return unknown_key(source, "rule.", key);
    }
  }
  std::string missing;
  for (const auto& [present, name] :
       {std::pair{have_id, "id"}, std::pair{have_severity, "severity"},
        std::pair{have_confidence, "confidence"}, std::pair{have_rationale, "rationale"},
        std::pair{have_match, "match"}}) {
    if (!present) {
      missing += missing.empty() ? "" : ", ";
      missing += name;
    }
  }
  if (!missing.empty()) {
    return error_at(ErrorCode::PolicyInvalidValue, source, node,
                    label + " is missing required key(s): " + missing);
  }
  if (auto r = validate_rule(rule); !r) {
    return error_at(ErrorCode::PolicyInvalidValue, source, node, r.error().message);
  }
  return rule;
}

#undef PG_TRY

struct DirDeleter {
  void operator()(DIR* dir) const noexcept { ::closedir(dir); }
};
using DirHandle = std::unique_ptr<DIR, DirDeleter>;

Result<void> check_directory_permissions(const struct stat& st, const fs::path& dir) {
  if (st.st_uid != 0 && st.st_uid != ::geteuid()) {
    return fail(ErrorCode::PolicyInsecurePermissions,
                dir.string() + ": rules directory must be owned by root (owner uid is " +
                    std::to_string(st.st_uid) + ")");
  }
  if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    return fail(ErrorCode::PolicyInsecurePermissions,
                dir.string() + ": rules directory must not be group- or world-writable");
  }
  return ok();
}

}  // namespace

Result<std::vector<ScriptRule>> parse_rule_pack(std::string_view toml_text,
                                                std::string_view source_name) {
  if (toml_text.size() > kMaxRuleFileBytes) {
    return fail(ErrorCode::IoTooLarge, std::string(source_name) + ": rule pack exceeds " +
                                           std::to_string(kMaxRuleFileBytes) + " bytes");
  }
  toml::table root;
  try {
    root = toml::parse(toml_text, source_name);
  } catch (const toml::parse_error& e) {
    return fail(ErrorCode::PolicyParseError,
                where(source_name, e.source()) + ": " + std::string(e.description()));
  }
  std::vector<ScriptRule> rules;
  bool have_version = false;
  for (auto&& [key, value] : root) {
    const std::string_view k = key.str();
    if (k == "schema_version") {
      const auto* v = value.as_integer();
      if (v == nullptr || v->get() != kRuleSchemaVersion) {
        return error_at(
            ErrorCode::PolicyInvalidValue, source_name, value,
            "'schema_version' must be the integer " + std::to_string(kRuleSchemaVersion));
      }
      have_version = true;
    } else if (k == "rule") {
      const toml::array* arr = value.as_array();
      if (arr == nullptr) {
        return error_at(ErrorCode::PolicyInvalidValue, source_name, value,
                        "'rule' must be an array of tables ([[rule]])");
      }
      if (arr->size() > kMaxScriptRules) {
        return error_at(ErrorCode::PolicyInvalidValue, source_name, value,
                        "more than " + std::to_string(kMaxScriptRules) + " rules");
      }
      std::size_t index = 0;
      for (const toml::node& element : *arr) {
        auto rule = parse_rule(element, source_name, index++);
        if (!rule) {
          return fail(std::move(rule).error());
        }
        rules.push_back(std::move(*rule));
      }
    } else {
      return unknown_key(source_name, "", key);
    }
  }
  if (!have_version) {
    return fail(ErrorCode::PolicyInvalidValue,
                std::string(source_name) + ": 'schema_version' is required");
  }
  return rules;
}

Result<RulePack> load_default_rule_pack() {
  auto rules = parse_rule_pack(embedded_default_rules(), kBuiltinRulesSource);
  if (!rules) {
    return fail(std::move(rules).error());
  }
  RulePack pack;
  pack.rules = std::move(*rules);
  pack.sources.emplace_back(kBuiltinRulesSource);
  if (auto r = validate_rule_pack(pack); !r) {
    return fail(std::move(r).error());
  }
  return pack;
}

Result<void> load_rule_directory(const fs::path& directory, PermissionCheck check, RulePack& pack) {
  auto dir_fd = open_directory(directory);
  if (!dir_fd) {
    return fail(std::move(dir_fd).error());
  }
  struct stat dst {};
  if (::fstat(dir_fd->get(), &dst) != 0) {
    return fail(Error::from_errno(ErrorCode::IoOpenFailed, "stat " + directory.string(), errno));
  }
  const bool enforce =
      check == PermissionCheck::Enforce || (check == PermissionCheck::Auto && ::geteuid() == 0);
  if (enforce) {
    if (auto r = check_directory_permissions(dst, directory); !r) {
      return r;
    }
  }

  // Enumerate through a duplicate so the directory descriptor stays usable.
  UniqueFd listing{::fcntl(dir_fd->get(), F_DUPFD_CLOEXEC, 0)};
  if (!listing) {
    return fail(Error::from_errno(ErrorCode::IoOpenFailed, "dup " + directory.string(), errno));
  }
  DirHandle dir{::fdopendir(listing.get())};
  if (!dir) {
    return fail(Error::from_errno(ErrorCode::IoOpenFailed, "opendir " + directory.string(), errno));
  }
  static_cast<void>(listing.release());  // owned by `dir` now
  std::vector<std::string> names;
  for (;;) {
    errno = 0;
    const struct dirent* ent = ::readdir(dir.get());
    if (ent == nullptr) {
      if (errno != 0) {
        return fail(
            Error::from_errno(ErrorCode::IoReadFailed, "readdir " + directory.string(), errno));
      }
      break;
    }
    const std::string_view name{ent->d_name};
    if (name.empty() || name.front() == '.' || !name.ends_with(".toml") || name.size() <= 5) {
      continue;
    }
    names.emplace_back(name);
    if (names.size() > kMaxRulePackFiles) {
      return fail(ErrorCode::PolicyInvalidValue, directory.string() + ": more than " +
                                                     std::to_string(kMaxRulePackFiles) +
                                                     " rule-pack files");
    }
  }
  std::sort(names.begin(), names.end());

  for (const std::string& name : names) {
    const fs::path path = directory / name;
    auto fd = open_regular_file_at(dir_fd->get(), name, path, SymlinkPolicy::Refuse);
    if (!fd) {
      Error e = std::move(fd).error();
      if (e.code == ErrorCode::IoNotRegularFile) {
        e = Error{ErrorCode::PolicyInsecurePermissions,
                  path.string() + ": rule packs must be regular files, not symlinks or devices"};
      }
      return fail(std::move(e));
    }
    auto info = stat_fd(fd->get(), path);
    if (!info) {
      return fail(std::move(info).error());
    }
    if (enforce) {
      if (auto r = check_policy_permissions(*info, path, ::geteuid()); !r) {
        return r;
      }
    }
    if (info->size > kMaxRuleFileBytes) {
      return fail(ErrorCode::IoTooLarge, path.string() + ": rule pack exceeds " +
                                             std::to_string(kMaxRuleFileBytes) + " bytes");
    }
    auto text = read_fd_bounded(fd->get(), kMaxRuleFileBytes, path.string());
    if (!text) {
      return fail(std::move(text).error());
    }
    auto rules = parse_rule_pack(*text, path.string());
    if (!rules) {
      return fail(std::move(rules).error());
    }
    pack.sources.push_back(path.string().substr(0, kMaxRuleSourceBytes));
    for (ScriptRule& rule : *rules) {
      pack.rules.push_back(std::move(rule));
    }
    if (pack.rules.size() > kMaxScriptRules) {
      return fail(ErrorCode::PolicyInvalidValue,
                  "rule packs define more than " + std::to_string(kMaxScriptRules) + " rules");
    }
  }
  return ok();
}

Result<RulePack> load_effective_rule_pack(const std::optional<fs::path>& explicit_dir,
                                          const fs::path& default_dir, PermissionCheck check) {
  auto pack = load_default_rule_pack();
  if (!pack) {
    return pack;
  }
  if (explicit_dir.has_value()) {
    if (auto r = load_rule_directory(*explicit_dir, check, *pack); !r) {
      return fail(std::move(r).error());
    }
  } else {
    struct stat st {};
    if (::stat(default_dir.c_str(), &st) != 0) {
      if (errno != ENOENT) {
        return fail(
            Error::from_errno(ErrorCode::IoOpenFailed, "stat " + default_dir.string(), errno));
      }
    } else if (auto r = load_rule_directory(default_dir, check, *pack); !r) {
      return fail(std::move(r).error());
    }
  }
  if (auto r = validate_rule_pack(*pack); !r) {
    return fail(std::move(r).error());
  }
  return pack;
}

}  // namespace packguard::rules
