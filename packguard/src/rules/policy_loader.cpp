// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <string>
#include <utility>

#include <toml++/toml.hpp>

#include <packguard/core/finding.hpp>
#include <packguard/core/unique_fd.hpp>
#include <packguard/rules/policy_loader.hpp>

namespace packguard::rules {
namespace fs = std::filesystem;

namespace {

std::string where(std::string_view source, const toml::source_region& region) {
  std::string out{source};
  out += ':';
  out += std::to_string(region.begin.line);
  out += ':';
  out += std::to_string(region.begin.column);
  return out;
}

Unexpected<Error> error_at(ErrorCode code, std::string_view source, const toml::node& node,
                           std::string_view message) {
  return fail(code, where(source, node.source()) + ": " + std::string(message));
}

Unexpected<Error> unknown_key(std::string_view source, std::string_view section,
                              const toml::key& key) {
  std::string msg = "unknown key '";
  if (!section.empty()) {
    msg += section;
    msg += '.';
  }
  msg += key.str();
  msg += "'";
  return fail(ErrorCode::PolicyUnknownKey, where(source, key.source()) + ": " + msg);
}

Result<const toml::table*> as_table(const toml::node& node, std::string_view source,
                                    std::string_view key) {
  const toml::table* tbl = node.as_table();
  if (tbl == nullptr) {
    return error_at(ErrorCode::PolicyInvalidValue, source, node,
                    "'" + std::string(key) + "' must be a table");
  }
  return tbl;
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

Result<bool> get_bool(const toml::node& node, std::string_view source, std::string_view key) {
  const auto* value = node.as_boolean();
  if (value == nullptr) {
    return error_at(ErrorCode::PolicyInvalidValue, source, node,
                    "'" + std::string(key) + "' must be a boolean");
  }
  return value->get();
}

template <typename T>
Result<T> get_bounded_integer(const toml::node& node, std::string_view source, std::string_view key,
                              Bounds<T> bounds) {
  const auto* value = node.as_integer();
  if (value == nullptr) {
    return error_at(ErrorCode::PolicyInvalidValue, source, node,
                    "'" + std::string(key) + "' must be an integer");
  }
  const std::int64_t raw = value->get();
  const bool in_range = raw >= 0 && static_cast<std::uint64_t>(raw) >= bounds.min &&
                        static_cast<std::uint64_t>(raw) <= bounds.max;
  if (!in_range) {
    return error_at(ErrorCode::PolicyInvalidValue, source, node,
                    "'" + std::string(key) + "' must be between " + std::to_string(bounds.min) +
                        " and " + std::to_string(bounds.max) + " (got " + std::to_string(raw) +
                        ")");
  }
  return static_cast<T>(raw);
}

bool has_control_characters(std::string_view text) noexcept {
  for (const char c : text) {
    const auto u = static_cast<unsigned char>(c);
    if (u < 0x20U || u == 0x7FU) {
      return true;
    }
  }
  return false;
}

Result<void> parse_policy_section(const toml::node& node, std::string_view source, Policy& out) {
  auto tbl = as_table(node, source, "policy");
  if (!tbl) {
    return fail(std::move(tbl).error());
  }
  for (auto&& [key, value] : **tbl) {
    if (key.str() == "profile") {
      auto text = get_string(value, source, "policy.profile");
      if (!text) {
        return fail(std::move(text).error());
      }
      const auto profile = parse_profile(*text);
      if (!profile) {
        return error_at(ErrorCode::PolicyInvalidValue, source, value,
                        "'policy.profile' must be one of: permissive, balanced, strict");
      }
      out.profile = *profile;
    } else {
      return unknown_key(source, "policy", key);
    }
  }
  return ok();
}

Result<void> parse_limits_section(const toml::node& node, std::string_view source, Limits& out) {
  auto tbl = as_table(node, source, "limits");
  if (!tbl) {
    return fail(std::move(tbl).error());
  }
  for (auto&& [key, value] : **tbl) {
    const std::string_view k = key.str();
    if (k == "max_extracted_bytes") {
      auto v = get_bounded_integer(value, source, "limits.max_extracted_bytes",
                                   kMaxExtractedBytesBounds);
      if (!v) {
        return fail(std::move(v).error());
      }
      out.max_extracted_bytes = *v;
    } else if (k == "max_compression_ratio") {
      auto v = get_bounded_integer(value, source, "limits.max_compression_ratio",
                                   kMaxCompressionRatioBounds);
      if (!v) {
        return fail(std::move(v).error());
      }
      out.max_compression_ratio = *v;
    } else if (k == "worker_timeout_sec") {
      auto v =
          get_bounded_integer(value, source, "limits.worker_timeout_sec", kWorkerTimeoutSecBounds);
      if (!v) {
        return fail(std::move(v).error());
      }
      out.worker_timeout_sec = *v;
    } else if (k == "max_memory_mb") {
      auto v = get_bounded_integer(value, source, "limits.max_memory_mb", kMaxMemoryMbBounds);
      if (!v) {
        return fail(std::move(v).error());
      }
      out.max_memory_mb = *v;
    } else {
      return unknown_key(source, "limits", key);
    }
  }
  return ok();
}

Result<void> parse_sandbox_section(const toml::node& node, std::string_view source,
                                   SandboxSettings& out) {
  auto tbl = as_table(node, source, "sandbox");
  if (!tbl) {
    return fail(std::move(tbl).error());
  }
  for (auto&& [key, value] : **tbl) {
    const std::string_view k = key.str();
    if (k == "worker_user") {
      auto v = get_string(value, source, "sandbox.worker_user");
      if (!v) {
        return fail(std::move(v).error());
      }
      if (!is_valid_user_name(*v) || *v == "root") {
        return error_at(ErrorCode::PolicyInvalidValue, source, value,
                        "'sandbox.worker_user' must be a valid non-root user name");
      }
      out.worker_user = std::move(*v);
    } else if (k == "allow_nobody_fallback") {
      auto v = get_bool(value, source, "sandbox.allow_nobody_fallback");
      if (!v) {
        return fail(std::move(v).error());
      }
      out.allow_nobody_fallback = *v;
    } else {
      return unknown_key(source, "sandbox", key);
    }
  }
  return ok();
}

Result<AllowlistEntry> parse_allowlist_entry(const toml::node& node, std::string_view source,
                                             std::size_t index) {
  const std::string label = "allowlist[" + std::to_string(index) + "]";
  auto tbl = as_table(node, source, label);
  if (!tbl) {
    return fail(std::move(tbl).error());
  }
  AllowlistEntry entry;
  bool have_rule = false;
  bool have_sha = false;
  bool have_reason = false;

  for (auto&& [key, value] : **tbl) {
    const std::string_view k = key.str();
    if (k == "rule_id") {
      auto v = get_string(value, source, label + ".rule_id");
      if (!v) {
        return fail(std::move(v).error());
      }
      if (!is_valid_rule_id(*v)) {
        return error_at(ErrorCode::PolicyInvalidValue, source, value,
                        label +
                            ".rule_id must be an exact rule identifier such as "
                            "'PG-SCRIPT-001' (uppercase, [A-Z0-9_.-], no wildcards)");
      }
      entry.rule_id = std::move(*v);
      have_rule = true;
    } else if (k == "sha256") {
      auto v = get_string(value, source, label + ".sha256");
      if (!v) {
        return fail(std::move(v).error());
      }
      auto digest = Sha256Digest::from_hex(*v);
      if (!digest) {
        return error_at(ErrorCode::PolicyInvalidValue, source, value,
                        label + ".sha256 must be exactly 64 hexadecimal characters");
      }
      entry.sha256 = *digest;
      have_sha = true;
    } else if (k == "package_name") {
      auto v = get_string(value, source, label + ".package_name");
      if (!v) {
        return fail(std::move(v).error());
      }
      if (!is_valid_package_name(*v)) {
        return error_at(ErrorCode::PolicyInvalidValue, source, value,
                        label + ".package_name is not a valid Debian/Arch package name");
      }
      entry.package_name = std::move(*v);
    } else if (k == "reason") {
      auto v = get_string(value, source, label + ".reason");
      if (!v) {
        return fail(std::move(v).error());
      }
      if (v->find_first_not_of(" \t") == std::string::npos || v->size() > kMaxReasonLength ||
          has_control_characters(*v)) {
        return error_at(ErrorCode::PolicyInvalidValue, source, value,
                        label +
                            ".reason must be non-empty, at most 1024 bytes and free of "
                            "control characters");
      }
      entry.reason = std::move(*v);
      have_reason = true;
    } else {
      return unknown_key(source, label, key);
    }
  }

  if (!have_rule || !have_sha || !have_reason) {
    std::string missing;
    for (const auto& [present, name] :
         {std::pair{have_rule, "rule_id"}, std::pair{have_sha, "sha256"},
          std::pair{have_reason, "reason"}}) {
      if (!present) {
        missing += missing.empty() ? "" : ", ";
        missing += name;
      }
    }
    return error_at(ErrorCode::PolicyInvalidValue, source, node,
                    label + " is missing required key(s): " + missing);
  }
  return entry;
}

Result<void> parse_allowlist(const toml::node& node, std::string_view source,
                             std::vector<AllowlistEntry>& out) {
  const toml::array* arr = node.as_array();
  if (arr == nullptr) {
    return error_at(ErrorCode::PolicyInvalidValue, source, node,
                    "'allowlist' must be an array of tables ([[allowlist]])");
  }
  if (arr->size() > kMaxAllowlistEntries) {
    return error_at(
        ErrorCode::PolicyInvalidValue, source, node,
        "too many allowlist entries (maximum " + std::to_string(kMaxAllowlistEntries) + ")");
  }
  out.reserve(arr->size());
  std::size_t index = 0;
  for (const toml::node& element : *arr) {
    auto entry = parse_allowlist_entry(element, source, index);
    if (!entry) {
      return fail(std::move(entry).error());
    }
    for (const AllowlistEntry& existing : out) {
      if (existing.rule_id == entry->rule_id && existing.sha256 == entry->sha256 &&
          existing.package_name == entry->package_name) {
        return error_at(ErrorCode::PolicyInvalidValue, source, element,
                        "allowlist[" + std::to_string(index) +
                            "] duplicates an earlier entry with the same rule_id, sha256 and "
                            "package_name");
      }
    }
    out.push_back(std::move(*entry));
    ++index;
  }
  return ok();
}

}  // namespace

Result<Policy> parse_policy(std::string_view toml_text, std::string_view source_name) {
  toml::table root;
  try {
    root = toml::parse(toml_text, source_name);
  } catch (const toml::parse_error& e) {
    return fail(ErrorCode::PolicyParseError,
                where(source_name, e.source()) + ": " + std::string(e.description()));
  }

  Policy policy;
  policy.source = std::string(source_name);

  for (auto&& [key, value] : root) {
    const std::string_view k = key.str();
    Result<void> r;
    if (k == "schema_version") {
      const auto* v = value.as_integer();
      if (v == nullptr || v->get() != kPolicySchemaVersion) {
        return error_at(
            ErrorCode::PolicyInvalidValue, source_name, value,
            "'schema_version' must be the integer " + std::to_string(kPolicySchemaVersion));
      }
    } else if (k == "policy") {
      r = parse_policy_section(value, source_name, policy);
    } else if (k == "limits") {
      r = parse_limits_section(value, source_name, policy.limits);
    } else if (k == "sandbox") {
      r = parse_sandbox_section(value, source_name, policy.sandbox);
    } else if (k == "allowlist") {
      r = parse_allowlist(value, source_name, policy.allowlist);
    } else {
      return unknown_key(source_name, "", key);
    }
    if (!r) {
      return fail(std::move(r).error());
    }
  }
  return policy;
}

Result<void> check_policy_permissions(const FileInfo& info, const fs::path& path,
                                      uid_t expected_owner) {
  if (info.owner != 0 && info.owner != expected_owner) {
    return fail(ErrorCode::PolicyInsecurePermissions,
                path.string() + ": policy file must be owned by root (owner uid is " +
                    std::to_string(info.owner) + ")");
  }
  if ((info.mode & (S_IWGRP | S_IWOTH)) != 0) {
    return fail(ErrorCode::PolicyInsecurePermissions,
                path.string() + ": policy file must not be group- or world-writable");
  }
  return ok();
}

Result<Policy> load_policy_file(const fs::path& path, PermissionCheck check) {
  auto fd = open_regular_file(path);
  if (!fd) {
    return fail(std::move(fd).error());
  }
  auto info = stat_fd(fd->get(), path);
  if (!info) {
    return fail(std::move(info).error());
  }

  const uid_t euid = ::geteuid();
  const bool enforce =
      check == PermissionCheck::Enforce || (check == PermissionCheck::Auto && euid == 0);
  if (enforce) {
    if (auto r = check_policy_permissions(*info, path, euid); !r) {
      return fail(std::move(r).error());
    }
    // A world-writable parent directory without the sticky bit lets anyone
    // replace the policy file.
    const fs::path parent = path.has_parent_path() ? path.parent_path() : fs::path(".");
    struct stat dir_st {};
    if (::stat(parent.c_str(), &dir_st) != 0) {
      return fail(Error::from_errno(ErrorCode::IoOpenFailed, "stat " + parent.string(), errno));
    }
    if ((dir_st.st_mode & S_IWOTH) != 0 && (dir_st.st_mode & S_ISVTX) == 0) {
      return fail(ErrorCode::PolicyInsecurePermissions,
                  parent.string() + ": policy directory is world-writable without the sticky bit");
    }
  }

  if (info->size > kMaxPolicyFileBytes) {
    return fail(ErrorCode::IoTooLarge, path.string() + ": policy file exceeds " +
                                           std::to_string(kMaxPolicyFileBytes) + " bytes");
  }
  auto text = read_fd_bounded(fd->get(), kMaxPolicyFileBytes, path.string());
  if (!text) {
    return fail(std::move(text).error());
  }
  return parse_policy(*text, path.string());
}

Result<Policy> load_effective_policy(const std::optional<fs::path>& explicit_path,
                                     const fs::path& default_path, PermissionCheck check) {
  if (explicit_path.has_value()) {
    return load_policy_file(*explicit_path, check);
  }
  struct stat st {};
  if (::stat(default_path.c_str(), &st) != 0) {
    if (errno == ENOENT) {
      // Built-in defaults, value-initialised directly inside the Result's
      // storage. Returning a temporary or named Policy moved its heap-backed
      // std::string members through std::variant, which GCC 16 at -O3
      // reports as -Wmaybe-uninitialized / -Wfree-nonheap-object false
      // positives under -Werror. In-place construction has no moved-from
      // object for the optimiser to reason about.
      return Result<Policy>(std::in_place);
    }
    return fail(Error::from_errno(ErrorCode::IoOpenFailed, "stat " + default_path.string(), errno));
  }
  return load_policy_file(default_path, check);
}

}  // namespace packguard::rules
