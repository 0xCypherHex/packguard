// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5A: the standalone administrator allowlist (allowlist.toml): strict
// schema, the same ownership and permission rules as the policy file, the
// effective-file resolution and merging into the policy.

#include <sys/stat.h>
#include <unistd.h>

#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/rules/policy_loader.hpp>

#include "test_support.hpp"

using packguard::ErrorCode;
using packguard::rules::AllowlistEntry;
using packguard::rules::PermissionCheck;
using packguard::test::TempDir;
using packguard::test::write_file;
namespace rules = packguard::rules;

namespace {

const std::string kSha = std::string(64, 'a');
const std::string kOtherSha = std::string(64, 'b');

std::string entry(const std::string& rule, const std::string& sha, const std::string& extra = "") {
  return "[[allowlist]]\nrule_id = \"" + rule + "\"\nsha256 = \"" + sha +
         "\"\nreason = \"Reviewed by secops.\"\n" + extra + "\n";
}

}  // namespace

TEST_CASE("Allowlist files have a strict schema", "[allowlist][file]") {
  SECTION("valid file") {
    const auto r = rules::parse_allowlist_file(
        "schema_version = 1\n\n" + entry("ELF-HARD-001", kSha, "package_name = \"demo\"") +
            entry("AST-NET-001", kOtherSha),
        "allowlist.toml");
    REQUIRE(r.has_value());
    REQUIRE(r->size() == 2);
    CHECK((*r)[0].rule_id == "ELF-HARD-001");
    CHECK((*r)[0].package_name == std::optional<std::string>("demo"));
    CHECK((*r)[1].sha256.to_hex() == kOtherSha);
  }
  SECTION("no entries is fine") {
    const auto r = rules::parse_allowlist_file("schema_version = 1\n", "a.toml");
    REQUIRE(r.has_value());
    CHECK(r->empty());
  }
  SECTION("schema_version is required and must be 1") {
    const auto missing = rules::parse_allowlist_file(entry("ELF-HARD-001", kSha), "a.toml");
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error().code == ErrorCode::PolicyInvalidValue);
    CHECK(missing.error().message.find("schema_version") != std::string::npos);
    const auto two = rules::parse_allowlist_file("schema_version = 2\n", "a.toml");
    REQUIRE_FALSE(two.has_value());
    CHECK(two.error().code == ErrorCode::PolicyInvalidValue);
  }
  SECTION("policy sections and unknown keys are refused") {
    for (const std::string& text :
         {std::string("schema_version = 1\n[policy]\nprofile = \"strict\"\n"),
          std::string("schema_version = 1\nallow = []\n"),
          "schema_version = 1\n" + entry("ELF-HARD-001", kSha, "expires = \"2027\"")}) {
      const auto r = rules::parse_allowlist_file(text, "a.toml");
      REQUIRE_FALSE(r.has_value());
      CHECK(r.error().code == ErrorCode::PolicyUnknownKey);
    }
  }
  SECTION("entries are validated like policy entries") {
    for (const std::string& text :
         {"schema_version = 1\n" + entry("elf-hard-*", kSha),
          "schema_version = 1\n" + entry("ELF-HARD-001", "abc"),
          "schema_version = 1\n" + entry("ELF-HARD-001", kSha) + entry("ELF-HARD-001", kSha),
          std::string("schema_version = 1\n[[allowlist]]\nrule_id = \"ELF-HARD-001\"\n")}) {
      const auto r = rules::parse_allowlist_file(text, "a.toml");
      REQUIRE_FALSE(r.has_value());
      CHECK(r.error().code == ErrorCode::PolicyInvalidValue);
    }
  }
  SECTION("syntax errors carry the location") {
    const auto r = rules::parse_allowlist_file("schema_version = 1\n[[allowlist]\n", "a.toml");
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::PolicyParseError);
    CHECK(r.error().message.starts_with("a.toml:2:"));
  }
}

TEST_CASE("Allowlist files are checked like the policy before use", "[allowlist][file][io]") {
  TempDir dir;
  const auto path = dir / "allowlist.toml";
  SECTION("root-owned or own file with safe modes loads") {
    for (const mode_t mode : {0600U, 0640U, 0644U}) {
      write_file(path, "schema_version = 1\n" + entry("ELF-HARD-001", kSha), mode);
      const auto r = rules::load_allowlist_file(path, PermissionCheck::Enforce);
      REQUIRE(r.has_value());
      CHECK(r->size() == 1);
    }
  }
  SECTION("group- or world-writable files are refused") {
    for (const mode_t mode : {0660U, 0646U, 0666U}) {
      write_file(path, "schema_version = 1\n", mode);
      const auto r = rules::load_allowlist_file(path, PermissionCheck::Enforce);
      REQUIRE_FALSE(r.has_value());
      CHECK(r.error().code == ErrorCode::PolicyInsecurePermissions);
      CHECK(r.error().message.find("allowlist file must not be group- or world-writable") !=
            std::string::npos);
    }
  }
  SECTION("a world-writable directory without the sticky bit is refused") {
    write_file(path, "schema_version = 1\n", 0644);
    REQUIRE(::chmod(dir.path().c_str(), 0777) == 0);
    const auto r = rules::load_allowlist_file(path, PermissionCheck::Enforce);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::PolicyInsecurePermissions);
    CHECK(r.error().message.find("allowlist directory") != std::string::npos);
    REQUIRE(::chmod(dir.path().c_str(), 0700) == 0);
  }
  SECTION("a symlink is judged by its target; directories and huge files are refused") {
    // Like the policy file, the allowlist may be a symlink; the checks apply
    // to the file it resolves to (fstat of the opened descriptor).
    write_file(dir / "real.toml", "schema_version = 1\n", 0666);
    REQUIRE(::symlink((dir / "real.toml").c_str(), path.c_str()) == 0);
    CHECK(rules::load_allowlist_file(path, PermissionCheck::Enforce).error().code ==
          ErrorCode::PolicyInsecurePermissions);
    REQUIRE(::chmod((dir / "real.toml").c_str(), 0644) == 0);
    CHECK(rules::load_allowlist_file(path, PermissionCheck::Enforce).has_value());
    CHECK(rules::load_allowlist_file(dir.path(), PermissionCheck::Skip).error().code ==
          ErrorCode::IoNotRegularFile);
    write_file(dir / "big.toml", std::string(rules::kMaxPolicyFileBytes + 1, '#'));
    CHECK(rules::load_allowlist_file(dir / "big.toml", PermissionCheck::Skip).error().code ==
          ErrorCode::IoTooLarge);
  }
}

TEST_CASE("The effective allowlist file is resolved fail-safe", "[allowlist][file]") {
  TempDir dir;
  const auto default_path = dir / "allowlist.toml";
  SECTION("no default file means no entries") {
    const auto r =
        rules::load_effective_allowlist(std::nullopt, default_path, PermissionCheck::Skip);
    REQUIRE(r.has_value());
    CHECK_FALSE(r->path.has_value());
    CHECK(r->entries.empty());
    CHECK_FALSE(r->warning.has_value());
  }
  SECTION("an existing default file must be valid") {
    write_file(default_path, "schema_version = 1\n[policy]\n");
    const auto r =
        rules::load_effective_allowlist(std::nullopt, default_path, PermissionCheck::Skip);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::PolicyUnknownKey);
  }
  SECTION("an explicit file must exist and wins over the default") {
    write_file(default_path, "schema_version = 1\n" + entry("ELF-HARD-001", kSha));
    const auto missing =
        rules::load_effective_allowlist(dir / "nope.toml", default_path, PermissionCheck::Skip);
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error().code == ErrorCode::IoNotFound);
    write_file(dir / "other.toml", "schema_version = 1\n");
    const auto other =
        rules::load_effective_allowlist(dir / "other.toml", default_path, PermissionCheck::Skip);
    REQUIRE(other.has_value());
    CHECK(other->entries.empty());
    CHECK(other->path == dir / "other.toml");
  }
  SECTION("an unreadable default is skipped with a warning only when unprivileged") {
    write_file(default_path, "schema_version = 1\n" + entry("ELF-HARD-001", kSha), 0000);
    const auto r =
        rules::load_effective_allowlist(std::nullopt, default_path, PermissionCheck::Skip);
    if (packguard::test::running_as_root()) {
      // Root reads a 0000 file anyway (CAP_DAC_OVERRIDE): it must load.
      REQUIRE(r.has_value());
      CHECK(r->entries.size() == 1);
    } else {
      REQUIRE(r.has_value());
      CHECK(r->entries.empty());
      CHECK_FALSE(r->path.has_value());
      REQUIRE(r->warning.has_value());
      CHECK(r->warning->find("not readable") != std::string::npos);
    }
  }
}

TEST_CASE("Allowlist entries merge into the policy without duplicates", "[allowlist][file]") {
  rules::Policy policy;
  policy.source = "/etc/packguard/policy.toml";
  const auto parsed = rules::parse_allowlist_file(
      "schema_version = 1\n" + entry("ELF-HARD-001", kSha) + entry("AST-NET-001", kSha),
      "allowlist.toml");
  REQUIRE(parsed.has_value());
  REQUIRE(rules::merge_allowlist(policy, *parsed, "allowlist.toml").has_value());
  CHECK(policy.allowlist.size() == 2);

  // The same (rule, digest, package) twice is an error, whichever file has it.
  const auto again = rules::merge_allowlist(policy, {(*parsed)[0]}, "allowlist.toml");
  REQUIRE_FALSE(again.has_value());
  CHECK(again.error().code == ErrorCode::PolicyInvalidValue);
  CHECK(again.error().message.find("duplicates") != std::string::npos);

  // A package-scoped variant is a different entry.
  AllowlistEntry scoped = (*parsed)[0];
  scoped.package_name = "demo";
  CHECK(rules::merge_allowlist(policy, {scoped}, "allowlist.toml").has_value());

  // The total is bounded.
  rules::Policy full;
  full.allowlist.resize(rules::kMaxAllowlistEntries);
  const auto over = rules::merge_allowlist(full, {(*parsed)[0]}, "allowlist.toml");
  REQUIRE_FALSE(over.has_value());
  CHECK(over.error().code == ErrorCode::PolicyInvalidValue);
}

TEST_CASE("The shipped allowlist file is valid and empty", "[allowlist][file]") {
  const std::filesystem::path shipped =
      std::filesystem::path(PACKGUARD_SOURCE_DIR) / "config" / "allowlist.toml";
  const auto r = rules::load_allowlist_file(shipped, PermissionCheck::Skip);
  REQUIRE(r.has_value());
  CHECK(r->empty());
}
