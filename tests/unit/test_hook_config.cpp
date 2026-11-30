// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5A: package managers run the hook as root. Before any worker is
// spawned (and before stdin is read), the CLI resolves the policy, the
// administrator allowlist and the rule packs; as euid 0 each must be owned
// by root and must not be group- or world-writable. These are the exact
// functions scan-hook calls first (src/cli/cli_support.cpp).

#include <sys/stat.h>

#include <filesystem>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include "cli/cli_support.hpp"
#include "test_support.hpp"

using packguard::ErrorCode;
using packguard::test::TempDir;
using packguard::test::write_file;
namespace cli = packguard::cli;
namespace fs = std::filesystem;

namespace {

const std::string kRule =
    "schema_version = 1\n\n[[rule]]\nid = \"ORG-TEST-001\"\ntitle = \"test rule\"\n"
    "severity = \"low\"\nconfidence = \"low\"\nrationale = \"test\"\nremediation = \"test\"\n"
    "[rule.match]\non = \"string\"\ncontains = [\"zzzz-never-matches\"]\n";

}  // namespace

TEST_CASE("As root, hook configuration with unsafe permissions stops the run first",
          "[hook][config][root]") {
  if (!packguard::test::running_as_root()) {
    SKIP("the ownership and permission checks apply when the effective UID is 0");
  }
  TempDir dir;
  REQUIRE(::chmod(dir.path().c_str(), 0755) == 0);
  const fs::path policy = dir / "policy.toml";
  const fs::path allowlist = dir / "allowlist.toml";
  const fs::path rules = dir / "rules.d";
  write_file(policy, "schema_version = 1\n[policy]\nprofile = \"balanced\"\n", 0644);
  write_file(allowlist, "schema_version = 1\n", 0644);
  fs::create_directory(rules);
  REQUIRE(::chmod(rules.c_str(), 0755) == 0);
  write_file(rules / "50-org.toml", kRule, 0644);

  cli::PolicyOptions opts;
  opts.policy_path = policy.string();
  opts.allowlist_path = allowlist.string();
  opts.rules_dir = rules.string();
  REQUIRE(cli::resolve_policy(opts).has_value());
  REQUIRE(cli::resolve_rules(opts).has_value());

  for (const mode_t mode : {0664U, 0646U}) {
    INFO("mode " << std::oct << mode);
    REQUIRE(::chmod(policy.c_str(), mode) == 0);
    const auto p = cli::resolve_policy(opts);
    REQUIRE_FALSE(p.has_value());
    CHECK(p.error().code == ErrorCode::PolicyInsecurePermissions);
    REQUIRE(::chmod(policy.c_str(), 0644) == 0);

    REQUIRE(::chmod(allowlist.c_str(), mode) == 0);
    const auto a = cli::resolve_policy(opts);
    REQUIRE_FALSE(a.has_value());
    CHECK(a.error().code == ErrorCode::PolicyInsecurePermissions);
    CHECK(a.error().message.find("allowlist file") != std::string::npos);
    REQUIRE(::chmod(allowlist.c_str(), 0640) == 0);

    REQUIRE(::chmod((rules / "50-org.toml").c_str(), mode) == 0);
    const auto r = cli::resolve_rules(opts);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::PolicyInsecurePermissions);
    REQUIRE(::chmod((rules / "50-org.toml").c_str(), 0600) == 0);
  }
  // 0640 and 0600 (and 0644) are all acceptable.
  CHECK(cli::resolve_policy(opts).has_value());
  CHECK(cli::resolve_rules(opts).has_value());

  // A file owned by another user is refused even with a safe mode.
  REQUIRE(::chown(allowlist.c_str(), 4242, 4242) == 0);
  const auto foreign = cli::resolve_policy(opts);
  REQUIRE_FALSE(foreign.has_value());
  CHECK(foreign.error().message.find("must be owned by root") != std::string::npos);
}
