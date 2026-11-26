// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <sys/stat.h>

#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/rules/policy_loader.hpp>

#include "test_support.hpp"

using packguard::ErrorCode;
using packguard::rules::load_effective_policy;
using packguard::rules::load_policy_file;
using packguard::rules::parse_policy;
using packguard::rules::PermissionCheck;
using packguard::rules::Policy;
using packguard::rules::Profile;
using packguard::test::TempDir;
using packguard::test::write_file;

namespace {

constexpr const char* kHashA = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
constexpr const char* kHashB = "60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752";

ErrorCode error_code_of(std::string_view toml) {
  const auto r = parse_policy(toml, "test.toml");
  REQUIRE_FALSE(r.has_value());
  return r.error().code;
}

std::string error_message_of(std::string_view toml) {
  const auto r = parse_policy(toml, "test.toml");
  REQUIRE_FALSE(r.has_value());
  return r.error().message;
}

}  // namespace

TEST_CASE("Empty policy yields built-in defaults", "[policy]") {
  const auto r = parse_policy("", "empty.toml");
  REQUIRE(r.has_value());
  CHECK(r->profile == Profile::Balanced);
  CHECK(r->limits == packguard::rules::Limits{});
  CHECK(r->sandbox == packguard::rules::SandboxSettings{});
  CHECK(r->allowlist.empty());
  CHECK(r->source == "empty.toml");
}

TEST_CASE("Full valid policy is parsed exactly", "[policy]") {
  const std::string toml = std::string(R"(
schema_version = 1

[policy]
profile = "strict"

[limits]
max_extracted_bytes = 1073741824
max_compression_ratio = 250
worker_timeout_sec = 30
max_memory_mb = 512

[sandbox]
worker_user = "pgworker"
allow_nobody_fallback = true

[[allowlist]]
rule_id = "PG-SCRIPT-001"
sha256 = ")") + kHashA + R"("
package_name = "vendor-agent"
reason = "Reviewed by secops (TICKET-1)."

[[allowlist]]
rule_id = "PG-ELF-007"
sha256 = ")" + std::string(kHashB) +
                           R"("
reason = "Statically linked by design."
)";
  const auto r = parse_policy(toml, "full.toml");
  REQUIRE(r.has_value());
  CHECK(r->profile == Profile::Strict);
  CHECK(r->limits.max_extracted_bytes == 1073741824ULL);
  CHECK(r->limits.max_compression_ratio == 250U);
  CHECK(r->limits.worker_timeout_sec == 30U);
  CHECK(r->limits.max_memory_mb == 512U);
  CHECK(r->sandbox.worker_user == "pgworker");
  CHECK(r->sandbox.allow_nobody_fallback);
  REQUIRE(r->allowlist.size() == 2);
  CHECK(r->allowlist[0].rule_id == "PG-SCRIPT-001");
  CHECK(r->allowlist[0].sha256.to_hex() == kHashA);
  REQUIRE(r->allowlist[0].package_name.has_value());
  CHECK(*r->allowlist[0].package_name == "vendor-agent");
  CHECK(r->allowlist[0].reason == "Reviewed by secops (TICKET-1).");
  CHECK(r->allowlist[1].rule_id == "PG-ELF-007");
  CHECK_FALSE(r->allowlist[1].package_name.has_value());
}

TEST_CASE("Uppercase hashes are normalised", "[policy]") {
  std::string upper = kHashA;
  for (char& c : upper) {
    if (c >= 'a' && c <= 'f') {
      c = static_cast<char>(c - 'a' + 'A');
    }
  }
  const auto r = parse_policy(
      "[[allowlist]]\nrule_id = \"PG-X-1\"\nsha256 = \"" + upper + "\"\nreason = \"ok\"\n", "u");
  REQUIRE(r.has_value());
  CHECK(r->allowlist[0].sha256.to_hex() == kHashA);
}

TEST_CASE("Malformed TOML reports file, line and column", "[policy]") {
  const auto r = parse_policy("[policy]\nprofile = \"strict\n", "broken.toml");
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::PolicyParseError);
  CHECK(r.error().message.starts_with("broken.toml:2:"));

  CHECK(error_code_of("[policy\n") == ErrorCode::PolicyParseError);
  CHECK(error_code_of("profile = = 1\n") == ErrorCode::PolicyParseError);
  CHECK(error_code_of("[limits]\nworker_timeout_sec = 1\nworker_timeout_sec = 2\n") ==
        ErrorCode::PolicyParseError);
}

TEST_CASE("Unknown keys are rejected everywhere", "[policy]") {
  CHECK(error_code_of("colour = true\n") == ErrorCode::PolicyUnknownKey);
  CHECK(error_code_of("[policy]\nprofil = \"strict\"\n") == ErrorCode::PolicyUnknownKey);
  CHECK(error_code_of("[limits]\nmax_extracted_byte = 5\n") == ErrorCode::PolicyUnknownKey);
  CHECK(error_code_of("[sandbox]\nuser = \"x\"\n") == ErrorCode::PolicyUnknownKey);
  CHECK(error_code_of(std::string("[[allowlist]]\nrule_id = \"PG-X-1\"\nsha256 = \"") + kHashA +
                      "\"\nreason = \"r\"\nexpires = 2027\n") == ErrorCode::PolicyUnknownKey);
  CHECK(error_message_of("[limits]\nmax_extracted_byte = 5\n")
            .find("unknown key 'limits.max_extracted_byte'") != std::string::npos);
}

TEST_CASE("Wrong types and invalid values are rejected", "[policy]") {
  CHECK(error_code_of("schema_version = 2\n") == ErrorCode::PolicyInvalidValue);
  CHECK(error_code_of("schema_version = \"1\"\n") == ErrorCode::PolicyInvalidValue);
  CHECK(error_code_of("policy = \"strict\"\n") == ErrorCode::PolicyInvalidValue);
  CHECK(error_code_of("[policy]\nprofile = \"paranoid\"\n") == ErrorCode::PolicyInvalidValue);
  CHECK(error_code_of("[policy]\nprofile = 3\n") == ErrorCode::PolicyInvalidValue);
  CHECK(error_code_of("[limits]\nworker_timeout_sec = \"30\"\n") == ErrorCode::PolicyInvalidValue);
  CHECK(error_code_of("[limits]\nworker_timeout_sec = 30.0\n") == ErrorCode::PolicyInvalidValue);
  CHECK(error_code_of("[sandbox]\nallow_nobody_fallback = \"yes\"\n") ==
        ErrorCode::PolicyInvalidValue);
  CHECK(error_code_of("[sandbox]\nworker_user = \"root\"\n") == ErrorCode::PolicyInvalidValue);
  CHECK(error_code_of("[sandbox]\nworker_user = \"Bad User\"\n") == ErrorCode::PolicyInvalidValue);
  CHECK(error_code_of("allowlist = \"none\"\n") == ErrorCode::PolicyInvalidValue);
}

TEST_CASE("Limits are range-checked at both ends", "[policy]") {
  struct Case {
    const char* key;
    long long below;
    long long above;
  };
  const Case cases[] = {
      {"max_extracted_bytes", 1024LL * 1024LL - 1, 64LL * 1024 * 1024 * 1024 + 1},
      {"max_compression_ratio", 0, 10001},
      {"worker_timeout_sec", 0, 3601},
      {"max_memory_mb", 63, 65537},
  };
  for (const Case& c : cases) {
    INFO(c.key);
    CHECK(error_code_of("[limits]\n" + std::string(c.key) + " = " + std::to_string(c.below) +
                        "\n") == ErrorCode::PolicyInvalidValue);
    CHECK(error_code_of("[limits]\n" + std::string(c.key) + " = " + std::to_string(c.above) +
                        "\n") == ErrorCode::PolicyInvalidValue);
    CHECK(error_code_of("[limits]\n" + std::string(c.key) + " = -1\n") ==
          ErrorCode::PolicyInvalidValue);
  }
  CHECK(parse_policy("[limits]\nmax_compression_ratio = 1\nworker_timeout_sec = 3600\n", "b")
            .has_value());
}

TEST_CASE("Allowlist entries are validated strictly", "[policy][allowlist]") {
  const std::string hash = kHashA;
  const auto entry = [&](const std::string& body) { return "[[allowlist]]\n" + body; };

  SECTION("missing required keys") {
    const std::string msg = error_message_of(entry("rule_id = \"PG-X-1\"\n"));
    CHECK(msg.find("missing required key(s): sha256, reason") != std::string::npos);
    CHECK(error_code_of(entry("sha256 = \"" + hash + "\"\nreason = \"r\"\n")) ==
          ErrorCode::PolicyInvalidValue);
  }
  SECTION("hash must be a full 64-character hex digest") {
    CHECK(error_code_of(entry("rule_id = \"PG-X-1\"\nsha256 = \"" + hash.substr(0, 12) +
                              "\"\nreason = \"r\"\n")) == ErrorCode::PolicyInvalidValue);
    CHECK(error_code_of(entry("rule_id = \"PG-X-1\"\nsha256 = \"*\"\nreason = \"r\"\n")) ==
          ErrorCode::PolicyInvalidValue);
    CHECK(error_code_of(entry("rule_id = \"PG-X-1\"\nsha256 = \"z" + hash.substr(1) +
                              "\"\nreason = \"r\"\n")) == ErrorCode::PolicyInvalidValue);
  }
  SECTION("rule ids cannot be wildcards or malformed") {
    for (const char* bad : {"*", "PG-*", "pg-script-001", " PG-X-1", "PG X 1", ""}) {
      INFO(bad);
      CHECK(error_code_of(entry("rule_id = \"" + std::string(bad) + "\"\nsha256 = \"" + hash +
                                "\"\nreason = \"r\"\n")) == ErrorCode::PolicyInvalidValue);
    }
  }
  SECTION("reason must be meaningful") {
    CHECK(error_code_of(entry("rule_id = \"PG-X-1\"\nsha256 = \"" + hash +
                              "\"\nreason = \"   \"\n")) == ErrorCode::PolicyInvalidValue);
    CHECK(error_code_of(entry("rule_id = \"PG-X-1\"\nsha256 = \"" + hash +
                              "\"\nreason = \"a\\u001b[31mb\"\n")) ==
          ErrorCode::PolicyInvalidValue);
    CHECK(error_code_of(entry("rule_id = \"PG-X-1\"\nsha256 = \"" + hash + "\"\nreason = \"" +
                              std::string(1025, 'r') + "\"\n")) == ErrorCode::PolicyInvalidValue);
  }
  SECTION("package names follow distribution rules") {
    CHECK(error_code_of(entry("rule_id = \"PG-X-1\"\nsha256 = \"" + hash +
                              "\"\npackage_name = \"Foo\"\nreason = \"r\"\n")) ==
          ErrorCode::PolicyInvalidValue);
    CHECK(error_code_of(entry("rule_id = \"PG-X-1\"\nsha256 = \"" + hash +
                              "\"\npackage_name = \"-foo\"\nreason = \"r\"\n")) ==
          ErrorCode::PolicyInvalidValue);
    CHECK(parse_policy(entry("rule_id = \"PG-X-1\"\nsha256 = \"" + hash +
                             "\"\npackage_name = \"libc++abi1-18\"\nreason = \"r\"\n"),
                       "ok")
              .has_value());
  }
  SECTION("exact duplicates are rejected") {
    const std::string one =
        entry("rule_id = \"PG-X-1\"\nsha256 = \"" + hash + "\"\nreason = \"r\"\n");
    CHECK(error_code_of(one + one) == ErrorCode::PolicyInvalidValue);
    // Same rule and hash but a different package scope is a distinct entry.
    const std::string scoped = entry("rule_id = \"PG-X-1\"\nsha256 = \"" + hash +
                                     "\"\npackage_name = \"foo\"\nreason = \"r\"\n");
    CHECK(parse_policy(one + scoped, "ok").has_value());
  }
  SECTION("allowlist must be an array of tables") {
    CHECK(error_code_of("allowlist = [1, 2]\n") == ErrorCode::PolicyInvalidValue);
  }
}

TEST_CASE("The shipped default policy is valid", "[policy]") {
  const std::filesystem::path shipped =
      std::filesystem::path(PACKGUARD_SOURCE_DIR) / "config" / "policy.toml";
  const auto r = load_policy_file(shipped, PermissionCheck::Skip);
  REQUIRE(r.has_value());
  CHECK(r->profile == Profile::Balanced);
  CHECK(r->limits == packguard::rules::Limits{});
  CHECK(r->sandbox.worker_user == "_packguard");
  CHECK_FALSE(r->sandbox.allow_nobody_fallback);
  CHECK(r->allowlist.empty());
}

TEST_CASE("Policy files are loaded with I/O safeguards", "[policy][io]") {
  TempDir dir;
  const auto path = dir / "policy.toml";

  SECTION("valid file") {
    write_file(path, "[policy]\nprofile = \"permissive\"\n", 0644);
    const auto r = load_policy_file(path, PermissionCheck::Skip);
    REQUIRE(r.has_value());
    CHECK(r->profile == Profile::Permissive);
    CHECK(r->source == path.string());
  }
  SECTION("missing explicit file is an error") {
    const auto r = load_policy_file(dir / "nope.toml", PermissionCheck::Skip);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::IoNotFound);
  }
  SECTION("directory is not a policy file") {
    const auto r = load_policy_file(dir.path(), PermissionCheck::Skip);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::IoNotRegularFile);
  }
  SECTION("oversized file is rejected before parsing") {
    write_file(path, std::string(packguard::rules::kMaxPolicyFileBytes + 1, '#'));
    const auto r = load_policy_file(path, PermissionCheck::Skip);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::IoTooLarge);
  }
  SECTION("world-writable file is rejected when permissions are enforced") {
    write_file(path, "", 0666);
    const auto r = load_policy_file(path, PermissionCheck::Enforce);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::PolicyInsecurePermissions);
  }
  SECTION("group-writable file is rejected when permissions are enforced") {
    write_file(path, "", 0664);
    const auto r = load_policy_file(path, PermissionCheck::Enforce);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::PolicyInsecurePermissions);
  }
  SECTION("world-writable non-sticky directory is rejected") {
    write_file(path, "", 0644);
    REQUIRE(::chmod(dir.path().c_str(), 0777) == 0);
    const auto r = load_policy_file(path, PermissionCheck::Enforce);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::PolicyInsecurePermissions);
    REQUIRE(::chmod(dir.path().c_str(), 01777) == 0);
    CHECK(load_policy_file(path, PermissionCheck::Enforce).has_value());
  }
  SECTION("ownership check") {
    const packguard::FileInfo foreign{0, 4242, S_IFREG | 0644};
    const auto r = packguard::rules::check_policy_permissions(foreign, path, 0);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::PolicyInsecurePermissions);
    CHECK(packguard::rules::check_policy_permissions(foreign, path, 4242).has_value());
    const packguard::FileInfo root_owned{0, 0, S_IFREG | 0644};
    CHECK(packguard::rules::check_policy_permissions(root_owned, path, 1000).has_value());
  }
}

TEST_CASE("Effective policy resolution", "[policy]") {
  TempDir dir;
  const auto default_path = dir / "policy.toml";

  SECTION("missing default falls back to built-in defaults") {
    const auto r = load_effective_policy(std::nullopt, default_path, PermissionCheck::Skip);
    REQUIRE(r.has_value());
    CHECK(r->source == packguard::rules::kBuiltinPolicySource);
    CHECK(r->profile == Profile::Balanced);
  }
  SECTION("existing default must parse") {
    write_file(default_path, "[policy]\nprofile = \"bogus\"\n");
    const auto r = load_effective_policy(std::nullopt, default_path, PermissionCheck::Skip);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::PolicyInvalidValue);
  }
  SECTION("explicit path wins over the default") {
    write_file(default_path, "[policy]\nprofile = \"strict\"\n");
    const auto other = dir / "other.toml";
    write_file(other, "[policy]\nprofile = \"permissive\"\n");
    const auto r = load_effective_policy(other, default_path, PermissionCheck::Skip);
    REQUIRE(r.has_value());
    CHECK(r->profile == Profile::Permissive);
  }
  SECTION("missing explicit path never falls back") {
    const auto r = load_effective_policy(dir / "missing.toml", default_path, PermissionCheck::Skip);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::IoNotFound);
  }
}
