// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// 1.0.1: the site examples shipped under <docdir>/examples (never active by
// default) and the release documentation. The calibration suite
// (calibration.*) scans with these same rule packs; these tests pin what
// they contain.

#include <filesystem>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/core/sha256.hpp>
#include <packguard/rules/policy_loader.hpp>
#include <packguard/rules/toml_rule_loader.hpp>
#include <packguard/version.hpp>

#include "test_support.hpp"

namespace fs = std::filesystem;
using packguard::rules::PermissionCheck;

namespace {

fs::path source_dir() {
  return fs::path(PACKGUARD_SOURCE_DIR);
}

std::set<std::string> rule_ids(const fs::path& pack) {
  auto rules = packguard::rules::parse_rule_pack(packguard::test::read_file(pack),
                                                 pack.filename().string());
  REQUIRE(rules.has_value());
  std::set<std::string> ids;
  for (const auto& r : *rules) {
    ids.insert(r.id);
  }
  return ids;
}

// The example with its commented-out [[allowlist]] entries enabled.
std::string uncommented(const std::string& text) {
  std::istringstream in(text);
  std::string out;
  std::string line;
  bool in_entry = false;
  while (std::getline(in, line)) {
    if (line == "#[[allowlist]]") {
      in_entry = true;
    } else if (!line.starts_with("#") || line.starts_with("# ") || line == "#") {
      in_entry = false;
    }
    out += (in_entry ? line.substr(1) : line) + "\n";
  }
  return out;
}

}  // namespace

TEST_CASE("The shipped site rule packs are the 1.0.1 examples", "[release][examples]") {
  const fs::path dir = source_dir() / "examples" / "rules.d";
  // 50: unchanged from the QA week-2 bundle (byte for byte).
  const std::string exfil = packguard::test::read_file(dir / "50-site-ssh-key-exfil.toml");
  CHECK(packguard::sha256_buffer(std::string_view(exfil))->to_hex() ==
        "0b75d8944d6316937bb1d7c922d7ee6db354cc21da04d2434df27e7f078eb20f");
  CHECK(rule_ids(dir / "50-site-ssh-key-exfil.toml") ==
        std::set<std::string>{"SITE-EXFIL-001", "SITE-EXFIL-002"});
  // 51: revised. SITE-SUID-001 / SITE-SGID-001 would count AST-SEC-013 /
  // AST-SEC-022 (R1/R2) twice; only the location rule remains.
  CHECK(rule_ids(dir / "51-site-statoverride-setuid.toml") ==
        std::set<std::string>{"SITE-SUID-002"});
  // Together with the default pack: valid, no identifier reused.
  auto pack = packguard::rules::load_effective_rule_pack(dir, source_dir() / "absent",
                                                         PermissionCheck::Skip);
  REQUIRE(pack.has_value());
  std::size_t site = 0;
  for (const auto& r : pack->rules) {
    site += r.id.starts_with("SITE-") ? 1U : 0U;
  }
  CHECK(site == 3);
}

TEST_CASE("The example allowlist ships no active entry", "[release][examples]") {
  const fs::path example = source_dir() / "examples" / "allowlist.toml";
  const std::string text = packguard::test::read_file(example);
  auto active = packguard::rules::parse_allowlist_file(text, "examples/allowlist.toml");
  REQUIRE(active.has_value());
  CHECK(active->empty());
  CHECK(text.find("VALID ONLY FOR base-passwd 3.6.7") != std::string::npos);
  CHECK(text.find("DEBIAN 13.8") != std::string::npos);

  // Uncommented, it holds exactly the two reviewed base-passwd scripts,
  // pinned by digest and package name.
  auto enabled = packguard::rules::parse_allowlist_file(uncommented(text), "uncommented");
  REQUIRE(enabled.has_value());
  REQUIRE(enabled->size() == 2);
  const std::set<std::string> digests = {
      "1cff0ea9b8dd12bcb4f6da505bdbd225c905df423f89f4a1be871667ab40c7c6",  // control/postinst
      "47f6f8ee55faa32f7ff23337772c05bfcc7c01aa0804e1ffeffd71ebff0e21b9"};  // control/preinst
  std::set<std::string> got;
  for (const auto& e : *enabled) {
    CHECK(e.rule_id == "AST-SEC-002");
    CHECK(e.package_name == std::optional<std::string>("base-passwd"));
    got.insert(e.sha256.to_hex());
  }
  CHECK(got == digests);

  // The installed configuration keeps no active entry either.
  auto installed = packguard::rules::parse_allowlist_file(
      packguard::test::read_file(source_dir() / "config" / "allowlist.toml"), "config");
  REQUIRE(installed.has_value());
  CHECK(installed->empty());
}

TEST_CASE("The release notes describe this version", "[release][docs]") {
  const std::string version{packguard::kVersion};
  const std::string changelog = packguard::test::read_file(source_dir() / "CHANGELOG.md");
  const std::size_t current = changelog.find("\n## " + version + " ");
  const std::size_t previous = changelog.find("\n## 1.0.0 ");
  REQUIRE(current != std::string::npos);
  REQUIRE(previous != std::string::npos);
  CHECK(current < previous);
  for (const char* item : {"C1", "C2", "C3", "C4", "C5", "C6", "R1", "R2", "R3", "S1"}) {
    INFO(item);
    CHECK(changelog.find(std::string("**") + item + "**") != std::string::npos);
  }
  for (const char* doc : {"README.md", "SECURITY.md"}) {
    INFO(doc);
    CHECK(packguard::test::read_file(source_dir() / doc).find(version) != std::string::npos);
  }
  // 1.0.2: the APT hook order fix.
  const std::size_t v101 = changelog.find("\n## 1.0.1 ");
  REQUIRE(v101 != std::string::npos);
  CHECK(current < v101);
  for (const char* item : {"H1", "H2", "H3"}) {
    INFO(item);
    const std::size_t at = changelog.find(std::string("**") + item + "**");
    CHECK(at != std::string::npos);
    CHECK(at < v101);
  }
  // 1.0.3: the shell analyzer fixes from QA week 4 and the lintian overrides.
  const std::size_t v102 = changelog.find("\n## 1.0.2 ");
  REQUIRE(v102 != std::string::npos);
  for (const char* item : {"P1", "L1", "D1"}) {
    INFO(item);
    const std::size_t at = changelog.find(std::string("**") + item + "**");
    CHECK(at != std::string::npos);
    CHECK(at < v102);
  }
  // 1.0.4: files the system runs, data flow and the shell analyzer's evasions.
  const std::size_t v103 = changelog.find("\n## 1.0.3 ");
  REQUIRE(v103 != std::string::npos);
  CHECK(v103 < v102);
  for (const char* item :
       {"F1", "F2", "F3", "F4", "F5", "F6", "A1", "A2", "A3", "A4", "A5", "A6", "D2"}) {
    INFO(item);
    CHECK(changelog.find(std::string("**") + item + "**") < v103);
  }
  for (const char* guide :
       {"allowlist.md", "servers.md", "site-rule-packs.md", "upgrading-to-1.0.1.md",
        "upgrading-to-1.0.2.md", "upgrading-to-1.0.4.md"}) {
    INFO(guide);
    CHECK(fs::is_regular_file(source_dir() / "docs" / guide));
  }
}
