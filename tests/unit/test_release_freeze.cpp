// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5B: the v1.0.0 interface freeze. The report schema 1.0, the rule
// identifiers, the error codes and the exit codes are what allowlists,
// SARIF dashboards, CI scripts and package-manager hooks depend on; they are
// compared here with registries under tests/data/frozen/, so that any change
// is a deliberate, reviewed edit of a registry and not an accident. The
// release metadata (project version, distribution packaging, manual pages)
// is checked for consistency as well.

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <packguard/core/exit_codes.hpp>
#include <packguard/core/result.hpp>
#include <packguard/reporting/json_reporter.hpp>
#include <packguard/reporting/sarif_reporter.hpp>
#include <packguard/rules/rule_pack.hpp>
#include <packguard/rules/toml_rule_loader.hpp>
#include <packguard/version.hpp>

#include "test_support.hpp"

namespace fs = std::filesystem;
using packguard::ErrorCode;
using packguard::ExitCode;

namespace {

fs::path source_dir() {
  return fs::path(PACKGUARD_SOURCE_DIR);
}

// Non-empty, non-comment lines of a registry, split on whitespace.
std::vector<std::vector<std::string>> registry_rows(const fs::path& path) {
  const std::string text = packguard::test::read_file(path);
  REQUIRE_FALSE(text.empty());
  std::vector<std::vector<std::string>> rows;
  std::istringstream in(text);
  for (std::string line; std::getline(in, line);) {
    if (line.empty() || line.front() == '#') {
      continue;
    }
    std::istringstream fields(line);
    std::vector<std::string> row;
    for (std::string field; fields >> field;) {
      row.push_back(field);
    }
    rows.push_back(std::move(row));
  }
  return rows;
}

std::string first_line_starting_with(const std::string& text, std::string_view prefix) {
  std::istringstream in(text);
  for (std::string line; std::getline(in, line);) {
    if (line.starts_with(prefix)) {
      return line;
    }
  }
  return {};
}

bool has_spdx_header(const std::string& text, std::string_view comment) {
  const std::string spdx = std::string(comment) + " SPDX-License-Identifier: GPL-3.0-or-later\n" +
                           std::string(comment) + " Copyright (C) 2026 PackGuard Contributors\n";
  // Scripts may start with an interpreter line.
  if (text.starts_with("#!")) {
    const auto nl = text.find('\n');
    return nl != std::string::npos && text.compare(nl + 1, spdx.size(), spdx) == 0;
  }
  return text.starts_with(spdx);
}

}  // namespace

TEST_CASE("The report schema 1.0 is frozen", "[release][freeze]") {
  const std::string schema =
      packguard::test::read_file(source_dir() / "schema" / "report-1.0.schema.json");
  REQUIRE_FALSE(schema.empty());
  const auto rows = registry_rows(source_dir() / "tests" / "data" / "frozen" /
                                  "report-1.0.schema.sha256");
  REQUIRE(rows.size() == 1);
  REQUIRE(rows[0].size() == 1);
  // Any edit, even whitespace, needs a new schema version and file.
  CHECK(packguard::test::digest_of(schema).to_hex() == rows[0][0]);

  const auto doc = nlohmann::json::parse(schema);
  CHECK(doc.at("$id") == "urn:packguard:report:1.0");
  CHECK(doc.at("$schema") == "https://json-schema.org/draft/2020-12/schema");
  // The three document kinds of 1.0, each pinned to schema_version "1.0".
  std::set<std::string> branches;
  for (const auto& branch : doc.at("oneOf")) {
    branches.insert(branch.at("$ref").get<std::string>());
  }
  CHECK(branches == std::set<std::string>{"#/$defs/completed_report",
                                          "#/$defs/completed_diff_report",
                                          "#/$defs/error_report"});
  for (const char* kind : {"completed_report", "completed_diff_report", "error_report"}) {
    INFO(kind);
    const auto& def = doc.at("$defs").at(kind);
    CHECK(def.at("additionalProperties") == false);
    CHECK(def.at("properties").at("schema_version").at("const") ==
          std::string(packguard::reporting::kJsonSchemaVersion));
  }
  CHECK(packguard::reporting::kJsonSchemaVersion == "1.0");
  CHECK(packguard::reporting::kSarifVersion == "2.1.0");
}

TEST_CASE("The v1.0 rule identifiers are frozen", "[release][freeze]") {
  std::map<std::string, std::vector<std::string>> frozen;
  for (const auto& row :
       registry_rows(source_dir() / "tests" / "data" / "frozen" / "rule-ids-1.0.txt")) {
    REQUIRE(row.size() == 2);
    frozen[row[0]].push_back(row[1]);
  }
  REQUIRE(frozen.size() == 4);

  const auto as_strings = [](auto span) {
    std::vector<std::string> out;
    for (const std::string_view id : span) {
      out.emplace_back(id);
    }
    return out;
  };
  CHECK(frozen["script"].size() == 11);
  CHECK(frozen["analyzer"].size() == 18);
  CHECK(frozen["diff"].size() == 5);
  CHECK(as_strings(packguard::rules::builtin_script_rule_ids()) == frozen["script"]);
  CHECK(as_strings(packguard::rules::builtin_analyzer_rule_ids()) == frozen["analyzer"]);
  CHECK(as_strings(packguard::rules::builtin_diff_rule_ids()) == frozen["diff"]);

  auto pack = packguard::rules::load_default_rule_pack();
  REQUIRE(pack.has_value());
  std::vector<std::string> default_ids;
  for (const auto& rule : pack->rules) {
    default_ids.push_back(rule.id);
  }
  CHECK(frozen["default_pack"].size() == 40);
  CHECK(default_ids == frozen["default_pack"]);

  // No identifier appears in two groups.
  std::set<std::string> all;
  std::size_t total = 0;
  for (const auto& [group, ids] : frozen) {
    total += ids.size();
    all.insert(ids.begin(), ids.end());
  }
  CHECK(all.size() == total);
}

TEST_CASE("The v1.0 error codes and exit codes are frozen", "[release][freeze]") {
  const auto rows =
      registry_rows(source_dir() / "tests" / "data" / "frozen" / "error-codes-1.0.txt");
  REQUIRE(rows.size() == 29);
  for (std::size_t i = 0; i < rows.size(); ++i) {
    REQUIRE(rows[i].size() == 3);
    const auto code = static_cast<ErrorCode>(i);
    INFO("ErrorCode #" << i << " frozen as " << rows[i][0]);
    CHECK(packguard::to_string(code) == rows[i][0]);
    CHECK(packguard::to_string(packguard::category_of(code)) == rows[i][1]);
    const packguard::Error error{code, "x"};
    CHECK(std::to_string(packguard::to_int(packguard::exit_code_for(error))) == rows[i][2]);
  }
  CHECK(rows.back()[0] == "internal_analyzer_unavailable");
  CHECK(static_cast<std::size_t>(ErrorCode::InternalAnalyzerUnavailable) + 1 == rows.size());

  CHECK(packguard::to_int(ExitCode::Clean) == 0);
  CHECK(packguard::to_int(ExitCode::OperationalError) == 1);
  CHECK(packguard::to_int(ExitCode::SecurityAbort) == 2);
  CHECK(packguard::to_int(ExitCode::Medium) == 10);
  CHECK(packguard::to_int(ExitCode::High) == 20);
  CHECK(packguard::to_int(ExitCode::Critical) == 30);
}

TEST_CASE("The release version is consistent across the tree", "[release][packaging]") {
  const std::string version{packguard::kVersion};
  CHECK(version == "1.0.2");
  CHECK(version.starts_with("1."));  // the 1.x interface frozen above

  const fs::path packaging = source_dir() / "packaging";
  const std::string changelog = packguard::test::read_file(packaging / "debian" / "changelog");
  CHECK(changelog.starts_with("packguard (" + version + "-"));
  const std::string pkgbuild = packguard::test::read_file(packaging / "arch" / "PKGBUILD");
  CHECK(first_line_starting_with(pkgbuild, "pkgver=") == "pkgver=" + version);
  const std::string spec = packguard::test::read_file(packaging / "rpm" / "packguard.spec");
  CHECK(first_line_starting_with(spec, "Version:") == "Version:        " + version);
  CHECK(spec.find("- " + version + "-1\n") != std::string::npos);  // %changelog entry

  for (const char* page : {"packguard.1", "packguard-policy.5", "packguard-rules.5"}) {
    INFO(page);
    const std::string text = packguard::test::read_file(source_dir() / "man" / page);
    CHECK(first_line_starting_with(text, ".TH ").ends_with("\"PackGuard " + version + "\" " +
                                                         (std::string(page).ends_with(".1")
                                                              ? "\"User Commands\""
                                                              : "\"File Formats\"")));
  }
  const std::string usage = packguard::test::read_file(source_dir() / "man" / "packguard.1");
  CHECK(usage.find("packguard " + version) != std::string::npos);  // --version in OPTIONS
}

TEST_CASE("The distribution packaging agrees on the account, paths and headers",
          "[release][packaging]") {
  const fs::path packaging = source_dir() / "packaging";

  // One account definition, shipped by every package.
  const std::string sysusers =
      packguard::test::read_file(packaging / "debian" / "sysusers.d" / "packguard.conf");
  CHECK(sysusers.find("\nu _packguard - \"PackGuard sandbox worker\" - -\n") != std::string::npos);
  CHECK(packguard::test::read_file(packaging / "arch" / "sysusers.d" / "packguard.conf") ==
        sysusers);
  CHECK(packguard::test::read_file(packaging / "rpm" / "sysusers.d" / "packguard.conf") ==
        sysusers);

  // Debian: the hook is a link managed by the maintainer scripts, never a
  // conffile. 1.0.2: the link is 00packguard, so that APT runs PackGuard
  // before every other DPkg::Pre-Install-Pkgs command (dpkg-preconfigure
  // executes debconf config scripts); the pre-1.0.2 name 99packguard is
  // migrated by preinst/postinst and cleaned up by postrm.
  const std::string preinst = packguard::test::read_file(packaging / "debian" / "preinst");
  const std::string postinst = packguard::test::read_file(packaging / "debian" / "postinst");
  const std::string postrm = packguard::test::read_file(packaging / "debian" / "postrm");
  const std::string install = packguard::test::read_file(packaging / "debian" / "install");
  for (const std::string* script : {&preinst, &postinst, &postrm}) {
    CHECK(script->find("APT_HOOK=/etc/apt/apt.conf.d/00packguard\n") != std::string::npos);
    CHECK(script->find("APT_HOOK_TEMPLATE=/usr/share/packguard/hooks/00packguard\n") !=
          std::string::npos);
    CHECK(script->find("OLD_APT_HOOK=/etc/apt/apt.conf.d/99packguard\n") != std::string::npos);
    CHECK(script->find("OLD_APT_HOOK_TEMPLATE=/usr/share/packguard/hooks/99packguard\n") !=
          std::string::npos);
    CHECK(script->find("set -e\n") != std::string::npos);
    CHECK(script->find("#DEBHELPER#\n") != std::string::npos);
  }
  CHECK(postinst.find("ln -s \"$APT_HOOK_TEMPLATE\" \"$APT_HOOK\"") != std::string::npos);
  CHECK(postinst.find("    migrate_apt_hook\n") != std::string::npos);
  CHECK(preinst.find("    upgrade)\n        prepare_apt_hook\n") != std::string::npos);
  CHECK(postrm.find(
            "    disable_hook_path \"$APT_HOOK\"\n    disable_hook_path \"$OLD_APT_HOOK\"\n") !=
        std::string::npos);
  CHECK(postrm.find("    remove | abort-install | disappear)\n        disable_apt_hook\n") !=
        std::string::npos);
  CHECK(postrm.find("    purge)\n        disable_apt_hook\n") != std::string::npos);
  CHECK(install.find("\netc/apt") == std::string::npos);  // only comments mention it
  CHECK(install.find("\nusr/share/packguard\n") != std::string::npos);
  // root:_packguard 0640 / 0750, as in the Arch tmpfiles.d and the RPM %attr.
  for (const char* line : {"statoverride root _packguard 0640 \"$CONFDIR/policy.toml\"",
                           "statoverride root _packguard 0640 \"$CONFDIR/allowlist.toml\"",
                           "statoverride root _packguard 0750 \"$CONFDIR/rules.d\""}) {
    CHECK(postinst.find(line) != std::string::npos);
  }
  const std::string rules = packguard::test::read_file(packaging / "debian" / "rules");
  CHECK(rules.find("hardening=+all") != std::string::npos);
  CHECK(rules.find("reproducible=+all") != std::string::npos);
  CHECK(rules.find("-DPACKGUARD_ZSH_COMPLETION_DIR=share/zsh/vendor-completions") !=
        std::string::npos);

  const std::string tmpfiles =
      packguard::test::read_file(packaging / "arch" / "tmpfiles.d" / "packguard.conf");
  CHECK(tmpfiles.find("z /etc/packguard/policy.toml    0640 root _packguard -\n") !=
        std::string::npos);
  CHECK(tmpfiles.find("z /etc/packguard/allowlist.toml 0640 root _packguard -\n") !=
        std::string::npos);
  CHECK(tmpfiles.find("d /etc/packguard/rules.d        0750 root _packguard -\n") !=
        std::string::npos);
  const std::string pkgbuild = packguard::test::read_file(packaging / "arch" / "PKGBUILD");
  CHECK(pkgbuild.find("-DPACKGUARD_INSTALL_PACMAN_HOOK=ON") != std::string::npos);
  CHECK(pkgbuild.find("backup=('etc/packguard/policy.toml' 'etc/packguard/allowlist.toml')") !=
        std::string::npos);

  const std::string spec = packguard::test::read_file(packaging / "rpm" / "packguard.spec");
  CHECK(spec.find("%config(noreplace) %attr(0640,root,_packguard) "
                  "%{_sysconfdir}/packguard/policy.toml") != std::string::npos);
  CHECK(spec.find("%config(noreplace) %attr(0640,root,_packguard) "
                  "%{_sysconfdir}/packguard/allowlist.toml") != std::string::npos);
  CHECK(spec.find("%dir %attr(0750,root,_packguard) %{_sysconfdir}/packguard/rules.d") !=
        std::string::npos);
  CHECK(spec.find("\n%pre\n") != std::string::npos);

  // Every packaging file that has a comment syntax carries the SPDX header.
  const std::vector<std::pair<fs::path, std::string_view>> headed = {
      {packaging / "debian" / "control", "#"},
      {packaging / "debian" / "rules", "#"},
      {packaging / "debian" / "install", "#"},
      {packaging / "debian" / "docs", "#"},
      {packaging / "debian" / "preinst", "#"},
      {packaging / "debian" / "postinst", "#"},
      {packaging / "debian" / "postrm", "#"},
      {packaging / "debian" / "sysusers.d" / "packguard.conf", "#"},
      {packaging / "arch" / "PKGBUILD", "#"},
      {packaging / "arch" / "packguard.install", "#"},
      {packaging / "arch" / "sysusers.d" / "packguard.conf", "#"},
      {packaging / "arch" / "tmpfiles.d" / "packguard.conf", "#"},
      {packaging / "rpm" / "packguard.spec", "#"},
      {packaging / "rpm" / "sysusers.d" / "packguard.conf", "#"},
      {packaging / "hooks" / "00packguard.in", "//"},
      {packaging / "hooks" / "99-packguard.hook.in", "#"},
      {source_dir() / "completions" / "packguard.bash", "#"},
      {source_dir() / "completions" / "packguard.fish", "#"},
  };
  for (const auto& [path, comment] : headed) {
    INFO(path.string());
    CHECK(has_spdx_header(packguard::test::read_file(path), comment));
  }
  // zsh requires #compdef on the first line.
  const std::string zsh = packguard::test::read_file(source_dir() / "completions" / "_packguard");
  CHECK(zsh.starts_with("#compdef packguard\n# SPDX-License-Identifier: GPL-3.0-or-later\n"
                        "# Copyright (C) 2026 PackGuard Contributors\n"));

  // Maintainer scripts and debian/rules must be executable in the tree.
  for (const fs::path& script :
       {packaging / "debian" / "rules", packaging / "debian" / "preinst",
        packaging / "debian" / "postinst", packaging / "debian" / "postrm"}) {
    INFO(script.string());
    const auto perms = fs::status(script).permissions();
    CHECK((perms & fs::perms::owner_exec) != fs::perms::none);
  }
}
