// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5A: the shipped hook templates (packaging/hooks/) stay consistent
// with the CLI: APT protocol version 3 under the key APT derives from the
// command's first word, pacman PreTransaction + NeedsTargets + AbortOnFail.

#include <filesystem>
#include <map>
#include <regex>
#include <sstream>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include "test_support.hpp"

namespace fs = std::filesystem;

namespace {

fs::path hooks_dir() {
  return fs::path(PACKGUARD_SOURCE_DIR) / "packaging" / "hooks";
}

bool has_spdx_header(const std::string& text, std::string_view comment) {
  const std::string first = std::string(comment) + " SPDX-License-Identifier: GPL-3.0-or-later\n";
  const std::string second = std::string(comment) + " Copyright (C) 2026 PackGuard Contributors\n";
  return text.starts_with(first + second);
}

}  // namespace

TEST_CASE("The APT hook template uses protocol 3 for the packguard command", "[hook][templates]") {
  const std::string text = packguard::test::read_file(hooks_dir() / "00packguard");
  REQUIRE_FALSE(text.empty());
  CHECK(has_spdx_header(text, "//"));

  // Drop comment lines, as apt.conf does.
  std::string config;
  std::istringstream in(text);
  for (std::string line; std::getline(in, line);) {
    const auto start = line.find_first_not_of(" \t");
    if (start != std::string::npos && line.compare(start, 2, "//") != 0) {
      config += line + "\n";
    }
  }
  const std::regex pre(R"re(DPkg::Pre-Install-Pkgs\s*\{\s*"([^"]+)";\s*\};)re");
  std::smatch m;
  REQUIRE(std::regex_search(config, m, pre));
  const std::string command = m[1];
  CHECK(command == "/usr/bin/packguard scan-hook --apt");
  // APT looks the protocol version up under the command's first word.
  const std::string binary = command.substr(0, command.find(' '));
  CHECK(binary.front() == '/');
  // The binary path holds no regex metacharacters ('/' and letters only).
  REQUIRE(binary.find_first_not_of("/abcdefghijklmnopqrstuvwxyz") == std::string::npos);
  const std::regex version("DPkg::Tools::Options::" + binary + R"re(::Version\s+"3";)re");
  CHECK(std::regex_search(config, version));
  // A Pre-Install-Pkgs hook must not swallow its own failure.
  CHECK(command.find("||") == std::string::npos);
  CHECK(command.find(';') == std::string::npos);
}

TEST_CASE("The pacman hook template is a fail-closed PreTransaction hook", "[hook][templates]") {
  const std::string text = packguard::test::read_file(hooks_dir() / "99-packguard.hook");
  REQUIRE_FALSE(text.empty());
  CHECK(has_spdx_header(text, "#"));

  std::map<std::string, std::vector<std::string>> trigger;
  std::map<std::string, std::vector<std::string>> action;
  std::map<std::string, std::vector<std::string>>* section = nullptr;
  std::istringstream in(text);
  for (std::string line; std::getline(in, line);) {
    if (line.empty() || line.front() == '#') {
      continue;
    }
    if (line == "[Trigger]") {
      section = &trigger;
      continue;
    }
    if (line == "[Action]") {
      section = &action;
      continue;
    }
    REQUIRE(section != nullptr);
    const auto eq = line.find(" = ");
    if (eq == std::string::npos) {
      (*section)[line].emplace_back();  // a flag such as NeedsTargets
    } else {
      (*section)[line.substr(0, eq)].push_back(line.substr(eq + 3));
    }
  }
  CHECK(trigger["Type"] == std::vector<std::string>{"Package"});
  CHECK(trigger["Target"] == std::vector<std::string>{"*"});
  CHECK(trigger["Operation"] == std::vector<std::string>{"Install", "Upgrade"});
  CHECK(action["When"] == std::vector<std::string>{"PreTransaction"});
  CHECK(action["Exec"] == std::vector<std::string>{"/usr/bin/packguard scan-hook --pacman"});
  CHECK(action.count("NeedsTargets") == 1);
  CHECK(action.count("AbortOnFail") == 1);
  CHECK(action.count("Description") == 1);
}
