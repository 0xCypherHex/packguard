// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5B: the default locations compiled into the binary follow the
// CMake install prefix (GNUInstallDirs), and an unprivileged user who cannot
// read the packaged root:_packguard configuration is told how to proceed.

#include <unistd.h>

#include <string>
#include <string_view>

#include <catch2/catch_test_macros.hpp>

#include <packguard/core/exit_codes.hpp>
#include <packguard/core/result.hpp>
#include <packguard/version.hpp>

#include "cli/cli_support.hpp"

namespace {

std::string_view parent_of(std::string_view path) {
  return path.substr(0, path.rfind('/'));
}

}  // namespace

TEST_CASE("Default configuration paths follow the install prefix", "[release][install]") {
  for (const std::string_view path :
       {packguard::kDefaultPolicyPath, packguard::kDefaultAllowlistPath,
        packguard::kDefaultRulesDir, packguard::kPackageDataDir, packguard::kDefaultAptCacheDir,
        packguard::kDefaultPacmanCacheDir, packguard::kDefaultPacmanDbPath}) {
    INFO(path);
    REQUIRE_FALSE(path.empty());
    CHECK(path.front() == '/');
    CHECK(path.find("/../") == std::string_view::npos);
    CHECK(path.find_first_of(" \"\\") == std::string_view::npos);
  }
  // One configuration directory: <SYSCONFDIR>/packguard.
  const std::string_view confdir{PACKGUARD_TEST_INSTALL_FULL_CONFDIR};
  CHECK(confdir.ends_with("/packguard"));
  CHECK(packguard::kPackageDataDir == std::string_view{PACKGUARD_TEST_INSTALL_FULL_PKGDATADIR});
  CHECK(packguard::kPackageDataDir.ends_with("/packguard"));
  if (std::string_view{PACKGUARD_TEST_DEFAULTS_OVERRIDDEN} == "0") {
    CHECK(parent_of(packguard::kDefaultPolicyPath) == confdir);
    CHECK(parent_of(packguard::kDefaultAllowlistPath) == confdir);
    CHECK(parent_of(packguard::kDefaultRulesDir) == confdir);
    CHECK(packguard::kDefaultPolicyPath.ends_with("/policy.toml"));
    CHECK(packguard::kDefaultAllowlistPath.ends_with("/allowlist.toml"));
    CHECK(packguard::kDefaultRulesDir.ends_with("/rules.d"));
    // The distribution layout: GNUInstallDirs maps the prefix /usr to /etc.
    if (std::string_view{PACKGUARD_TEST_INSTALL_PREFIX} == "/usr") {
      CHECK(packguard::kDefaultPolicyPath == "/etc/packguard/policy.toml");
      CHECK(packguard::kDefaultAllowlistPath == "/etc/packguard/allowlist.toml");
      CHECK(packguard::kDefaultRulesDir == "/etc/packguard/rules.d");
      CHECK(packguard::kPackageDataDir == "/usr/share/packguard");
    }
  }
  // The package managers' own directories never follow PackGuard's prefix.
  CHECK(packguard::kDefaultAptCacheDir == "/var/cache/apt/archives");
  CHECK(packguard::kDefaultPacmanCacheDir == "/var/cache/pacman/pkg");
  CHECK(packguard::kDefaultPacmanDbPath == "/var/lib/pacman");
}

TEST_CASE("An unreadable default configuration explains itself to unprivileged users",
          "[release][install]") {
  using packguard::Error;
  using packguard::ErrorCode;
  const Error denied{ErrorCode::IoPermissionDenied, "/etc/packguard/policy.toml: permission denied"};
  const Error explained = packguard::cli::explain_unreadable_default(denied, "--policy FILE");
  // The code, and therefore exit status 1, never changes.
  CHECK(explained.code == ErrorCode::IoPermissionDenied);
  CHECK(packguard::to_int(packguard::exit_code_for(explained)) == 1);
  CHECK(explained.message.starts_with(denied.message));
  if (::geteuid() == 0) {
    // Root must be able to read it; the error stays as it is.
    CHECK(explained.message == denied.message);
  } else {
    CHECK(explained.message ==
          denied.message +
              " (the system configuration is readable only by root and the _packguard group; "
              "run as root or pass --policy FILE)");
  }

  // Every other error passes through untouched.
  const Error invalid{ErrorCode::PolicyInvalidValue, "policy.toml:3:1: bad"};
  CHECK(packguard::cli::explain_unreadable_default(invalid, "--policy FILE") == invalid);
  const Error missing{ErrorCode::IoNotFound, "/x: no such file or directory"};
  CHECK(packguard::cli::explain_unreadable_default(missing, "--rules-dir DIR") == missing);
}
