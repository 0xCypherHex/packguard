// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/orchestrator/hook_input.hpp>

using packguard::ErrorCode;
using packguard::orchestrator::HookFlavor;
using packguard::orchestrator::HookTarget;
using packguard::orchestrator::parse_hook_input;
using packguard::orchestrator::should_scan_target;

TEST_CASE("APT protocol version 1", "[hook][apt]") {
  const auto r = parse_hook_input(
      "/var/cache/apt/archives/curl_8.5.0-2_amd64.deb\n"
      "/var/cache/apt/archives/libcurl4_8.5.0-2_amd64.deb\n",
      HookFlavor::Apt);
  REQUIRE(r.has_value());
  REQUIRE(r->size() == 2);
  CHECK((*r)[0].package_path ==
        std::filesystem::path("/var/cache/apt/archives/curl_8.5.0-2_amd64.deb"));
  CHECK_FALSE((*r)[0].first_party.has_value());
}

TEST_CASE("APT protocol versions 2 and 3", "[hook][apt]") {
  const std::string v2 =
      "VERSION 2\n"
      "APT::Architecture=amd64\n"
      "DPkg::Tools::Options::/usr/bin/packguard::Version=2\n"
      "\n"
      "curl 8.5.0-1 < 8.5.0-2 /var/cache/apt/archives/curl_8.5.0-2_amd64.deb\n"
      "oldpkg 1.0 > - **REMOVE**\n"
      "libfoo - < 2.0 **CONFIGURE**\n";
  const auto r2 = parse_hook_input(v2, HookFlavor::Apt);
  REQUIRE(r2.has_value());
  REQUIRE(r2->size() == 1);
  CHECK((*r2)[0].raw == "/var/cache/apt/archives/curl_8.5.0-2_amd64.deb");

  const std::string v3 =
      "VERSION 3\n"
      "APT::Architecture=amd64\n"
      "\n"
      "curl amd64 same 8.5.0-1 amd64 same < 8.5.0-2 amd64 same "
      "/var/cache/apt/archives/curl_8.5.0-2_amd64.deb\n";
  const auto r3 = parse_hook_input(v3, HookFlavor::Apt);
  REQUIRE(r3.has_value());
  REQUIRE(r3->size() == 1);
}

TEST_CASE("APT input is validated strictly", "[hook][apt]") {
  auto code = [](std::string_view input) {
    const auto r = parse_hook_input(input, HookFlavor::Apt);
    REQUIRE_FALSE(r.has_value());
    return r.error().code;
  };
  CHECK(code("relative/path.deb\n") == ErrorCode::CliInvalidArgument);
  CHECK(code("/tmp/not-a-package.tar\n") == ErrorCode::CliInvalidArgument);
  CHECK(code("/tmp/x.pkg.tar.zst\n") == ErrorCode::CliInvalidArgument);
  CHECK(code("/tmp/a\x1b[2J.deb\n") == ErrorCode::CliInvalidArgument);
  CHECK(code(std::string("/tmp/a\0.deb\n", 12)) == ErrorCode::CliInvalidArgument);
  CHECK(code("VERSION 9\n\n") == ErrorCode::CliInvalidArgument);
  CHECK(code("VERSION 2\nAPT::X=1\n") == ErrorCode::CliInvalidArgument);  // unterminated
  CHECK(code("/" + std::string(5000, 'a') + ".deb\n") == ErrorCode::CliInvalidArgument);
  CHECK(code(std::string(packguard::orchestrator::kMaxHookInputBytes + 1, '\n')) ==
        ErrorCode::IoTooLarge);
}

TEST_CASE("Empty hook input means nothing to scan", "[hook]") {
  for (const HookFlavor flavor : {HookFlavor::Apt, HookFlavor::Pacman}) {
    const auto r = parse_hook_input("", flavor);
    REQUIRE(r.has_value());
    CHECK(r->empty());
    const auto blank = parse_hook_input("\n\n", flavor);
    REQUIRE(blank.has_value());
    CHECK(blank->empty());
  }
}

TEST_CASE("pacman NeedsTargets input", "[hook][pacman]") {
  const auto r = parse_hook_input(
      "linux\nlib32-glibc\npython-pip\n/var/cache/pacman/pkg/foo-1.0-1-x86_64.pkg.tar.zst\n",
      HookFlavor::Pacman);
  REQUIRE(r.has_value());
  REQUIRE(r->size() == 4);
  CHECK_FALSE((*r)[0].package_path.has_value());
  CHECK((*r)[0].raw == "linux");
  REQUIRE((*r)[3].package_path.has_value());

  CHECK_FALSE(parse_hook_input("Bad Name\n", HookFlavor::Pacman).has_value());
  CHECK_FALSE(parse_hook_input("-rf\n", HookFlavor::Pacman).has_value());
  CHECK_FALSE(parse_hook_input("/tmp/foo.deb\n", HookFlavor::Pacman).has_value());
}

TEST_CASE("Third-party filter never skips targets of unknown origin", "[hook]") {
  HookTarget unknown{"x", std::nullopt, std::nullopt};
  HookTarget first{"x", std::nullopt, true};
  HookTarget third{"x", std::nullopt, false};
  CHECK(should_scan_target(unknown, false));
  CHECK(should_scan_target(unknown, true));
  CHECK(should_scan_target(first, false));
  CHECK_FALSE(should_scan_target(first, true));
  CHECK(should_scan_target(third, true));
}
