// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5A: structured parsing of APT's DPkg::Pre-Install-Pkgs records
// (protocol versions 2 and 3, as written by apt-pkg's SendPkgsInfo()), the
// configuration dump, and pacman name targets.

#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/orchestrator/hook_input.hpp>

using packguard::ErrorCode;
using namespace packguard::orchestrator;

namespace {

const std::string kV3Header =
    "VERSION 3\n"
    "APT::Architecture=amd64\n"
    "APT::Architectures::=amd64\n"
    "DPkg::Tools::Options::/usr/bin/packguard::Version=3\n"
    "\n";

HookTransaction parse_ok(std::string_view input, HookFlavor flavor = HookFlavor::Apt) {
  auto r = parse_hook_transaction(input, flavor);
  REQUIRE(r.has_value());
  return std::move(*r);
}

}  // namespace

TEST_CASE("APT v3 records are parsed field by field", "[hook][apt][protocol]") {
  const auto tx =
      parse_ok(kV3Header +
               "curl 8.5.0-1 amd64 foreign < 8.5.0-2ubuntu1 amd64 foreign "
               "/var/cache/apt/archives/curl_8.5.0-2ubuntu1_amd64.deb\n"
               "libc6 2.39-0ubuntu8 amd64 same = 2.39-0ubuntu8 amd64 same "
               "/var/cache/apt/archives/libc6_2.39-0ubuntu8_amd64.deb\n"
               "bind9-host 1:9.18.28-1 amd64 none > 1:9.18.24-1 amd64 none "
               "/var/cache/apt/archives/bind9-host_1%3a9.18.24-1_amd64.deb\n"
               "newpkg - - none < 1.0 all foreign /var/cache/apt/archives/newpkg_1.0_all.deb\n"
               "oldpkg 1.0 amd64 none > - - none **REMOVE**\n"
               "curl 8.5.0-1 amd64 foreign < 8.5.0-2ubuntu1 amd64 foreign **CONFIGURE**\n");
  CHECK(tx.apt_protocol == 3);
  CHECK(tx.apt_native_architecture == std::optional<std::string>("amd64"));
  CHECK(tx.configure_actions == 1);
  CHECK(tx.remove_actions == 1);
  CHECK(tx.unstructured_records == 0);
  REQUIRE(tx.targets.size() == 4);

  const AptRecord& upgrade = tx.targets[0].apt.value();
  CHECK(upgrade.package == "curl");
  CHECK(upgrade.old_version == std::optional<std::string>("8.5.0-1"));
  CHECK(upgrade.old_architecture == std::optional<std::string>("amd64"));
  CHECK(upgrade.old_multiarch == std::optional<std::string>("foreign"));
  CHECK(upgrade.comparison == '<');
  CHECK(upgrade.new_version == std::optional<std::string>("8.5.0-2ubuntu1"));
  CHECK(upgrade.action == AptAction::Install);
  CHECK(tx.targets[0].package_path ==
        std::filesystem::path("/var/cache/apt/archives/curl_8.5.0-2ubuntu1_amd64.deb"));

  CHECK(tx.targets[1].apt->comparison == '=');
  const AptRecord& downgrade = tx.targets[2].apt.value();
  CHECK(downgrade.comparison == '>');
  CHECK(downgrade.old_version == std::optional<std::string>("1:9.18.28-1"));
  CHECK(downgrade.new_version == std::optional<std::string>("1:9.18.24-1"));

  const AptRecord& fresh = tx.targets[3].apt.value();
  CHECK_FALSE(fresh.old_version.has_value());
  CHECK_FALSE(fresh.old_architecture.has_value());
  CHECK_FALSE(fresh.old_multiarch.has_value());
  CHECK(fresh.new_architecture == std::optional<std::string>("all"));
}

TEST_CASE("APT v2 records carry versions but no architectures", "[hook][apt][protocol]") {
  const auto tx = parse_ok(
      "VERSION 2\nAPT::Architecture=arm64\n\n"
      "curl 8.5.0-1 < 8.5.0-2 /var/cache/apt/archives/curl_8.5.0-2_arm64.deb\n"
      "fresh - < 2.0 /var/cache/apt/archives/fresh_2.0_all.deb\n"
      "gone 1.0 > - **REMOVE**\n"
      "libfoo - < 2.0 **CONFIGURE**\n");
  CHECK(tx.apt_protocol == 2);
  CHECK(tx.apt_native_architecture == std::optional<std::string>("arm64"));
  REQUIRE(tx.targets.size() == 2);
  CHECK(tx.targets[0].apt->old_version == std::optional<std::string>("8.5.0-1"));
  CHECK_FALSE(tx.targets[0].apt->old_architecture.has_value());
  CHECK_FALSE(tx.targets[1].apt->old_version.has_value());
  CHECK(tx.remove_actions == 1);
  CHECK(tx.configure_actions == 1);
}

TEST_CASE("APT package names may carry an architecture qualifier", "[hook][apt][protocol]") {
  const auto tx = parse_ok(kV3Header +
                           "libc6:i386 2.39-1 i386 same < 2.39-2 i386 same "
                           "/var/cache/apt/archives/libc6_2.39-2_i386.deb\n");
  REQUIRE(tx.targets.size() == 1);
  CHECK(tx.targets[0].apt->package == "libc6");
  CHECK(tx.targets[0].apt->qualifier == std::optional<std::string>("i386"));
}

TEST_CASE("Paths with spaces are kept whole in structured records", "[hook][apt][protocol]") {
  const auto tx =
      parse_ok(kV3Header + "local - - none < 1.0 amd64 none /home/u/my debs/local_1.0_amd64.deb\n");
  REQUIRE(tx.targets.size() == 1);
  CHECK(tx.targets[0].package_path == std::filesystem::path("/home/u/my debs/local_1.0_amd64.deb"));
  CHECK(tx.targets[0].apt.has_value());
}

TEST_CASE("Unrecognised v2/v3 layouts fall back to the last field, unstructured",
          "[hook][apt][protocol]") {
  // Fields out of order (an invalid Multi-Arch value where one is expected):
  // still accepted as in Phase 1, but scanned without a baseline.
  const auto tx = parse_ok(kV3Header +
                           "curl amd64 same 8.5.0-1 amd64 same < 8.5.0-2 amd64 same "
                           "/var/cache/apt/archives/curl_8.5.0-2_amd64.deb\n"
                           "curl 8.5.0-1 amd64 sometimes < 8.5.0-2 amd64 same "
                           "/var/cache/apt/archives/curl_8.5.0-2_amd64.deb\n"
                           "curl 8.5.0-1 amd64 same ? 8.5.0-2 amd64 same "
                           "/var/cache/apt/archives/curl_8.5.0-2_amd64.deb\n"
                           "curl 8.5.0-1 - same < 8.5.0-2 amd64 same "
                           "/var/cache/apt/archives/curl_8.5.0-2_amd64.deb\n"
                           "UPPER 1 amd64 none < 2 amd64 none /tmp/x_2_amd64.deb\n"
                           "pkg 1 amd64 none < - - none /tmp/pkg_2_amd64.deb\n");
  CHECK(tx.unstructured_records == 6);
  REQUIRE(tx.targets.size() == 6);
  for (const HookTarget& t : tx.targets) {
    CHECK_FALSE(t.apt.has_value());
  }
}

TEST_CASE("An APT install action without a file fails closed", "[hook][apt][protocol]") {
  const auto r = parse_hook_transaction(
      kV3Header + "curl 8.5.0-1 amd64 none < 8.5.0-2 amd64 none **ERROR**\n", HookFlavor::Apt);
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::CliInvalidArgument);
  CHECK(r.error().message.find("**ERROR**") != std::string::npos);
  CHECK_FALSE(
      parse_hook_transaction("VERSION 2\n\nx 1 < 2 **ERROR**\n", HookFlavor::Apt).has_value());
}

TEST_CASE("The APT archive directory is taken from the configuration dump",
          "[hook][apt][protocol]") {
  const auto dir_of = [](const std::string& config) {
    return parse_ok("VERSION 3\n" + config + "\n").apt_archive_dir;
  };
  CHECK(dir_of("Dir=/\nDir::Cache=var/cache/apt/\nDir::Cache::archives=archives/\n") ==
        std::filesystem::path("/var/cache/apt/archives/"));
  CHECK(dir_of("Dir=/srv/root/\nDir::Cache=var/cache/apt\n") ==
        std::filesystem::path("/srv/root/var/cache/apt/archives/"));
  CHECK(dir_of("Dir::Cache::Archives=/mnt/apt%20cache/\n") ==
        std::filesystem::path("/mnt/apt cache/"));
  CHECK(dir_of("Dir::Cache=/var/cache/apt/\nDir::Cache::archives=../elsewhere/\n") == std::nullopt);
  CHECK(dir_of("Dir=~/apt/\n") == std::nullopt);
  CHECK(dir_of("RootDir=relative/\nDir=/\n") == std::nullopt);
  CHECK(dir_of("APT::Architecture=amd64\n") == std::nullopt);  // nothing said: default
  CHECK(dir_of("DIR::CACHE::ARCHIVES=/upper/\n") == std::filesystem::path("/upper/"));
}

TEST_CASE("APT's QuoteString escapes are decoded strictly", "[hook][apt][protocol]") {
  CHECK(apt_unquote("plain") == std::optional<std::string>("plain"));
  CHECK(apt_unquote("1%3a2.0") == std::optional<std::string>("1:2.0"));
  CHECK(apt_unquote("a%5Fb%25") == std::optional<std::string>("a_b%"));
  CHECK_FALSE(apt_unquote("bad%").has_value());
  CHECK_FALSE(apt_unquote("bad%4").has_value());
  CHECK_FALSE(apt_unquote("bad%zz").has_value());
}

TEST_CASE("Hook versions and architectures are validated", "[hook][protocol]") {
  CHECK(is_valid_hook_version("1:2.39-0ubuntu8.3~24.04+1"));
  CHECK_FALSE(is_valid_hook_version(""));
  CHECK_FALSE(is_valid_hook_version("1.0 2"));
  CHECK_FALSE(is_valid_hook_version("1.0_2"));
  CHECK_FALSE(is_valid_hook_version(std::string(kMaxHookVersionBytes + 1, '1')));
  CHECK(is_valid_hook_architecture("amd64"));
  CHECK(is_valid_hook_architecture("x86_64"));
  CHECK(is_valid_hook_architecture("hurd-i386"));
  CHECK_FALSE(is_valid_hook_architecture("AMD64"));
  CHECK_FALSE(is_valid_hook_architecture("arm/v7"));
  CHECK_FALSE(is_valid_hook_architecture(""));
}

TEST_CASE("pacman name targets are recorded as names", "[hook][pacman][protocol]") {
  const auto tx = parse_ok("linux\nglibc\n/var/cache/pacman/pkg/zstd-1.5.6-1-x86_64.pkg.tar.zst\n",
                           HookFlavor::Pacman);
  REQUIRE(tx.targets.size() == 3);
  CHECK(tx.targets[0].package_name == std::optional<std::string>("linux"));
  CHECK_FALSE(tx.targets[0].package_path.has_value());
  CHECK_FALSE(tx.targets[2].package_name.has_value());
  CHECK(tx.targets[2].package_path.has_value());
  CHECK_FALSE(parse_hook_transaction("not a name\n", HookFlavor::Pacman).has_value());
  CHECK_FALSE(parse_hook_transaction("/tmp/x.deb\n", HookFlavor::Pacman).has_value());
}
