// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// 1.0.2: APT runs the DPkg::Pre-Install-Pkgs commands in the order it read
// them, each with the same package files. PackGuard's command must be the
// first one, because dpkg-preconfigure (70debconf) executes every package's
// debconf config script as root and apt-listchanges / apt-listbugs parse the
// archives. Found on the Debian 13.8 QA host on 2026-12-15: a package whose
// config script wrote a marker as uid 0 was then blocked by PackGuard (exit
// 30), after the fact.
//
// The configuration dumps below follow what APT 2.7 wrote to a protocol-3
// hook (captured with two test hooks around dpkg-preconfigure): one
// "DPkg::Pre-Install-Pkgs::=<value>" line per command, values %-encoded by
// QuoteString, in execution order.

#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/core/exit_codes.hpp>
#include <packguard/orchestrator/hook_input.hpp>

using packguard::ErrorCode;
using namespace packguard::orchestrator;

namespace {

const std::string kListchanges =
    "DPkg::Pre-Install-Pkgs::=/usr/bin/apt-listchanges%20--apt%20||%20test%20$?%20-lt%2010\n";
const std::string kPreconfigure =
    "DPkg::Pre-Install-Pkgs::=/usr/sbin/dpkg-preconfigure%20--apt%20||%20true\n";
const std::string kPackguard = "DPkg::Pre-Install-Pkgs::=/usr/bin/packguard%20scan-hook%20--apt\n";
const std::string kPackguardVersion = "DPkg::Tools::Options::/usr/bin/packguard::Version=3\n";
const std::string kRecord =
    "pg-orden-hook - - none < 1.0 all none /home/cypher/Descargas/pg-orden-hook_1.0_all.deb\n"
    "pg-orden-hook - - none < 1.0 all none **CONFIGURE**\n";

std::string dump(const std::vector<std::string>& list) {
  std::string out =
      "VERSION 3\n"
      "APT::Architecture=amd64\n"
      "APT::Install-Recommends=1\n"
      "APT::Sandbox::User=_apt\n";
  for (const std::string& line : list) {
    out += line;
  }
  out += kPackguardVersion;
  out += "Dir::Cache::archives=/var/cache/apt/archives/\n\n";
  return out + kRecord;
}

HookTransaction parse_ok(std::string_view input) {
  auto r = parse_hook_transaction(input, HookFlavor::Apt);
  REQUIRE(r.has_value());
  return std::move(*r);
}

}  // namespace

TEST_CASE("The DPkg::Pre-Install-Pkgs commands are kept in APT's order", "[hook][apt][order]") {
  const auto tx = parse_ok(dump({kListchanges, kPreconfigure, kPackguard}));
  REQUIRE(tx.apt_pre_install_commands.size() == 3);
  CHECK(tx.apt_pre_install_commands[0] == "/usr/bin/apt-listchanges --apt || test $? -lt 10");
  CHECK(tx.apt_pre_install_commands[1] == "/usr/sbin/dpkg-preconfigure --apt || true");
  CHECK(tx.apt_pre_install_commands[2] == "/usr/bin/packguard scan-hook --apt");
  // The rest of the transaction is parsed as before.
  CHECK(tx.apt_protocol == 3);
  REQUIRE(tx.targets.size() == 1);
  CHECK(tx.configure_actions == 1);
}

TEST_CASE("The 1.0.1 layout, PackGuard read last, is refused", "[hook][apt][order]") {
  // The QA host's apt-config dump: 20listchanges, 70debconf, 99packguard.
  const auto tx = parse_ok(dump({kListchanges, kPreconfigure, kPackguard}));
  const AptHookPosition position = apt_hook_position(tx.apt_pre_install_commands);
  REQUIRE(position.own_index == std::optional<std::size_t>(2));
  REQUIRE(position.preceding.size() == 2);
  CHECK(position.preceding[1] == "/usr/sbin/dpkg-preconfigure --apt || true");

  const auto r = check_apt_hook_order(tx);
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::PolicyInvalidValue);
  CHECK(packguard::exit_code_for(r.error()) == packguard::ExitCode::OperationalError);
  const std::string& msg = r.error().message;
  CHECK(msg.find("APT runs 2 DPkg::Pre-Install-Pkgs command(s) before PackGuard") !=
        std::string::npos);
  CHECK(msg.find("'/usr/sbin/dpkg-preconfigure --apt || true'") != std::string::npos);
  CHECK(msg.find("/etc/apt/apt.conf.d/00packguard") != std::string::npos);
}

TEST_CASE("PackGuard read first passes the order check", "[hook][apt][order]") {
  const auto tx = parse_ok(dump({kPackguard, kListchanges, kPreconfigure}));
  const AptHookPosition position = apt_hook_position(tx.apt_pre_install_commands);
  CHECK(position.own_index == std::optional<std::size_t>(0));
  CHECK(position.preceding.empty());
  CHECK(check_apt_hook_order(tx).has_value());

  // PackGuard alone.
  CHECK(check_apt_hook_order(parse_ok(dump({kPackguard}))).has_value());
}

TEST_CASE("Any command before PackGuard is refused, harmless or not", "[hook][apt][order]") {
  const std::string trivial = "DPkg::Pre-Install-Pkgs::=/bin/true\n";
  const auto r = check_apt_hook_order(parse_ok(dump({trivial, kPackguard})));
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().message.find("APT runs 1 DPkg::Pre-Install-Pkgs command(s)") !=
        std::string::npos);
}

TEST_CASE("A second PackGuard entry later in the list does not hide an earlier command",
          "[hook][apt][order]") {
  // 00packguard and a stale 99packguard: the first PackGuard entry counts.
  CHECK(check_apt_hook_order(parse_ok(dump({kPackguard, kPreconfigure, kPackguard}))).has_value());
  // A stale entry somewhere else does not make a later list acceptable.
  const auto r = check_apt_hook_order(parse_ok(dump({kPreconfigure, kPackguard, kPackguard})));
  REQUIRE_FALSE(r.has_value());
}

TEST_CASE("Without PackGuard's own command in the list, the position cannot be verified",
          "[hook][apt][order]") {
  // A wrapper hides PackGuard's absolute path from the first word.
  const std::string wrapped =
      "DPkg::Pre-Install-Pkgs::=/usr/bin/nice%20/usr/bin/packguard%20scan-hook%20--apt\n";
  const std::string relative = "DPkg::Pre-Install-Pkgs::=packguard%20scan-hook%20--apt\n";
  for (const std::string& entry : {wrapped, relative}) {
    INFO(entry);
    const auto r = check_apt_hook_order(parse_ok(dump({entry})));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::PolicyInvalidValue);
    CHECK(r.error().message.find("cannot verify") != std::string::npos);
  }
}

TEST_CASE("Only an absolute packguard path running scan-hook is PackGuard's hook",
          "[hook][apt][order]") {
  CHECK(is_packguard_hook_command("/usr/bin/packguard scan-hook --apt"));
  CHECK(is_packguard_hook_command("/usr/local/bin/packguard scan-hook --apt --no-baseline"));
  CHECK(is_packguard_hook_command("/usr/bin/packguard\tscan-hook\t--apt"));
  CHECK(is_packguard_hook_command("  /opt/pg/bin/packguard --non-interactive scan-hook --apt"));
  CHECK_FALSE(is_packguard_hook_command("packguard scan-hook --apt"));
  CHECK_FALSE(is_packguard_hook_command("/usr/bin/packguard scan --apt"));
  CHECK_FALSE(is_packguard_hook_command("/usr/bin/packguard-wrapper scan-hook --apt"));
  CHECK_FALSE(is_packguard_hook_command("/usr/bin/nice /usr/bin/packguard scan-hook --apt"));
  CHECK_FALSE(is_packguard_hook_command("/usr/bin/apt-listchanges --apt"));
  CHECK_FALSE(is_packguard_hook_command(""));
  CHECK_FALSE(is_packguard_hook_command("   "));
}

TEST_CASE("Keys are case-insensitive and undecodable values still count", "[hook][apt][order]") {
  const std::string lower = "dpkg::pre-install-pkgs::=/usr/sbin/dpkg-preconfigure%20--apt\n";
  const std::string broken = "DPkg::Pre-Install-Pkgs::=/usr/bin/x%zz\n";
  for (const std::string& entry : {lower, broken}) {
    INFO(entry);
    const auto tx = parse_ok(dump({entry, kPackguard}));
    REQUIRE(tx.apt_pre_install_commands.size() == 2);
    CHECK_FALSE(check_apt_hook_order(tx).has_value());
  }
  CHECK(parse_ok(dump({broken, kPackguard})).apt_pre_install_commands[0] == "/usr/bin/x%zz");
}

TEST_CASE("Control characters in a preceding command are not echoed", "[hook][apt][order]") {
  const std::string escape = "DPkg::Pre-Install-Pkgs::=/usr/bin/evil%1b[2J%07\n";
  const auto r = check_apt_hook_order(parse_ok(dump({escape, kPackguard})));
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().message.find('\x1b') == std::string::npos);
  CHECK(r.error().message.find('\a') == std::string::npos);
  CHECK(r.error().message.find("'/usr/bin/evil?[2J?'") != std::string::npos);
}

TEST_CASE("Long lists are bounded and summarised", "[hook][apt][order]") {
  std::vector<std::string> many;
  for (int i = 0; i < 20; ++i) {
    many.push_back("DPkg::Pre-Install-Pkgs::=/usr/bin/hook" + std::to_string(i) + "\n");
  }
  many.push_back(kPackguard);
  const auto r = check_apt_hook_order(parse_ok(dump(many)));
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().message.find("APT runs 20 DPkg::Pre-Install-Pkgs command(s)") !=
        std::string::npos);
  CHECK(r.error().message.find("and 12 more") != std::string::npos);

  std::vector<std::string> too_many(kMaxAptPreInstallCommands + 1,
                                    "DPkg::Pre-Install-Pkgs::=/bin/true\n");
  const auto parsed = parse_hook_transaction(dump(too_many), HookFlavor::Apt);
  REQUIRE_FALSE(parsed.has_value());
  CHECK(parsed.error().code == ErrorCode::CliInvalidArgument);
}

TEST_CASE("Nothing can be checked without a configuration dump or a list", "[hook][apt][order]") {
  // Protocol 1: one path per line, no configuration.
  const auto v1 = parse_ok("/var/cache/apt/archives/curl_8.5.0-2_amd64.deb\n");
  CHECK(v1.apt_pre_install_commands.empty());
  CHECK(check_apt_hook_order(v1).has_value());
  // A v3 dump without DPkg::Pre-Install-Pkgs entries is not a real APT run.
  const auto bare = parse_ok(dump({}));
  CHECK(bare.apt_pre_install_commands.empty());
  CHECK(check_apt_hook_order(bare).has_value());
  // pacman transactions are not affected.
  auto pacman = parse_hook_transaction("/var/cache/pacman/pkg/x-1-1-x86_64.pkg.tar.zst\n",
                                       HookFlavor::Pacman);
  REQUIRE(pacman.has_value());
  CHECK(check_apt_hook_order(*pacman).has_value());
}

TEST_CASE("Transactions without a package file to install are not refused", "[hook][apt][order]") {
  // `apt remove packguard` with a misordered list: configure and remove
  // actions hand no package content to any command.
  std::string input = dump({kPreconfigure, kPackguard});
  input = input.substr(0, input.find(kRecord)) +
          "packguard 1.0.2-1 amd64 none > - - none **REMOVE**\n"
          "libfoo - - none < 2.0 amd64 same **CONFIGURE**\n";
  const auto tx = parse_ok(input);
  REQUIRE(tx.targets.empty());
  REQUIRE(tx.apt_pre_install_commands.size() == 2);
  CHECK(check_apt_hook_order(tx).has_value());
}
