// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Parsing of the target lists that package managers write to a hook's stdin.
//
// APT (DPkg::Pre-Install-Pkgs, apt-pkg/deb/dpkgpm.cc SendPkgsInfo()):
//   * protocol version 1 (default): one .deb path per line;
//   * versions 2 and 3: a "VERSION N" line, the configuration dump
//     ("Key=Value", values %-encoded by APT's QuoteString) up to a blank
//     line, then one line per package action:
//       v2:  <pkg> <old-ver|-> <op> <new-ver|-> <action>
//       v3:  <pkg> <old-ver|-> <old-arch|-> <old-ma> <op>
//                  <new-ver|-> <new-arch|-> <new-ma> <action>
//     where <op> compares the installed with the new version ('<': the new
//     one is newer, or nothing is installed; '=': the same version; '>':
//     the new one is older, or nothing is installed after the action),
//     <*-ma> is the Multi-Arch type (none, same, foreign, allowed), "- -
//     none" stands for "no version", and <action> is the absolute path of
//     the .deb to install, **CONFIGURE**, **REMOVE**, or **ERROR** (APT
//     could not name the file).
//   Phase 5A parses these fields (AptRecord) so that the hook can find the
//   installed version's cached .deb. A v2/v3 line in any other layout is
//   still accepted when its last field is an absolute .deb path (the Phase 1
//   rule); it is then scanned without a baseline (fail-safe).
// pacman (alpm hook with NeedsTargets): one target per line — a package
// name, or an absolute path to a package file.
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/result.hpp>

namespace packguard::orchestrator {

enum class HookFlavor : std::uint8_t { Apt, Pacman };

inline constexpr std::size_t kMaxHookInputBytes = 4 * 1024 * 1024;
inline constexpr std::size_t kMaxHookTargets = 65'536;
inline constexpr std::size_t kMaxHookVersionBytes = 256;
inline constexpr std::size_t kMaxHookArchitectureBytes = 64;
// 1.0.2: DPkg::Pre-Install-Pkgs commands kept from APT's configuration dump.
inline constexpr std::size_t kMaxAptPreInstallCommands = 256;

enum class AptAction : std::uint8_t { Install, Configure, Remove };

// One APT v2/v3 package line (Phase 5A).
struct AptRecord {
  std::string package;                          // the package name, without ":arch"
  std::optional<std::string> qualifier;         // the architecture after ':' in the name, if any
  std::optional<std::string> old_version;       // installed version; nullopt: none
  std::optional<std::string> old_architecture;  // v3 only; nullopt: none or v2
  std::optional<std::string> old_multiarch;     // v3 only
  char comparison{'<'};                         // '<', '=' or '>'
  std::optional<std::string> new_version;       // version to install; nullopt: none
  std::optional<std::string> new_architecture;  // v3 only
  std::optional<std::string> new_multiarch;     // v3 only
  AptAction action{AptAction::Install};

  friend bool operator==(const AptRecord&, const AptRecord&) = default;
};

struct HookTarget {
  std::string raw;                                    // the target as received
  std::optional<std::filesystem::path> package_path;  // set when it names a file
  // Repository origin. Neither hook protocol carries it, so the parser leaves
  // it unknown; unknown origin is always treated as third-party.
  std::optional<bool> first_party;
  // Phase 5A: the structured APT v2/v3 record of an install action (nullopt
  // for protocol v1 and for lines accepted by the last-field rule).
  std::optional<AptRecord> apt{};
  // Phase 5A: pacman name targets (package_path unset).
  std::optional<std::string> package_name{};
};

// Phase 5A: the whole transaction a hook was given.
struct HookTransaction {
  HookFlavor flavor{HookFlavor::Apt};
  unsigned apt_protocol{0};  // 1, 2 or 3 (APT only)
  // Install actions with a package file (APT) or every target (pacman).
  std::vector<HookTarget> targets;
  std::size_t configure_actions{0};
  std::size_t remove_actions{0};
  // v2/v3 lines accepted by the last-field rule (no structured record).
  std::size_t unstructured_records{0};
  // From APT's configuration dump (v2/v3): APT::Architecture, and the
  // archive cache directory resolved from RootDir, Dir, Dir::Cache and
  // Dir::Cache::Archives when the dump names an absolute one.
  std::optional<std::string> apt_native_architecture;
  std::optional<std::filesystem::path> apt_archive_dir;
  // 1.0.2: APT's DPkg::Pre-Install-Pkgs commands from the configuration dump
  // (v2/v3: "DPkg::Pre-Install-Pkgs::=<value>" lines), in the order APT runs
  // them, %-decoded; a value that does not decode is kept as received, so
  // that it still counts. Empty for protocol 1, which carries no dump.
  std::vector<std::string> apt_pre_install_commands;
};

// 1.0.2: where PackGuard's own command sits among APT's DPkg::Pre-Install-Pkgs
// commands. APT runs them one after the other with the same package files,
// so every command before PackGuard's handles unaudited packages as root
// (dpkg-preconfigure executes their debconf config scripts).
struct AptHookPosition {
  std::optional<std::size_t> own_index;  // the first command that runs packguard scan-hook
  std::vector<std::string> preceding;    // the commands APT runs before it
};

// A command whose first word is an absolute path to an executable named
// "packguard" and which has a "scan-hook" word (the shipped hook's command).
[[nodiscard]] bool is_packguard_hook_command(std::string_view command);
[[nodiscard]] AptHookPosition apt_hook_position(const std::vector<std::string>& commands);

// 1.0.2 fail-closed check for `scan-hook --apt`. Without a configuration
// dump (protocol 1) or without DPkg::Pre-Install-Pkgs entries in it (not a
// real APT run: APT always lists the command it is running) nothing can be
// checked and the result is success. A transaction without a package file
// to install (configure and remove actions only) hands no package content to
// any command and also passes, so that removals keep working. Otherwise PackGuard's command must be
// listed and must be the first one; anything else is PolicyInvalidValue
// (exit 1) naming the commands that run earlier.
[[nodiscard]] Result<void> check_apt_hook_order(const HookTransaction& tx);

[[nodiscard]] Result<HookTransaction> parse_hook_transaction(std::string_view input,
                                                             HookFlavor flavor);

// The targets of parse_hook_transaction() (Phase 1 interface).
[[nodiscard]] Result<std::vector<HookTarget>> parse_hook_input(std::string_view input,
                                                               HookFlavor flavor);

// --only-third-party filter. Fail-closed: a target is skipped only when it is
// positively known to be first-party.
[[nodiscard]] bool should_scan_target(const HookTarget& target, bool only_third_party) noexcept;

// Phase 5A building blocks, exposed for tests.
// A Debian version as APT prints it: 1..256 bytes of [A-Za-z0-9.+~:-].
[[nodiscard]] bool is_valid_hook_version(std::string_view version) noexcept;
// A Debian or Arch architecture name: 1..64 bytes of [a-z0-9_-].
[[nodiscard]] bool is_valid_hook_architecture(std::string_view arch) noexcept;
// Decodes APT's QuoteString %XX escapes; nullopt for a malformed escape.
[[nodiscard]] std::optional<std::string> apt_unquote(std::string_view text);

}  // namespace packguard::orchestrator
