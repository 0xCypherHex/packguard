// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Parsing of the target lists that package managers write to a hook's stdin.
//
// APT (DPkg::Pre-Install-Pkgs):
//   * protocol version 1 (default): one .deb path per line;
//   * versions 2 and 3: a "VERSION N" line, configuration lines up to a
//     blank line, then one package per line whose LAST whitespace-separated
//     field is the .deb path, or **CONFIGURE** / **REMOVE**.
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

struct HookTarget {
  std::string raw;                                    // the target as received
  std::optional<std::filesystem::path> package_path;  // set when it names a file
  // Repository origin. Neither hook protocol carries it, so the parser leaves
  // it unknown; unknown origin is always treated as third-party.
  std::optional<bool> first_party;
};

[[nodiscard]] Result<std::vector<HookTarget>> parse_hook_input(std::string_view input,
                                                               HookFlavor flavor);

// --only-third-party filter. Fail-closed: a target is skipped only when it is
// positively known to be first-party.
[[nodiscard]] bool should_scan_target(const HookTarget& target, bool only_third_party) noexcept;

}  // namespace packguard::orchestrator
