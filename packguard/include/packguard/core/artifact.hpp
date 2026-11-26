// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string_view>

namespace packguard {

enum class ArtifactKind : std::uint8_t {
  DebPackage,   // Debian binary package (.deb)
  ArchPackage,  // Arch Linux package (.pkg.tar[.zst|.xz|...])
  Pkgbuild,     // directory containing a PKGBUILD
  PackageDiff,  // comparison of two packages of the same kind
};

[[nodiscard]] std::string_view to_string(ArtifactKind kind) noexcept;

// Classifies a package by file name only (no content is read). Returns
// nullopt for anything that is not a recognised package file name.
[[nodiscard]] std::optional<ArtifactKind> classify_package_filename(
    std::string_view filename) noexcept;

}  // namespace packguard
