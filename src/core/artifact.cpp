// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <array>

#include <packguard/core/artifact.hpp>

namespace packguard {

std::string_view to_string(ArtifactKind kind) noexcept {
  switch (kind) {
    case ArtifactKind::DebPackage:
      return "deb";
    case ArtifactKind::ArchPackage:
      return "arch";
    case ArtifactKind::Pkgbuild:
      return "pkgbuild";
    case ArtifactKind::PackageDiff:
      return "diff";
  }
  return "invalid";
}

std::optional<ArtifactKind> classify_package_filename(std::string_view filename) noexcept {
  if (filename.empty() || filename.find('/') != std::string_view::npos ||
      filename.find('\0') != std::string_view::npos) {
    return std::nullopt;
  }

  constexpr std::string_view kDeb = ".deb";
  if (filename.size() > kDeb.size() && filename.ends_with(kDeb)) {
    return ArtifactKind::DebPackage;
  }

  // makepkg's PKGEXT values: .pkg.tar plus an optional compressor suffix.
  constexpr std::string_view kPkgTar = ".pkg.tar";
  constexpr std::array<std::string_view, 10> kCompressorSuffixes = {
      "", ".zst", ".xz", ".gz", ".bz2", ".lz4", ".lzo", ".lrz", ".lz", ".Z"};
  const auto pos = filename.rfind(kPkgTar);
  if (pos == std::string_view::npos || pos == 0) {
    return std::nullopt;
  }
  const std::string_view suffix = filename.substr(pos + kPkgTar.size());
  for (const std::string_view candidate : kCompressorSuffixes) {
    if (suffix == candidate) {
      return ArtifactKind::ArchPackage;
    }
  }
  return std::nullopt;
}

}  // namespace packguard
