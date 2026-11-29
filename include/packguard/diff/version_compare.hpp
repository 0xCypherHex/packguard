// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Package version ordering for `packguard diff` (Phase 4C).
//
// Both algorithms are re-implementations of the package managers' own
// comparison functions over the validated, bounded version strings of the
// two manifests (printable ASCII, at most 256 bytes). They never fail on
// odd input: a version that is not well formed for its format is reported as
// not comparable instead.
//
//   Debian  dpkg's verrevcmp() over [epoch:]upstream_version[-debian_revision]:
//           the epoch is compared numerically, then the upstream version and
//           the revision (split at the last '-') with dpkg's ordering, in
//           which '~' sorts before everything, even the end of the string.
//   Arch    libalpm's alpm_pkg_vercmp(): [epoch:]pkgver[-pkgrel], epoch and
//           version compared with rpmvercmp(), the release only when both
//           versions carry one.
#pragma once

#include <optional>
#include <string_view>

namespace packguard::diff {

// <0, 0 or >0 like strcmp. nullopt when either version is not a Debian
// version (empty, non-numeric epoch, empty upstream part, characters dpkg
// rejects).
[[nodiscard]] std::optional<int> compare_debian_versions(std::string_view a, std::string_view b);

// <0, 0 or >0 like strcmp. nullopt when either version is empty.
[[nodiscard]] std::optional<int> compare_arch_versions(std::string_view a, std::string_view b);

// The building blocks, exposed for testing.
[[nodiscard]] int dpkg_verrevcmp(std::string_view a, std::string_view b) noexcept;
[[nodiscard]] int alpm_rpmvercmp(std::string_view a, std::string_view b) noexcept;

}  // namespace packguard::diff
