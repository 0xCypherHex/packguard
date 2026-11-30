// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5A: where the package-manager hooks find package files.
//
// Everything here works on names that the package managers themselves
// chose (file names in root-owned caches, directory names of the pacman
// database, the hook protocol, pacman's own command line). No package
// content is read: the supervisor only lists directories, compares names
// and checks ownership and permissions. Package files are analysed by the
// sandboxed workers through the pipeline.
//
// APT. APT stores a downloaded package as
//     <archives>/<name>_<version>_<arch>.deb
// with name and version passed through QuoteString(.., "_:") and the
// architecture through QuoteString(.., "_:."): '%', the listed bytes and
// every byte <= 0x20 or >= 0x7F become "%xx" (lowercase hex), so an epoch
// "1:2.0-1" is stored as "1%3a2.0-1". The installed version of an upgraded
// package is found under exactly that name (v3 names the installed
// architecture; for v2 the candidate's file name, APT::Architecture and
// "all" are tried in turn).
//
// pacman. Packages are named <name>-<pkgver>-<pkgrel>-<arch>.pkg.tar[.ext]
// (pkgver may carry an epoch); the database records installed packages as
// directories <dbpath>/local/<name>-<pkgver>-<pkgrel>/. NeedsTargets gives
// a hook only package names, so a name is resolved to the file(s) about to
// be installed: package files named on the command line of the parent
// `pacman -U` process, otherwise the cached files of that package that are
// newer than the installed version (all cached files when none is newer or
// the package is not installed). Every candidate is analysed; the hook then
// requires each one to contain the named package (fail closed otherwise).
//
// Baseline trust. The diff verdict trusts the baseline: a finding present
// in both versions does not count. A cached file is therefore used as the
// installed baseline only when it is a regular file (never a symlink) owned
// by root (or by the caller when not root), not group- or world-writable,
// in a directory with the same properties, and not the candidate itself.
// The pipeline additionally requires its analysed manifest to be exactly
// the installed package, version and architecture. Anything else falls
// back to a full scan of the candidate, never to "clean".
#pragma once

#include <sys/types.h>

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/result.hpp>
#include <packguard/orchestrator/hook_input.hpp>
#include <packguard/orchestrator/pipeline.hpp>

namespace packguard::orchestrator {

inline constexpr std::size_t kMaxPacmanCandidatesPerTarget = 8;
inline constexpr std::size_t kMaxCacheDirectoryEntries = 1'000'000;

// --- APT --------------------------------------------------------------------------------

// APT's QuoteString(text, bad).
[[nodiscard]] std::string apt_quote(std::string_view text, std::string_view bad);

// "<name>_<version>_<arch>.deb" as APT stores it in its archive cache.
[[nodiscard]] std::string apt_archive_filename(std::string_view package, std::string_view version,
                                               std::string_view architecture);

struct AptArchiveName {
  std::string package;
  std::string version;  // unquoted ("1:2.0-1")
  std::string architecture;

  friend bool operator==(const AptArchiveName&, const AptArchiveName&) = default;
};

// The inverse of apt_archive_filename(); nullopt for any other file name.
[[nodiscard]] std::optional<AptArchiveName> parse_apt_archive_filename(std::string_view filename);

// --- pacman ------------------------------------------------------------------------------

struct PacmanFileName {
  std::string package;
  std::string version;  // "<pkgver>-<pkgrel>", epoch included, as in .PKGINFO
  std::string architecture;

  friend bool operator==(const PacmanFileName&, const PacmanFileName&) = default;
};

// "<name>-<pkgver>-<pkgrel>-<arch>.pkg.tar[.ext]"; nullopt otherwise
// (signatures and other files included).
[[nodiscard]] std::optional<PacmanFileName> parse_pacman_filename(std::string_view filename);

// A local database entry "<name>-<pkgver>-<pkgrel>": {name, version}.
[[nodiscard]] std::optional<std::pair<std::string, std::string>> parse_pacman_db_entry(
    std::string_view dirname);

// The installed version of `package` according to <dbpath>/local. nullopt
// when it is not installed, the database is absent, or it lists the package
// more than once (unknown: the hook then compares nothing).
[[nodiscard]] Result<std::optional<std::string>> pacman_installed_version(
    const std::filesystem::path& dbpath, std::string_view package);

struct CachedPackage {
  std::filesystem::path path;
  PacmanFileName name;
};

// The package files of `package` in `cache_dirs` (missing directories are
// skipped), newest version first.
[[nodiscard]] Result<std::vector<CachedPackage>> pacman_cached_packages(
    const std::vector<std::filesystem::path>& cache_dirs, std::string_view package);

// The operands of a pacman command line (argv[0] excluded from matching)
// that name package files: not options or option values, not URLs (pacman
// downloads those into its cache), with a .pkg.tar* file name.
[[nodiscard]] std::vector<std::string> pacman_file_operands(const std::vector<std::string>& argv);

// The package files that the process `parent` was asked to install, as
// absolute paths, when its executable is pacman (/proc/<pid>/exe, cmdline
// and cwd). Empty when it is not pacman or /proc cannot be read.
[[nodiscard]] std::vector<std::filesystem::path> parent_pacman_package_files(pid_t parent);

// --- Baselines and upgrade plans --------------------------------------------------------

// Why `path` must not serve as a trusted installed baseline (see the header
// comment), or nullopt when it may.
[[nodiscard]] std::optional<std::string> untrusted_baseline_reason(
    const std::filesystem::path& path);

// One package file the hook analyses.
struct UpgradePlan {
  std::filesystem::path candidate;
  std::optional<UpgradeBaseline> baseline;
  // Why there is no baseline (shown with the result); empty with one.
  std::string baseline_note;
  // The package the candidate must contain (APT records, pacman names).
  std::optional<std::string> expected_package;
  // "<package> <version>" when known, else the file name.
  std::string label;
};

struct AptPlanOptions {
  std::vector<std::filesystem::path> cache_dirs;
  bool use_baseline{true};
};

[[nodiscard]] UpgradePlan plan_apt_target(const HookTarget& target, const HookTransaction& tx,
                                          const AptPlanOptions& options);

struct PacmanPlanOptions {
  std::vector<std::filesystem::path> cache_dirs;
  std::filesystem::path dbpath;
  std::vector<std::filesystem::path> parent_files;  // parent_pacman_package_files()
  bool use_baseline{true};
};

// The files a pacman target stands for. A name that resolves to no file,
// or to more than kMaxPacmanCandidatesPerTarget files, is an error (exit 1):
// the hook cannot verify what pacman is about to install.
[[nodiscard]] Result<std::vector<UpgradePlan>> plan_pacman_target(const HookTarget& target,
                                                                  const PacmanPlanOptions& options);

}  // namespace packguard::orchestrator
