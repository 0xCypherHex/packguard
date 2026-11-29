// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Per-script coverage reported by the static-analysis worker. Every entry of
// PackageManifest::script_entries is reported exactly once; the supervisor
// treats anything other than `Analyzed` as a coverage gap, so a script that
// could not be fully understood (unsupported interpreter, unparsable or
// inconsistent syntax, size or nesting limits) fails the scan closed (exit 2)
// instead of being reported as clean.
//
// Phase 4B: each record names the analyzer responsible for the entry. The
// supervisor accepts ScriptAnalyzer::Perl only for Debian maintainer scripts
// (control.tar members) whose content Worker A classified as a #! script,
// so the coverage gate can only shrink for Perl maintainer scripts the Perl
// analyzer actually judged.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace packguard::analyzers {

enum class CoverageStatus : std::uint8_t {
  Analyzed = 1,      // parsed, verified, modelled and checked against every rule
  Unanalyzable = 2,  // content this build cannot judge; `detail` says why
};

inline constexpr std::size_t kMaxCoverageDetailBytes = 1024;

// The analyzer responsible for a script entry: the Perl analyzer for Debian
// maintainer scripts whose #! line names perl, the shell analyzer for every
// other entry (it also reports the content no analyzer supports: ELF files,
// other interpreters, non-regular members).
enum class ScriptAnalyzer : std::uint8_t {
  Shell = 0,
  Perl = 1,
};

[[nodiscard]] constexpr std::string_view to_string(ScriptAnalyzer analyzer) noexcept {
  return analyzer == ScriptAnalyzer::Perl ? "perl" : "shell";
}

struct ScriptCoverage {
  std::uint32_t entry_index{0};  // index into PackageManifest::entries
  CoverageStatus status{CoverageStatus::Unanalyzable};
  std::string detail;  // empty when analysed
  ScriptAnalyzer analyzer{ScriptAnalyzer::Shell};

  friend bool operator==(const ScriptCoverage&, const ScriptCoverage&) = default;
};

}  // namespace packguard::analyzers
