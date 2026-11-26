// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Per-script coverage reported by the static-analysis worker. Every entry of
// PackageManifest::script_entries is reported exactly once; the supervisor
// treats anything other than `Analyzed` as a coverage gap, so a script that
// could not be fully understood (unsupported interpreter, unparsable or
// inconsistent syntax, size or nesting limits) fails the scan closed (exit 2)
// instead of being reported as clean.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace packguard::analyzers {

enum class CoverageStatus : std::uint8_t {
  Analyzed = 1,      // parsed, verified, modelled and checked against every rule
  Unanalyzable = 2,  // content this build cannot judge; `detail` says why
};

inline constexpr std::size_t kMaxCoverageDetailBytes = 1024;

struct ScriptCoverage {
  std::uint32_t entry_index{0};  // index into PackageManifest::entries
  CoverageStatus status{CoverageStatus::Unanalyzable};
  std::string detail;  // empty when analysed

  friend bool operator==(const ScriptCoverage&, const ScriptCoverage&) = default;
};

}  // namespace packguard::analyzers
