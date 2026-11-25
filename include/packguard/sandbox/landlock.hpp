// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Landlock filesystem confinement via the raw Linux UAPI (<linux/landlock.h>,
// SYS_landlock_create_ruleset / _add_rule / _restrict_self).
//
// The ruleset handles every filesystem access right the running kernel
// supports, so everything not explicitly granted is denied, including
// execution anywhere. Since ABI 4 all TCP bind/connect is denied as well, and
// since ABI 6 connecting to abstract UNIX sockets and signalling processes
// outside the sandbox are scoped away. Constants newer than the build host's
// headers are defined locally (they are stable kernel ABI).
//
//   Worker A (ingestion):        read/write its workspace, read-only the artifact
//   Worker B (static analysis):  read-only the extracted workspace
#pragma once

#include <cstdint>
#include <span>
#include <string>

#include <packguard/core/result.hpp>

namespace packguard::sandbox {

enum class LandlockAccess : std::uint8_t {
  ReadOnly,   // read files (and list directories)
  ReadWrite,  // ReadOnly + create regular files + write (+ truncate, ABI >= 3)
};

struct LandlockRule {
  int fd{-1};  // directory or regular file the rule applies beneath
  LandlockAccess access{LandlockAccess::ReadOnly};
  bool is_directory{true};
};

struct LandlockOutcome {
  bool enforced{false};
  std::uint32_t abi{0};
  std::string detail;
};

// Highest Landlock ABI supported by the running kernel (0: unavailable).
[[nodiscard]] std::uint32_t landlock_abi_version() noexcept;

// Restricts the calling process. An unsupported or disabled Landlock is an
// outcome (enforced = false), any other failure an error.
[[nodiscard]] Result<LandlockOutcome> apply_landlock(std::span<const LandlockRule> rules);

}  // namespace packguard::sandbox
