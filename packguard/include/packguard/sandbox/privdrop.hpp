// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Irreversible privilege drop for analysis workers.
#pragma once

#include <sys/types.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <packguard/core/result.hpp>

namespace packguard::sandbox {

enum class FallbackPolicy : std::uint8_t {
  Deny,         // target user must exist (default, fail-closed)
  AllowNobody,  // fall back to nobody / nogroup if the target user is missing
};

struct Identity {
  uid_t uid{0};
  gid_t gid{0};
  std::string user;
};

struct PrivDropOutcome {
  bool dropped{false};        // false: process was not privileged
  bool used_fallback{false};  // true: nobody/nogroup was used
  Identity identity;          // identity in effect after the call
};

// Resolves a user name via getpwnam_r. SandboxUserNotFound if absent.
[[nodiscard]] Result<Identity> resolve_user(const std::string& name);

// True if any of the real, effective or saved UIDs is 0.
[[nodiscard]] bool process_is_privileged() noexcept;

// The identity drop_privileges_if_root() would switch to, without changing
// anything: nullopt when the process is not privileged. Applies the same
// fallback and UID/GID-0 refusal rules. The supervisor uses it to prepare
// worker-owned workspaces before forking.
[[nodiscard]] Result<std::optional<Identity>> resolve_worker_identity(
    const std::string& target_user = "_packguard", FallbackPolicy fallback = FallbackPolicy::Deny);

// If any of the real, effective or saved UIDs is 0:
//   1. resolve `target_user` (or nobody/nogroup when the user is missing and
//      `fallback` is AllowNobody; otherwise fail closed);
//   2. refuse identities with UID 0 or GID 0;
//   3. clear ambient capabilities and KEEPCAPS;
//   4. setgroups(0, NULL), setresgid(g, g, g), setresuid(u, u, u);
//   5. verify: getresuid/getresgid all equal the target, no supplementary
//      groups, empty effective/permitted capability sets, getuid() != 0,
//      geteuid() != 0;
//   6. verify that setuid(0) now fails — if it succeeds the process aborts.
// In every case PR_SET_NO_NEW_PRIVS is then set and verified.
//
// Must be called before any thread is created. On error the process
// state is unspecified (it may be partially dropped); callers must exit
// with ExitCode::SecurityAbort and must not continue analysing anything.
[[nodiscard]] Result<PrivDropOutcome> drop_privileges_if_root(
    const std::string& target_user = "_packguard", FallbackPolicy fallback = FallbackPolicy::Deny);

}  // namespace packguard::sandbox
