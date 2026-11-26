// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Resource limits applied to every worker before it touches untrusted input.
#pragma once

#include <cstdint>

#include <packguard/core/result.hpp>
#include <packguard/rules/policy.hpp>
#include <packguard/sandbox/ipc.hpp>

// AddressSanitizer reserves terabytes of shadow address space, so RLIMIT_AS
// cannot be enforced in sanitizer builds. Production builds always enforce it.
#if defined(__SANITIZE_ADDRESS__)
#define PACKGUARD_ASAN_BUILD 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define PACKGUARD_ASAN_BUILD 1
#endif
#endif

namespace packguard::sandbox {

#if defined(PACKGUARD_ASAN_BUILD)
inline constexpr bool kAddressSanitizerBuild = true;
#else
inline constexpr bool kAddressSanitizerBuild = false;
#endif

struct ResourceLimits {
  std::uint64_t address_space_bytes{0};  // RLIMIT_AS
  std::uint64_t cpu_seconds{0};          // RLIMIT_CPU (soft; hard = soft + 5)
  std::uint64_t file_size_bytes{0};      // RLIMIT_FSIZE (0: the worker may not write files)
  std::uint64_t open_files{0};           // RLIMIT_NOFILE
  // Always applied: RLIMIT_CORE = 0 (no core dumps of hostile data) and
  // RLIMIT_NPROC = 0 (no new processes; fork/clone are also seccomp-blocked).

  friend bool operator==(const ResourceLimits&, const ResourceLimits&) = default;
};

[[nodiscard]] ResourceLimits worker_resource_limits(ipc::WorkerRole role,
                                                    const rules::Limits& limits) noexcept;

struct RlimitOutcome {
  bool address_space_limited{false};
};

// Lowers soft and hard limits (irreversible for an unprivileged process).
[[nodiscard]] Result<RlimitOutcome> apply_resource_limits(const ResourceLimits& limits);

}  // namespace packguard::sandbox
