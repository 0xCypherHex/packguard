// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// In-memory policy model. Produced by policy_loader, consumed by the scorer,
// the orchestrator and (in later phases) the sandbox supervisor.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/sha256.hpp>

namespace packguard::rules {

enum class Profile : std::uint8_t { Permissive, Balanced, Strict };

[[nodiscard]] std::string_view to_string(Profile profile) noexcept;
[[nodiscard]] std::optional<Profile> parse_profile(std::string_view text) noexcept;

template <typename T>
struct Bounds {
  T min;
  T max;
  [[nodiscard]] constexpr bool contains(T value) const noexcept {
    return value >= min && value <= max;
  }
};

inline constexpr std::uint64_t kMiB = 1024ULL * 1024ULL;
inline constexpr std::uint64_t kGiB = 1024ULL * kMiB;

inline constexpr Bounds<std::uint64_t> kMaxExtractedBytesBounds{1 * kMiB, 64 * kGiB};
inline constexpr Bounds<std::uint32_t> kMaxCompressionRatioBounds{1, 10'000};
inline constexpr Bounds<std::uint32_t> kWorkerTimeoutSecBounds{1, 3'600};
inline constexpr Bounds<std::uint32_t> kMaxMemoryMbBounds{64, 65'536};

struct Limits {
  std::uint64_t max_extracted_bytes{2 * kGiB};  // total decompressed bytes per artifact
  std::uint32_t max_compression_ratio{100};     // decompressed:compressed, bomb guard
  std::uint32_t worker_timeout_sec{120};        // wall clock per worker
  std::uint32_t max_memory_mb{1024};            // RLIMIT_AS per worker

  friend bool operator==(const Limits&, const Limits&) = default;
};

inline constexpr std::string_view kDefaultWorkerUser = "_packguard";

struct SandboxSettings {
  std::string worker_user{kDefaultWorkerUser};
  // When the worker user does not exist, permit falling back to nobody/nogroup.
  // Off by default: a missing dedicated user is a fail-closed condition.
  bool allow_nobody_fallback{false};

  friend bool operator==(const SandboxSettings&, const SandboxSettings&) = default;
};

inline constexpr std::size_t kMaxAllowlistEntries = 4096;
inline constexpr std::size_t kMaxReasonLength = 1024;
inline constexpr std::size_t kMaxPackageNameLength = 256;

// A hash-pinned exception. It suppresses a finding only if rule_id AND
// sha256 match exactly (and package_name, when set, matches too).
struct AllowlistEntry {
  std::string rule_id;
  Sha256Digest sha256;
  std::optional<std::string> package_name;
  std::string reason;

  friend bool operator==(const AllowlistEntry&, const AllowlistEntry&) = default;
};

inline constexpr std::string_view kBuiltinPolicySource = "<built-in defaults>";

struct Policy {
  Profile profile{Profile::Balanced};
  Limits limits;
  SandboxSettings sandbox;
  std::vector<AllowlistEntry> allowlist;
  std::string source{kBuiltinPolicySource};  // file path or kBuiltinPolicySource
};

// Debian and Arch package name character sets: [a-z0-9@._+-], not starting
// with '-' or '.', 1..256 characters.
[[nodiscard]] bool is_valid_package_name(std::string_view name) noexcept;

// POSIX-portable user name: [a-z_][a-z0-9_-]{0,31}.
[[nodiscard]] bool is_valid_user_name(std::string_view name) noexcept;

}  // namespace packguard::rules
