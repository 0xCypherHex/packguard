// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <linux/landlock.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string>

#include <packguard/core/unique_fd.hpp>
#include <packguard/sandbox/landlock.hpp>

// --- UAPI constants that may post-date the build host's headers -------------
#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)  // ABI 2
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)  // ABI 3
#endif
#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)  // ABI 5
#endif
#ifndef LANDLOCK_ACCESS_NET_BIND_TCP
#define LANDLOCK_ACCESS_NET_BIND_TCP (1ULL << 0)  // ABI 4
#endif
#ifndef LANDLOCK_ACCESS_NET_CONNECT_TCP
#define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)  // ABI 4
#endif
#ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)  // ABI 6
#endif
#ifndef LANDLOCK_SCOPE_SIGNAL
#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)  // ABI 6
#endif

namespace packguard::sandbox {

namespace {

// Layout of struct landlock_ruleset_attr up to ABI 6. The kernel accepts any
// prefix of it, so only the fields the running kernel knows are passed.
struct RulesetAttr {
  std::uint64_t handled_access_fs;
  std::uint64_t handled_access_net;
  std::uint64_t scoped;
};

constexpr std::uint64_t kFsAbi1 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE |
    LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
    LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG |
    LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
    LANDLOCK_ACCESS_FS_MAKE_SYM;

std::uint64_t handled_fs(std::uint32_t abi) noexcept {
  std::uint64_t mask = kFsAbi1;
  if (abi >= 2) {
    mask |= LANDLOCK_ACCESS_FS_REFER;
  }
  if (abi >= 3) {
    mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
  }
  if (abi >= 5) {
    mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
  }
  return mask;
}

std::uint64_t allowed_for(const LandlockRule& rule, std::uint32_t abi) noexcept {
  std::uint64_t mask = LANDLOCK_ACCESS_FS_READ_FILE;
  if (rule.is_directory) {
    mask |= LANDLOCK_ACCESS_FS_READ_DIR;
  }
  if (rule.access == LandlockAccess::ReadWrite) {
    mask |= LANDLOCK_ACCESS_FS_WRITE_FILE;
    if (rule.is_directory) {
      mask |= LANDLOCK_ACCESS_FS_MAKE_REG;
    }
    if (abi >= 3) {
      mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
  }
  return mask & handled_fs(abi);
}

long create_ruleset(const RulesetAttr* attr, std::size_t size, std::uint32_t flags) noexcept {
  return ::syscall(SYS_landlock_create_ruleset, attr, size, flags);
}

}  // namespace

std::uint32_t landlock_abi_version() noexcept {
  const long abi = create_ruleset(nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
  return abi > 0 ? static_cast<std::uint32_t>(abi) : 0U;
}

Result<LandlockOutcome> apply_landlock(std::span<const LandlockRule> rules) {
  const long probed = create_ruleset(nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (probed <= 0) {
    const int err = errno;
    if (err == ENOSYS || err == EOPNOTSUPP) {
      return LandlockOutcome{false, 0,
                             err == ENOSYS ? "the kernel was built without Landlock"
                                           : "Landlock is disabled (add it to the lsm= boot "
                                             "parameter)"};
    }
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "landlock ABI probe", err));
  }
  const auto abi = static_cast<std::uint32_t>(probed);

  RulesetAttr attr{};
  attr.handled_access_fs = handled_fs(abi);
  std::size_t attr_size = sizeof(std::uint64_t);
  if (abi >= 4) {
    attr.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
    attr_size = 2 * sizeof(std::uint64_t);
  }
  if (abi >= 6) {
    attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
    attr_size = 3 * sizeof(std::uint64_t);
  }
  const long ruleset = create_ruleset(&attr, attr_size, 0);
  if (ruleset < 0) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "landlock_create_ruleset", errno));
  }
  UniqueFd ruleset_fd{static_cast<int>(ruleset)};

  for (const LandlockRule& rule : rules) {
    struct landlock_path_beneath_attr beneath {};
    beneath.allowed_access = allowed_for(rule, abi);
    beneath.parent_fd = rule.fd;
    if (::syscall(SYS_landlock_add_rule, ruleset_fd.get(), LANDLOCK_RULE_PATH_BENEATH, &beneath,
                  0U) != 0) {
      return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "landlock_add_rule", errno));
    }
  }
  if (::syscall(SYS_landlock_restrict_self, ruleset_fd.get(), 0U) != 0) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "landlock_restrict_self", errno));
  }
  return LandlockOutcome{true, abi, "Landlock ABI " + std::to_string(abi)};
}

}  // namespace packguard::sandbox
