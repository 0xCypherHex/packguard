// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <grp.h>
#include <linux/capability.h>
#include <pwd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <vector>

#include <packguard/sandbox/privdrop.hpp>

namespace packguard::sandbox {

namespace {

constexpr std::size_t kMaxLookupBuffer = std::size_t{1024} * 1024U;
constexpr std::string_view kNobodyUser = "nobody";

std::size_t initial_buffer_size(int sysconf_name) noexcept {
  const long hint = ::sysconf(sysconf_name);
  return hint > 0 ? static_cast<std::size_t>(hint) : 16384U;
}

bool is_not_found_errno(int rc) noexcept {
  // POSIX allows these for "no such entry" in addition to rc == 0 && !result.
  return rc == ENOENT || rc == ESRCH || rc == EBADF || rc == EPERM;
}

Result<std::optional<gid_t>> resolve_group(const std::string& name) {
  std::size_t size = initial_buffer_size(_SC_GETGR_R_SIZE_MAX);
  for (;;) {
    std::vector<char> buf(size);
    struct group grp {};
    struct group* result = nullptr;
    const int rc = ::getgrnam_r(name.c_str(), &grp, buf.data(), buf.size(), &result);
    if (rc == ERANGE && size < kMaxLookupBuffer) {
      size *= 2;
      continue;
    }
    if (result == nullptr && (rc == 0 || is_not_found_errno(rc))) {
      return std::optional<gid_t>{};
    }
    if (rc != 0) {
      return fail(
          Error::from_errno(ErrorCode::SandboxPrivDropFailed, "getgrnam_r(" + name + ")", rc));
    }
    return std::optional<gid_t>{grp.gr_gid};
  }
}

Result<Identity> resolve_fallback_identity() {
  auto nobody = resolve_user(std::string(kNobodyUser));
  if (!nobody) {
    return fail(std::move(nobody).error());
  }
  Identity id = std::move(*nobody);
  // Debian names the group "nogroup", Arch names it "nobody".
  for (const char* group_name : {"nogroup", "nobody"}) {
    auto gid = resolve_group(group_name);
    if (!gid) {
      return fail(std::move(gid).error());
    }
    if (const std::optional<gid_t>& found = *gid; found.has_value()) {
      id.gid = *found;
      break;
    }
  }
  return id;
}

Result<void> clear_ambient_and_keepcaps() {
  if (::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0UL, 0UL, 0UL) != 0 && errno != EINVAL) {
    return fail(Error::from_errno(ErrorCode::SandboxPrivDropFailed,
                                  "prctl(PR_CAP_AMBIENT_CLEAR_ALL)", errno));
  }
  if (::prctl(PR_SET_KEEPCAPS, 0UL, 0UL, 0UL, 0UL) != 0) {
    return fail(
        Error::from_errno(ErrorCode::SandboxPrivDropFailed, "prctl(PR_SET_KEEPCAPS, 0)", errno));
  }
  return ok();
}

Result<void> verify_identity(const Identity& id) {
  uid_t ruid = 0;
  uid_t euid = 0;
  uid_t suid = 0;
  gid_t rgid = 0;
  gid_t egid = 0;
  gid_t sgid = 0;
  if (::getresuid(&ruid, &euid, &suid) != 0 || ::getresgid(&rgid, &egid, &sgid) != 0) {
    return fail(
        Error::from_errno(ErrorCode::SandboxVerificationFailed, "getresuid/getresgid", errno));
  }
  if (ruid != id.uid || euid != id.uid || suid != id.uid) {
    return fail(ErrorCode::SandboxVerificationFailed,
                "UIDs do not match the target after setresuid");
  }
  if (rgid != id.gid || egid != id.gid || sgid != id.gid) {
    return fail(ErrorCode::SandboxVerificationFailed,
                "GIDs do not match the target after setresgid");
  }
  if (::getuid() == 0 || ::geteuid() == 0) {
    return fail(ErrorCode::SandboxVerificationFailed, "process still runs with UID 0");
  }
  const int ngroups = ::getgroups(0, nullptr);
  if (ngroups != 0) {
    return fail(ErrorCode::SandboxVerificationFailed,
                "supplementary groups remain after setgroups(0, NULL)");
  }
  return ok();
}

Result<void> verify_no_capabilities() {
  __user_cap_header_struct header{};
  header.version = _LINUX_CAPABILITY_VERSION_3;
  header.pid = 0;
  std::array<__user_cap_data_struct, _LINUX_CAPABILITY_U32S_3> data{};
  if (::syscall(SYS_capget, &header, data.data()) != 0) {
    return fail(Error::from_errno(ErrorCode::SandboxVerificationFailed, "capget", errno));
  }
  for (const auto& word : data) {
    if (word.effective != 0 || word.permitted != 0) {
      return fail(ErrorCode::SandboxVerificationFailed,
                  "effective or permitted capabilities remain after dropping privileges");
    }
  }
  return ok();
}

[[noreturn]] void abort_regained_root() noexcept {
  static constexpr char kMsg[] =
      "packguard: FATAL: privileges could be regained after dropping them; aborting\n";
  // Best effort: the process aborts regardless of whether the write succeeds.
  [[maybe_unused]] const ssize_t written = ::write(STDERR_FILENO, kMsg, sizeof(kMsg) - 1);
  std::abort();
}

Result<void> set_no_new_privs() {
  if (::prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0) {
    return fail(
        Error::from_errno(ErrorCode::SandboxPrivDropFailed, "prctl(PR_SET_NO_NEW_PRIVS)", errno));
  }
  if (::prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL) != 1) {
    return fail(ErrorCode::SandboxVerificationFailed, "PR_SET_NO_NEW_PRIVS did not take effect");
  }
  return ok();
}

}  // namespace

bool process_is_privileged() noexcept {
  uid_t ruid = 0;
  uid_t euid = 0;
  uid_t suid = 0;
  if (::getresuid(&ruid, &euid, &suid) != 0) {
    return true;  // cannot tell: assume privileged so that the drop is attempted
  }
  return ruid == 0 || euid == 0 || suid == 0;
}

Result<std::optional<Identity>> resolve_worker_identity(const std::string& target_user,
                                                        FallbackPolicy fallback) {
  if (!process_is_privileged()) {
    return std::optional<Identity>{};
  }
  auto identity = resolve_user(target_user);
  if (!identity) {
    if (identity.error().code != ErrorCode::SandboxUserNotFound ||
        fallback != FallbackPolicy::AllowNobody) {
      return fail(std::move(identity).error());
    }
    identity = resolve_fallback_identity();
    if (!identity) {
      return fail(std::move(identity).error());
    }
  }
  if (identity->uid == 0 || identity->gid == 0) {
    return fail(ErrorCode::SandboxPrivDropFailed,
                "refusing to run workers as '" + identity->user + "': UID or GID is 0");
  }
  return std::optional<Identity>{std::move(*identity)};
}

Result<Identity> resolve_user(const std::string& name) {
  if (name.empty() || name.find('\0') != std::string::npos) {
    return fail(ErrorCode::SandboxUserNotFound, "invalid user name");
  }
  std::size_t size = initial_buffer_size(_SC_GETPW_R_SIZE_MAX);
  for (;;) {
    std::vector<char> buf(size);
    struct passwd pwd {};
    struct passwd* result = nullptr;
    const int rc = ::getpwnam_r(name.c_str(), &pwd, buf.data(), buf.size(), &result);
    if (rc == ERANGE && size < kMaxLookupBuffer) {
      size *= 2;
      continue;
    }
    if (result == nullptr && (rc == 0 || is_not_found_errno(rc))) {
      return fail(ErrorCode::SandboxUserNotFound, "user '" + name + "' does not exist");
    }
    if (rc != 0) {
      return fail(
          Error::from_errno(ErrorCode::SandboxPrivDropFailed, "getpwnam_r(" + name + ")", rc));
    }
    return Identity{pwd.pw_uid, pwd.pw_gid, name};
  }
}

Result<PrivDropOutcome> drop_privileges_if_root(const std::string& target_user,
                                                FallbackPolicy fallback) {
  PrivDropOutcome outcome;

  if (process_is_privileged()) {
    auto identity = resolve_user(target_user);
    if (!identity) {
      if (identity.error().code != ErrorCode::SandboxUserNotFound ||
          fallback != FallbackPolicy::AllowNobody) {
        return fail(std::move(identity).error());
      }
      identity = resolve_fallback_identity();
      if (!identity) {
        return fail(std::move(identity).error());
      }
      outcome.used_fallback = true;
    }
    if (identity->uid == 0 || identity->gid == 0) {
      return fail(ErrorCode::SandboxPrivDropFailed,
                  "refusing to drop privileges to '" + identity->user + "': UID or GID is 0");
    }

    if (auto r = clear_ambient_and_keepcaps(); !r) {
      return fail(std::move(r).error());
    }
    if (::setgroups(0, nullptr) != 0) {
      return fail(Error::from_errno(ErrorCode::SandboxPrivDropFailed, "setgroups(0, NULL)", errno));
    }
    if (::setresgid(identity->gid, identity->gid, identity->gid) != 0) {
      return fail(Error::from_errno(ErrorCode::SandboxPrivDropFailed, "setresgid", errno));
    }
    if (::setresuid(identity->uid, identity->uid, identity->uid) != 0) {
      return fail(Error::from_errno(ErrorCode::SandboxPrivDropFailed, "setresuid", errno));
    }
    if (auto r = verify_identity(*identity); !r) {
      return fail(std::move(r).error());
    }
    // The drop must be irreversible. If root can be regained, nothing the
    // caller does afterwards is safe: terminate immediately.
    if (::setuid(0) == 0 || ::seteuid(0) == 0 || ::setgid(0) == 0) {
      abort_regained_root();
    }
    if (auto r = verify_no_capabilities(); !r) {
      return fail(std::move(r).error());
    }
    outcome.dropped = true;
    outcome.identity = std::move(*identity);
  } else {
    outcome.identity = Identity{::getuid(), ::getgid(), std::string{}};
  }

  if (auto r = set_no_new_privs(); !r) {
    return fail(std::move(r).error());
  }
  return outcome;
}

}  // namespace packguard::sandbox
