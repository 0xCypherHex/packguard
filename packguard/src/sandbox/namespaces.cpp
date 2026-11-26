// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <string>

#include <packguard/core/file_io.hpp>
#include <packguard/core/unique_fd.hpp>
#include <packguard/sandbox/namespaces.hpp>

namespace packguard::sandbox {

namespace {

constexpr std::string_view kWorkerHostname = "packguard-worker";

// Writes `content` to a /proc file. Returns 0 or errno.
int write_proc(const char* path, std::string_view content) noexcept {
  UniqueFd fd{::open(path, O_WRONLY | O_CLOEXEC)};
  if (!fd) {
    return errno;
  }
  while (!content.empty()) {
    const ssize_t n = ::write(fd.get(), content.data(), content.size());
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return errno;
    }
    content.remove_prefix(static_cast<std::size_t>(n));
  }
  return fd.close();
}

std::string read_sysctl(const char* path) {
  auto text = read_regular_file(path, 64);
  if (!text) {
    return {};
  }
  std::string v = *text;
  while (!v.empty() && (v.back() == '\n' || v.back() == ' ')) {
    v.pop_back();
  }
  return v;
}

// errno values that mean "unprivileged user namespaces are not available
// here" rather than a bug.
bool is_unavailable_errno(int err) noexcept {
  return err == EPERM || err == EACCES || err == ENOSPC || err == EUSERS || err == EINVAL ||
         err == ENOSYS;
}

std::string unavailable(std::string_view step, int err) {
  std::string msg = std::string(step) + " failed: " + std::strerror(err);
  if (const std::string why = describe_userns_restrictions(); !why.empty()) {
    msg += " (" + why + ")";
  }
  return msg;
}

}  // namespace

std::string describe_userns_restrictions() {
  std::string out;
  const auto add = [&](const std::string& s) {
    if (!out.empty()) {
      out += "; ";
    }
    out += s;
  };
  if (read_sysctl("/proc/sys/kernel/unprivileged_userns_clone") == "0") {
    add("kernel.unprivileged_userns_clone=0");
  }
  if (read_sysctl("/proc/sys/user/max_user_namespaces") == "0") {
    add("user.max_user_namespaces=0");
  }
  if (read_sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") == "1") {
    add("kernel.apparmor_restrict_unprivileged_userns=1");
  }
  return out;
}

Result<NamespaceOutcome> enter_isolated_namespaces() {
  const uid_t uid = ::geteuid();
  const gid_t gid = ::getegid();

  // After a UID change the kernel marks the process non-dumpable, which
  // makes /proc/self/{uid_map,gid_map,setgroups} root-owned. Re-enable it
  // for the few writes below; the caller clears it again before parsing.
  if (::prctl(PR_SET_DUMPABLE, 1UL, 0UL, 0UL, 0UL) != 0) {
    return fail(
        Error::from_errno(ErrorCode::SandboxSetupFailed, "prctl(PR_SET_DUMPABLE, 1)", errno));
  }

  if (::unshare(CLONE_NEWUSER) != 0) {
    const int err = errno;
    if (is_unavailable_errno(err)) {
      return NamespaceOutcome{false, unavailable("unshare(CLONE_NEWUSER)", err)};
    }
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "unshare(CLONE_NEWUSER)", err));
  }

  if (const int err = write_proc("/proc/self/setgroups", "deny"); err != 0 && err != ENOENT) {
    if (err == EPERM || err == EACCES) {
      return NamespaceOutcome{false, unavailable("writing /proc/self/setgroups", err)};
    }
    return fail(
        Error::from_errno(ErrorCode::SandboxSetupFailed, "write /proc/self/setgroups", err));
  }
  const std::string uid_map = std::to_string(uid) + " " + std::to_string(uid) + " 1\n";
  const std::string gid_map = std::to_string(gid) + " " + std::to_string(gid) + " 1\n";
  for (const auto& [path, map] :
       {std::pair{"/proc/self/uid_map", &uid_map}, std::pair{"/proc/self/gid_map", &gid_map}}) {
    if (const int err = write_proc(path, *map); err != 0) {
      if (err == EPERM || err == EACCES) {
        return NamespaceOutcome{false, unavailable(std::string("writing ") + path, err)};
      }
      return fail(
          Error::from_errno(ErrorCode::SandboxSetupFailed, std::string("write ") + path, err));
    }
  }

  if (::unshare(CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS) != 0) {
    const int err = errno;
    if (is_unavailable_errno(err)) {
      return NamespaceOutcome{false,
                              unavailable("unshare(CLONE_NEWNET|CLONE_NEWIPC|CLONE_NEWUTS)", err)};
    }
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed,
                                  "unshare(CLONE_NEWNET|CLONE_NEWIPC|CLONE_NEWUTS)", err));
  }
  // Cosmetic: makes the worker's UTS namespace recognisable; failure is harmless.
  if (::sethostname(kWorkerHostname.data(), kWorkerHostname.size()) != 0) {
    errno = 0;
  }
  return NamespaceOutcome{true, "user, network, IPC and UTS namespaces"};
}

Result<void> drop_all_capabilities() {
  if (::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0UL, 0UL, 0UL) != 0 && errno != EINVAL) {
    return fail(
        Error::from_errno(ErrorCode::SandboxSetupFailed, "prctl(PR_CAP_AMBIENT_CLEAR_ALL)", errno));
  }
  // The bounding set can only be reduced with CAP_SETPCAP, which the worker
  // holds inside its user namespace. Without one (degraded mode) the
  // bounding set is irrelevant anyway: NO_NEW_PRIVS is set and execve is
  // blocked by seccomp.
  for (unsigned long cap = 0; cap < 64; ++cap) {
    if (::prctl(PR_CAPBSET_DROP, cap, 0UL, 0UL, 0UL) != 0) {
      if (errno == EINVAL) {
        break;  // past CAP_LAST_CAP
      }
      if (errno == EPERM) {
        break;  // no CAP_SETPCAP: nothing to drop
      }
      return fail(
          Error::from_errno(ErrorCode::SandboxSetupFailed, "prctl(PR_CAPBSET_DROP)", errno));
    }
  }
  __user_cap_header_struct header{};
  header.version = _LINUX_CAPABILITY_VERSION_3;
  header.pid = 0;
  std::array<__user_cap_data_struct, _LINUX_CAPABILITY_U32S_3> data{};
  if (::syscall(SYS_capset, &header, data.data()) != 0) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "capset", errno));
  }
  data = {};
  if (::syscall(SYS_capget, &header, data.data()) != 0) {
    return fail(Error::from_errno(ErrorCode::SandboxVerificationFailed, "capget", errno));
  }
  for (const auto& word : data) {
    if (word.effective != 0 || word.permitted != 0 || word.inheritable != 0) {
      return fail(ErrorCode::SandboxVerificationFailed, "capabilities remain after capset");
    }
  }
  return ok();
}

}  // namespace packguard::sandbox
