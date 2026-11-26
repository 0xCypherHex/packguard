// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Helpers for the integration tests, which fork real sandboxed workers.
#pragma once

#include <fcntl.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <filesystem>
#include <functional>
#include <string>

#include <packguard/rules/policy.hpp>
#include <packguard/sandbox/landlock.hpp>
#include <packguard/sandbox/privdrop.hpp>

#include "corpus_builder.hpp"
#include "test_support.hpp"

namespace packguard::test {

// Runs `fn` in a forked child and returns its wait(2) status. The child
// never returns into Catch2.
inline int run_in_child(const std::function<int()>& fn) {
  const pid_t pid = ::fork();
  if (pid < 0) {
    return -1;
  }
  if (pid == 0) {
    int rc = 99;
    try {
      rc = fn();
    } catch (...) {
      rc = 98;
    }
    ::_exit(rc);
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) {
  }
  return status;
}

inline bool exited_with(int status, int code) {
  return WIFEXITED(status) && WEXITSTATUS(status) == code;
}

inline bool killed_by(int status, int sig) {
  return WIFSIGNALED(status) && WTERMSIG(status) == sig;
}

// Sandbox settings that work whether or not the dedicated worker account
// exists on the test host (falls back to nobody when running as root).
inline rules::SandboxSettings test_sandbox_settings() {
  rules::SandboxSettings s;
  s.allow_nobody_fallback = true;
  return s;
}

// Independent probe (deliberately not the production code) of whether this
// host lets an unprivileged process create the namespaces a worker uses. It
// mirrors the worker's sequence exactly: drop root if needed, then
// unshare(CLONE_NEWUSER), setgroups "deny", uid_map/gid_map, then
// unshare(NET|IPC|UTS). The IDs are read *before* unshare: inside a new,
// still unmapped user namespace geteuid() returns the overflow UID (65534),
// and mapping that instead of the real UID is refused with EPERM.
struct UsernsProbe {
  bool supported{false};
  std::string detail;  // the step that failed, for SKIP/INFO messages
};

inline UsernsProbe probe_userns() {
  // Child exit codes: 0 supported, 10+step failed.
  static constexpr const char* kSteps[] = {"drop privileges", "unshare(CLONE_NEWUSER)",
                                           "write setgroups", "write uid_map",
                                           "write gid_map",   "unshare(NET|IPC|UTS)"};
  const int status = run_in_child([] {
    auto drop = sandbox::drop_privileges_if_root("nobody", sandbox::FallbackPolicy::AllowNobody);
    if (!drop) {
      return 10;
    }
    ::prctl(PR_SET_DUMPABLE, 1UL, 0UL, 0UL, 0UL);  // keep /proc/self/*_map writable
    const uid_t uid = ::geteuid();
    const gid_t gid = ::getegid();
    if (::unshare(CLONE_NEWUSER) != 0) {
      return 11;
    }
    const auto put = [](const char* path, const std::string& text) {
      const int fd = ::open(path, O_WRONLY | O_CLOEXEC);
      if (fd < 0) {
        return false;
      }
      const bool written =
          ::write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
      return ::close(fd) == 0 && written;
    };
    if (!put("/proc/self/setgroups", "deny")) {
      return 12;
    }
    if (!put("/proc/self/uid_map", std::to_string(uid) + " " + std::to_string(uid) + " 1\n")) {
      return 13;
    }
    if (!put("/proc/self/gid_map", std::to_string(gid) + " " + std::to_string(gid) + " 1\n")) {
      return 14;
    }
    return ::unshare(CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS) == 0 ? 0 : 15;
  });
  if (exited_with(status, 0)) {
    return {true, "unprivileged user/net/ipc/uts namespaces available"};
  }
  if (WIFEXITED(status) && WEXITSTATUS(status) >= 10 && WEXITSTATUS(status) <= 15) {
    return {false, std::string("probe failed at: ") + kSteps[WEXITSTATUS(status) - 10]};
  }
  return {false, "probe child terminated abnormally (wait status " + std::to_string(status) + ")"};
}

inline bool host_supports_userns() {
  return probe_userns().supported;
}

inline bool host_supports_landlock() {
  return sandbox::landlock_abi_version() > 0;
}

// Writes every standard corpus fixture into `dir` (world-readable, so an
// unprivileged worker could also open them by path).
inline void write_corpus(const std::filesystem::path& dir) {
  for (const auto& f : corpus::standard_corpus()) {
    write_file(dir / f.name, f.bytes, 0644);
  }
}

}  // namespace packguard::test
