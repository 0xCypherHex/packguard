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

// Whether this host lets an unprivileged process create user namespaces
// (probed in a throwaway child running as nobody when we are root).
inline bool host_supports_userns() {
  const int status = run_in_child([] {
    auto drop = sandbox::drop_privileges_if_root("nobody", sandbox::FallbackPolicy::AllowNobody);
    if (!drop) {
      return 2;
    }
    ::prctl(PR_SET_DUMPABLE, 1UL, 0UL, 0UL, 0UL);  // /proc/self/uid_map must stay writable
    if (::unshare(CLONE_NEWUSER) != 0) {
      return 1;
    }
    const int fd = ::open("/proc/self/uid_map", O_WRONLY | O_CLOEXEC);
    const std::string map =
        std::to_string(::geteuid()) + " " + std::to_string(::geteuid()) + " 1\n";
    if (fd < 0) {
      return 3;
    }
    const bool ok = ::write(fd, map.data(), map.size()) == static_cast<ssize_t>(map.size());
    ::close(fd);
    return ok && ::unshare(CLONE_NEWNET) == 0 ? 0 : 1;
  });
  return exited_with(status, 0);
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
