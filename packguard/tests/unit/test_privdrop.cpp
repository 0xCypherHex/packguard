// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Privilege-drop tests run in forked children so that the test runner keeps
// its own credentials. Children report through their exit status only; they
// never touch Catch2 state.

#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cstdlib>
#include <functional>

#include <catch2/catch_test_macros.hpp>

#include <packguard/sandbox/privdrop.hpp>

#include "test_support.hpp"

using packguard::ErrorCode;
using packguard::sandbox::drop_privileges_if_root;
using packguard::sandbox::FallbackPolicy;

namespace {

constexpr const char* kMissingUser = "pg_no_such_user_x9";

// Runs `body` in a child process and returns its exit status (or 128+signal).
int run_in_child(const std::function<int()>& body) {
  const pid_t pid = ::fork();
  if (pid < 0) {
    return -1;
  }
  if (pid == 0) {
    int rc = 99;
    try {
      rc = body();
    } catch (...) {
      rc = 98;
    }
    ::_exit(rc);
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) {
  }
  if (WIFEXITED(status)) {
    return WEXITSTATUS(status);
  }
  if (WIFSIGNALED(status)) {
    return 128 + WTERMSIG(status);
  }
  return -2;
}

bool capabilities_empty() {
  __user_cap_header_struct header{};
  header.version = _LINUX_CAPABILITY_VERSION_3;
  std::array<__user_cap_data_struct, _LINUX_CAPABILITY_U32S_3> data{};
  if (::syscall(SYS_capget, &header, data.data()) != 0) {
    return false;
  }
  for (const auto& w : data) {
    if (w.effective != 0 || w.permitted != 0) {
      return false;
    }
  }
  return true;
}

}  // namespace

TEST_CASE("resolve_user", "[privdrop]") {
  const auto root = packguard::sandbox::resolve_user("root");
  REQUIRE(root.has_value());
  CHECK(root->uid == 0);
  const auto missing = packguard::sandbox::resolve_user(kMissingUser);
  REQUIRE_FALSE(missing.has_value());
  CHECK(missing.error().code == ErrorCode::SandboxUserNotFound);
  CHECK_FALSE(packguard::sandbox::resolve_user("").has_value());
}

TEST_CASE("Missing worker user fails closed by default", "[privdrop]") {
  if (!packguard::test::running_as_root()) {
    SKIP("requires root");
  }
  const int rc = run_in_child([] {
    const auto r = drop_privileges_if_root(kMissingUser);
    if (r.has_value()) {
      return 1;
    }
    if (r.error().code != ErrorCode::SandboxUserNotFound) {
      return 2;
    }
    // Nothing was changed: still root, no NO_NEW_PRIVS side effects needed.
    return ::geteuid() == 0 ? 0 : 3;
  });
  CHECK(rc == 0);
}

TEST_CASE("Explicitly permitted fallback drops to nobody irreversibly", "[privdrop]") {
  if (!packguard::test::running_as_root()) {
    SKIP("requires root");
  }
  if (!packguard::sandbox::resolve_user("nobody").has_value()) {
    SKIP("no 'nobody' account on this host");
  }
  const int rc = run_in_child([] {
    const auto r = drop_privileges_if_root(kMissingUser, FallbackPolicy::AllowNobody);
    if (!r.has_value()) {
      return 10;
    }
    if (!r->dropped || !r->used_fallback || r->identity.user != "nobody") {
      return 11;
    }
    if (::getuid() == 0 || ::geteuid() == 0 || ::getuid() != r->identity.uid) {
      return 12;
    }
    if (::getgid() != r->identity.gid || r->identity.gid == 0) {
      return 13;
    }
    if (::getgroups(0, nullptr) != 0) {
      return 14;
    }
    if (::prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL) != 1) {
      return 15;
    }
    if (::setuid(0) == 0 || ::seteuid(0) == 0 || ::setgid(0) == 0) {
      return 16;
    }
    if (!capabilities_empty()) {
      return 17;
    }
    return 0;
  });
  CHECK(rc == 0);
}

TEST_CASE("Refuses to 'drop' to a root identity", "[privdrop]") {
  if (!packguard::test::running_as_root()) {
    SKIP("requires root");
  }
  const int rc = run_in_child([] {
    const auto r = drop_privileges_if_root("root");
    if (r.has_value()) {
      return 1;
    }
    return r.error().code == ErrorCode::SandboxPrivDropFailed ? 0 : 2;
  });
  CHECK(rc == 0);
}

TEST_CASE("Unprivileged processes keep their identity but gain NO_NEW_PRIVS", "[privdrop]") {
  const int rc = run_in_child([] {
    if (::geteuid() == 0) {
      // Become unprivileged first using the primitive itself.
      if (!packguard::sandbox::resolve_user("nobody").has_value()) {
        return 0;  // cannot construct the scenario on this host
      }
      if (!drop_privileges_if_root(kMissingUser, FallbackPolicy::AllowNobody).has_value()) {
        return 20;
      }
    }
    const uid_t before = ::getuid();
    const auto r = drop_privileges_if_root(kMissingUser);  // user missing, but not needed
    if (!r.has_value()) {
      return 21;
    }
    if (r->dropped || r->identity.uid != before || ::getuid() != before) {
      return 22;
    }
    return ::prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL) == 1 ? 0 : 23;
  });
  CHECK(rc == 0);
}
