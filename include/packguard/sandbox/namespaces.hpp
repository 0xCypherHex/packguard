// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Unprivileged namespace isolation for workers: a new user namespace (with
// uid_map/gid_map mapping the worker's own IDs and setgroups "deny") that
// owns new network, IPC and UTS namespaces. The network namespace has only a
// loopback interface that is down, so a compromised worker cannot reach any
// network; the IPC namespace hides host SysV IPC and POSIX message queues;
// abstract UNIX sockets are per network namespace and therefore unreachable.
//
// Hosts may restrict unprivileged user namespaces (Debian's
// kernel.unprivileged_userns_clone=0, user.max_user_namespaces=0, Ubuntu's
// kernel.apparmor_restrict_unprivileged_userns=1). That is reported as an
// outcome, not an error: the caller fails closed under the strict profile and
// emits an explicit degradation warning otherwise.
#pragma once

#include <string>

#include <packguard/core/result.hpp>

namespace packguard::sandbox {

struct NamespaceOutcome {
  bool isolated{false};
  std::string detail;  // what was entered, or why isolation is unavailable
};

// Must run single-threaded, after the privilege drop and before Landlock.
// Errors indicate unexpected failures (the worker must abort).
[[nodiscard]] Result<NamespaceOutcome> enter_isolated_namespaces();

// Human-readable summary of sysctls that restrict unprivileged user
// namespaces on this host ("" when none is set).
[[nodiscard]] std::string describe_userns_restrictions();

// Clears the ambient, bounding (when permitted), inheritable, permitted and
// effective capability sets and verifies the result. Inside the new user
// namespace the worker holds a full capability set until this runs.
[[nodiscard]] Result<void> drop_all_capabilities();

}  // namespace packguard::sandbox
