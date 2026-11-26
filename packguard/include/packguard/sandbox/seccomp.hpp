// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Per-role seccomp-BPF syscall allowlists built with libseccomp. The default
// action is SCMP_ACT_KILL_PROCESS, as is the action for foreign
// architectures (e.g. i386 syscalls from an x86-64 worker). Notable
// restrictions on top of the allowlist:
//
//   * no process creation, exec, ptrace, sockets, mounts or namespace changes;
//   * mmap/mprotect may never request PROT_EXEC (no new executable memory);
//   * IPC calls (sendto/recvfrom/sendmsg/recvmsg) only on the IPC descriptor;
//   * tgkill only towards the worker itself (abort());
//   * the static-analysis worker may only open files read-only and may only
//     write(2) to stderr.
//
// Sanitizer builds add the few calls the ASan/UBSan runtimes need to print a
// report (production builds never include them).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include <packguard/core/result.hpp>

namespace packguard::sandbox {

enum class SeccompProfile : std::uint8_t { IngestionWorker, StaticAnalysisWorker };

struct SeccompOptions {
  int ipc_fd{3};
};

// Loads the filter for the calling process. Requires NO_NEW_PRIVS.
[[nodiscard]] Result<void> install_seccomp_filter(SeccompProfile profile,
                                                  const SeccompOptions& options);

// The syscall names a profile allows (documentation and tests).
[[nodiscard]] std::vector<std::string> seccomp_allowlist(SeccompProfile profile);

}  // namespace packguard::sandbox
