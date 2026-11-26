// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <fcntl.h>
#include <seccomp.h>
#include <sys/mman.h>
#include <unistd.h>

#include <array>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include <packguard/sandbox/rlimits.hpp>
#include <packguard/sandbox/seccomp.hpp>

namespace packguard::sandbox {

namespace {

enum class Cond : std::uint8_t {
  None,
  NoExecProt,    // arg2 has no PROT_EXEC                 (mmap, mprotect)
  IpcFd,         // arg0 == IPC descriptor                (sendto, recvfrom, sendmsg, recvmsg)
  SelfTgid,      // arg0 == getpid()                      (tgkill)
  StderrOnly,    // arg0 == 2                             (write, static-analysis worker)
  ReadOnlyOpen,  // (arg2 & (O_ACCMODE|O_CREAT|O_TRUNC)) == O_RDONLY   (openat)
};

struct Rule {
  const char* name;
  Cond cond;
};

constexpr std::array<Rule, 31> kCommon{{
    {"read", Cond::None},           {"close", Cond::None},
    {"fstat", Cond::None},          {"newfstatat", Cond::None},
    {"statx", Cond::None},          {"lseek", Cond::None},
    {"pread64", Cond::None},        {"mmap", Cond::NoExecProt},
    {"munmap", Cond::None},         {"mremap", Cond::None},
    {"mprotect", Cond::NoExecProt}, {"brk", Cond::None},
    {"madvise", Cond::None},        {"futex", Cond::None},
    {"exit", Cond::None},           {"exit_group", Cond::None},
    {"rt_sigreturn", Cond::None},   {"rt_sigprocmask", Cond::None},
    {"rt_sigaction", Cond::None},   {"getpid", Cond::None},
    {"gettid", Cond::None},         {"tgkill", Cond::SelfTgid},
    {"clock_gettime", Cond::None},  {"clock_getres", Cond::None},
    {"gettimeofday", Cond::None},   {"getrandom", Cond::None},
    {"sched_yield", Cond::None},    {"restart_syscall", Cond::None},
    {"sendto", Cond::IpcFd},        {"recvfrom", Cond::IpcFd},
    {"sendmsg", Cond::IpcFd},
}};

constexpr std::array<Rule, 1> kCommonTail{{{"recvmsg", Cond::IpcFd}}};

// Worker A: writes blobs into its workspace, walks PKGBUILD directories.
constexpr std::array<Rule, 6> kIngestion{{
    {"write", Cond::None},
    {"pwrite64", Cond::None},
    {"openat", Cond::None},
    {"getdents64", Cond::None},
    {"readlinkat", Cond::None},
    {"fcntl", Cond::None},
}};

// Worker B: read-only access to the workspace.
constexpr std::array<Rule, 3> kAnalysis{{
    {"write", Cond::StderrOnly},
    {"openat", Cond::ReadOnlyOpen},
    {"fcntl", Cond::None},
}};

// Needed only by the ASan/UBSan runtimes: report printing, and UBSan's vptr
// check, which probes memory readability by writing it into a pipe
// (__sanitizer::IsAccessibleMemoryRange). Never part of production builds.
constexpr std::array<Rule, 9> kSanitizerRuntime{{
    {"sigaltstack", Cond::None},
    {"prctl", Cond::None},
    {"prlimit64", Cond::None},
    {"getrlimit", Cond::None},
    {"readlink", Cond::None},
    {"sched_getaffinity", Cond::None},
    {"pipe", Cond::None},
    {"pipe2", Cond::None},
    {"write", Cond::None},
}};

#if defined(PACKGUARD_ASAN_BUILD) || defined(PACKGUARD_SANITIZER_BUILD)
constexpr bool kIncludeSanitizerRuntime = true;
#else
constexpr bool kIncludeSanitizerRuntime = false;
#endif

struct ContextDeleter {
  void operator()(void* ctx) const noexcept { seccomp_release(ctx); }
};
using Context = std::unique_ptr<void, ContextDeleter>;

Error seccomp_error(const std::string& what, int rc) {
  return Error::from_errno(ErrorCode::SandboxSetupFailed, what, rc < 0 ? -rc : rc);
}

Result<void> add_rule(void* ctx, const Rule& rule, const SeccompOptions& options) {
  const int nr = seccomp_syscall_resolve_name(rule.name);
  if (nr == __NR_SCMP_ERROR) {
    return ok();  // not a syscall on this architecture
  }
  std::array<scmp_arg_cmp, 1> arg{};
  unsigned int argc = 1;
  switch (rule.cond) {
    case Cond::None:
      argc = 0;
      break;
    case Cond::NoExecProt:
      arg[0] = scmp_arg_cmp{2, SCMP_CMP_MASKED_EQ, static_cast<scmp_datum_t>(PROT_EXEC), 0};
      break;
    case Cond::IpcFd:
      arg[0] = scmp_arg_cmp{0, SCMP_CMP_EQ, static_cast<scmp_datum_t>(options.ipc_fd), 0};
      break;
    case Cond::SelfTgid:
      arg[0] = scmp_arg_cmp{0, SCMP_CMP_EQ, static_cast<scmp_datum_t>(::getpid()), 0};
      break;
    case Cond::StderrOnly:
      arg[0] = scmp_arg_cmp{0, SCMP_CMP_EQ, static_cast<scmp_datum_t>(STDERR_FILENO), 0};
      break;
    case Cond::ReadOnlyOpen:
      arg[0] = scmp_arg_cmp{2, SCMP_CMP_MASKED_EQ,
                            static_cast<scmp_datum_t>(O_ACCMODE | O_CREAT | O_TRUNC),
                            static_cast<scmp_datum_t>(O_RDONLY)};
      break;
  }
  const int rc =
      seccomp_rule_add_array(ctx, SCMP_ACT_ALLOW, nr, argc, argc == 0 ? nullptr : arg.data());
  if (rc != 0) {
    return fail(seccomp_error(std::string("seccomp_rule_add(") + rule.name + ")", rc));
  }
  return ok();
}

template <std::size_t N>
void append_names(std::vector<std::string>& out, const std::array<Rule, N>& rules) {
  for (const Rule& r : rules) {
    out.emplace_back(r.name);
  }
}

}  // namespace

std::vector<std::string> seccomp_allowlist(SeccompProfile profile) {
  std::vector<std::string> out;
  append_names(out, kCommon);
  append_names(out, kCommonTail);
  if (profile == SeccompProfile::IngestionWorker) {
    append_names(out, kIngestion);
  } else {
    append_names(out, kAnalysis);
  }
  if (kIncludeSanitizerRuntime) {
    append_names(out, kSanitizerRuntime);
  }
  return out;
}

Result<void> install_seccomp_filter(SeccompProfile profile, const SeccompOptions& options) {
  Context ctx{seccomp_init(SCMP_ACT_KILL_PROCESS)};
  if (!ctx) {
    return fail(ErrorCode::SandboxSetupFailed, "seccomp_init failed");
  }
  if (const int rc = seccomp_attr_set(ctx.get(), SCMP_FLTATR_ACT_BADARCH, SCMP_ACT_KILL_PROCESS);
      rc != 0) {
    return fail(seccomp_error("seccomp_attr_set(ACT_BADARCH)", rc));
  }
  if (const int rc = seccomp_attr_set(ctx.get(), SCMP_FLTATR_CTL_NNP, 1); rc != 0) {
    return fail(seccomp_error("seccomp_attr_set(CTL_NNP)", rc));
  }
  const auto add_all = [&](std::span<const Rule> rules) -> Result<void> {
    for (const Rule& r : rules) {
      if (auto res = add_rule(ctx.get(), r, options); !res) {
        return res;
      }
    }
    return ok();
  };
  if (auto r = add_all(kCommon); !r) {
    return r;
  }
  if (auto r = add_all(kCommonTail); !r) {
    return r;
  }
  if (auto r =
          add_all(profile == SeccompProfile::IngestionWorker ? std::span<const Rule>(kIngestion)
                                                             : std::span<const Rule>(kAnalysis));
      !r) {
    return r;
  }
  if (kIncludeSanitizerRuntime) {
    if (auto r = add_all(kSanitizerRuntime); !r) {
      return r;
    }
  }
  if (const int rc = seccomp_load(ctx.get()); rc != 0) {
    return fail(seccomp_error("seccomp_load", rc));
  }
  return ok();
}

}  // namespace packguard::sandbox
