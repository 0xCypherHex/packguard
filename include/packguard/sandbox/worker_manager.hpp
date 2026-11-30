// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Worker lifecycle: fork(), in-child sandbox construction, and a parent-side
// supervisor with a hard wall-clock deadline.
//
// Child, in order, before reading any untrusted byte:
//   1. reset signal dispositions and mask, own process group, PDEATHSIG=KILL;
//   2. descriptor layout: 0/1 -> /dev/null, 2 -> write end of a non-blocking
//      stderr pipe (Phase 5A; see worker_stderr.hpp), 3 -> IPC socket,
//      4.. -> inherited descriptors; all others closed;
//   3. drop_privileges_if_root() (verified against the identity the parent
//      prepared the workspace for), NO_NEW_PRIVS;
//   4. user/net/ipc/uts namespaces, then all capabilities dropped;
//   5. rlimits (AS, CPU, FSIZE, NOFILE, CORE=0, NPROC=0);
//   6. Landlock over the inherited descriptors; non-dumpable;
//   7. seccomp allowlist for the role;
//   8. SandboxReport frame to the parent, then the role's body runs.
// Namespaces and Landlock that the host cannot provide fail closed under the
// strict profile and are reported as explicit degradations otherwise.
//
// Parent: every send/receive/wait is bounded by the worker's deadline. On
// expiry the worker is SIGKILLed and reaped (TimeoutExpired). A worker that
// dies, is killed by a signal (e.g. SIGSYS from seccomp) or exits non-zero is
// reported as SandboxWorkerCrashed. Workers are always reaped (no zombies).
//
// Worker stderr (Phase 5A): the parent drains the worker's stderr pipe
// without blocking after every IPC packet and to end of file after reaping.
// Every error a WorkerProcess returns carries the bounded, sanitised capture
// ("[<role> stderr (N bytes): ...]") when the worker wrote anything; the
// backend uses annotate() for the errors it detects itself (protocol
// violations) and for the worker's own error replies. Production builds
// never let a worker write to the supervisor's terminal; sanitizer builds
// additionally forward the raw bytes to the supervisor's stderr so that
// sanitizer reports stay visible.
#pragma once

#include <sys/types.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <packguard/core/result.hpp>
#include <packguard/core/unique_fd.hpp>
#include <packguard/rules/policy.hpp>
#include <packguard/sandbox/ipc.hpp>
#include <packguard/sandbox/landlock.hpp>
#include <packguard/sandbox/privdrop.hpp>
#include <packguard/sandbox/rlimits.hpp>
#include <packguard/sandbox/seccomp.hpp>
#include <packguard/sandbox/worker_stderr.hpp>

namespace packguard::sandbox {

inline constexpr int kWorkerIpcFd = 3;
inline constexpr int kWorkerFirstInheritedFd = 4;
inline constexpr std::size_t kMaxInheritedFds = 8;

// Exit statuses used by worker processes.
inline constexpr int kWorkerExitOk = 0;
inline constexpr int kWorkerExitSandboxFailure = 71;
inline constexpr int kWorkerExitProtocol = 76;
inline constexpr int kWorkerExitInternal = 70;
inline constexpr int kWorkerExitParentGone = 75;

// --- Workspace -----------------------------------------------------------------------

// Private temporary directory for one artifact:
//   <base>/packguard-XXXXXX/        0700, owned by the supervisor
//   <base>/packguard-XXXXXX/ingest/ 0700, owned by the worker identity
// Workers only ever receive a descriptor of ingest/; when the supervisor is
// root no other account can reach it by path. Removal (destructor or
// remove()) is descriptor-relative and never follows symlinks.
class Workspace {
 public:
  [[nodiscard]] static Result<Workspace> create(const std::filesystem::path& base,
                                                const std::optional<Identity>& owner);

  Workspace(Workspace&& other) noexcept;
  Workspace& operator=(Workspace&& other) noexcept;
  Workspace(const Workspace&) = delete;
  Workspace& operator=(const Workspace&) = delete;
  ~Workspace();

  [[nodiscard]] int ingest_fd() const noexcept { return ingest_fd_.get(); }
  [[nodiscard]] const std::filesystem::path& root() const noexcept { return root_; }

  // Removes the whole tree; reports what could not be removed.
  [[nodiscard]] Result<void> remove();

 private:
  Workspace(std::filesystem::path root, UniqueFd base_fd, std::string name, UniqueFd root_fd,
            UniqueFd ingest_fd) noexcept;

  std::filesystem::path root_;
  UniqueFd base_fd_;
  std::string name_;
  UniqueFd root_fd_;
  UniqueFd ingest_fd_;
  bool active_{false};
};

// euid 0: /var/tmp (falling back to /tmp); TMPDIR is ignored. Otherwise
// $TMPDIR when it is an absolute directory, else /tmp.
[[nodiscard]] std::filesystem::path default_workspace_base();

// Removes `name` (relative to `dir_fd`) recursively without following
// symlinks. Exposed for tests.
[[nodiscard]] Result<void> remove_tree_at(int dir_fd, const std::string& name);

// --- Workers ----------------------------------------------------------------------------

struct InheritedFd {
  int fd{-1};
  LandlockAccess access{LandlockAccess::ReadOnly};
  bool is_directory{false};
};

struct WorkerSpec {
  ipc::WorkerRole role{ipc::WorkerRole::Ingestion};
  rules::Profile profile{rules::Profile::Balanced};
  rules::SandboxSettings settings;
  ResourceLimits resources;
  // When the supervisor is privileged: the identity the worker must end up
  // with (it owns the workspace).
  std::optional<Identity> expected_identity;
  // Renumbered to 4, 5, ... in the worker and covered by Landlock rules.
  std::vector<InheritedFd> inherited;
  std::chrono::seconds timeout{120};
  // Ingestion: switch LC_CTYPE to C.UTF-8 so libarchive keeps UTF-8 member
  // names intact.
  bool utf8_locale{false};
};

struct WorkerContext {
  int ipc_fd{kWorkerIpcFd};
  std::vector<int> fds;  // inherited descriptors, in WorkerSpec order
  ipc::SandboxReport report;
};

// Runs in the sandboxed child; its return value is the exit status.
using WorkerBody = std::function<int(WorkerContext&)>;

class WorkerProcess {
 public:
  WorkerProcess(WorkerProcess&& other) noexcept;
  WorkerProcess& operator=(WorkerProcess&&) = delete;
  WorkerProcess(const WorkerProcess&) = delete;
  WorkerProcess& operator=(const WorkerProcess&) = delete;
  ~WorkerProcess();  // SIGKILL + reap if still running

  [[nodiscard]] pid_t pid() const noexcept { return pid_; }

  // First message of every worker. A worker that could not build its sandbox
  // sends its error instead, which is returned here.
  [[nodiscard]] Result<ipc::SandboxReport> await_sandbox_report();
  [[nodiscard]] Result<void> send(ipc::FrameType type, std::span<const std::byte> payload);
  [[nodiscard]] Result<ipc::Frame> receive();
  // Requires end-of-stream followed by exit status 0, within the deadline.
  [[nodiscard]] Result<void> finish();

  void kill_and_reap() noexcept;
  [[nodiscard]] std::chrono::seconds timeout() const noexcept { return timeout_; }

  // Phase 5A: drains the worker's stderr (to end of file once the worker has
  // been reaped) and appends the sanitised capture to `error`'s message when
  // the worker wrote anything. For errors the caller detected itself or
  // received in the worker's error reply; errors returned by this class are
  // already annotated.
  [[nodiscard]] Error annotate(Error error);
  // What has been captured so far (drained without blocking first).
  [[nodiscard]] const StderrCapture& stderr_capture();

 private:
  friend Result<WorkerProcess> spawn_worker(const WorkerSpec& spec, WorkerBody body);
  WorkerProcess(pid_t pid, UniqueFd ipc, UniqueFd stderr_pipe, ipc::Deadline deadline,
                std::chrono::seconds timeout, ipc::WorkerRole role) noexcept;

  [[nodiscard]] Error translate(Error error);
  [[nodiscard]] Error death_error();
  [[nodiscard]] Error timeout_error() const;
  [[nodiscard]] bool reap_until(ipc::Deadline deadline) noexcept;
  void drain_stderr() noexcept;

  pid_t pid_{-1};
  UniqueFd ipc_;
  UniqueFd stderr_;  // read end of the worker's stderr pipe (non-blocking)
  ipc::Deadline deadline_;
  std::chrono::seconds timeout_;
  ipc::WorkerRole role_;
  bool reaped_{false};
  int status_{0};
  ipc::FrameAssembler assembler_;
  StderrCapture stderr_capture_;
};

[[nodiscard]] Result<WorkerProcess> spawn_worker(const WorkerSpec& spec, WorkerBody body);

// Builds the sandbox in the calling (already forked) worker process and
// returns what was applied. Exposed for tests; spawn_worker calls it.
// `supervisor` is the parent's PID: the parent-death signal is re-armed after
// the credential changes (which clear it) and verified against it.
[[nodiscard]] Result<ipc::SandboxReport> apply_worker_sandbox(const WorkerSpec& spec,
                                                              std::span<const int> inherited_fds,
                                                              pid_t supervisor);

// Decision for an isolation feature the host cannot provide.
enum class DegradationDecision : std::uint8_t { FailClosed, ProceedWithWarning };
[[nodiscard]] DegradationDecision decide_degradation(rules::Profile profile) noexcept;

// Describes a wait(2) status ("exited with status 3", "killed by SIGSYS ...").
[[nodiscard]] std::string describe_wait_status(int status);

}  // namespace packguard::sandbox
