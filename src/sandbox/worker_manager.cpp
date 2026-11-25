// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <fcntl.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include <packguard/core/file_io.hpp>
#include <packguard/sandbox/cancellation.hpp>
#include <packguard/sandbox/worker_manager.hpp>

namespace packguard::sandbox {

namespace {

#if defined(PACKGUARD_SANITIZER_BUILD) || defined(PACKGUARD_ASAN_BUILD)
constexpr bool kKeepWorkerStderr = true;  // sanitizer reports must stay visible
#else
constexpr bool kKeepWorkerStderr = false;  // a compromised worker cannot write to the terminal
#endif

constexpr int kHighFdFloor = 64;

std::string role_name(ipc::WorkerRole role) {
  return std::string(ipc::to_string(role));
}

// --- Child side ---------------------------------------------------------------------

void reset_signals() noexcept {
  struct sigaction dfl {};
  dfl.sa_handler = SIG_DFL;
  sigemptyset(&dfl.sa_mask);
  for (int sig = 1; sig < NSIG; ++sig) {
    if (sig == SIGKILL || sig == SIGSTOP) {
      continue;
    }
    static_cast<void>(::sigaction(sig, &dfl, nullptr));  // EINVAL for glibc-reserved signals
  }
  struct sigaction ign {};
  ign.sa_handler = SIG_IGN;
  sigemptyset(&ign.sa_mask);
  // RLIMIT_FSIZE violations become EFBIG errors; a closed IPC peer EPIPE.
  static_cast<void>(::sigaction(SIGXFSZ, &ign, nullptr));
  static_cast<void>(::sigaction(SIGPIPE, &ign, nullptr));
  sigset_t none;
  sigemptyset(&none);
  static_cast<void>(::sigprocmask(SIG_SETMASK, &none, nullptr));
}

bool close_from(int first) noexcept {
  if (::close_range(static_cast<unsigned int>(first), ~0U, 0) == 0) {
    return true;
  }
  struct rlimit rl {};
  if (::getrlimit(RLIMIT_NOFILE, &rl) != 0) {
    return false;
  }
  const rlim_t top = rl.rlim_cur == RLIM_INFINITY ? 65536 : rl.rlim_cur;
  for (rlim_t fd = static_cast<rlim_t>(first); fd < top && fd <= INT_MAX; ++fd) {
    static_cast<void>(::close(static_cast<int>(fd)));
  }
  return true;
}

// Places every source descriptor at its target number (index in `sources`)
// and closes everything else.
bool arrange_descriptors(const std::vector<int>& sources) noexcept {
  std::vector<int> temps;
  temps.reserve(sources.size());
  for (const int src : sources) {
    const int t = ::fcntl(src, F_DUPFD_CLOEXEC, kHighFdFloor);
    if (t < 0) {
      return false;
    }
    temps.push_back(t);
  }
  for (std::size_t target = 0; target < temps.size(); ++target) {
    if (::dup2(temps[target], static_cast<int>(target)) < 0) {  // clears FD_CLOEXEC
      return false;
    }
  }
  return close_from(static_cast<int>(sources.size()));
}

int child_main(const WorkerSpec& spec, WorkerBody& body, int ipc_fd, int devnull_fd, pid_t parent) {
  reset_signals();
  static_cast<void>(::setpgid(0, 0));  // terminal signals reach the supervisor only
  if (::prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL) != 0 || ::getppid() != parent) {
    return kWorkerExitParentGone;
  }

  std::vector<int> sources{devnull_fd, devnull_fd, kKeepWorkerStderr ? STDERR_FILENO : devnull_fd,
                           ipc_fd};
  for (const InheritedFd& in : spec.inherited) {
    sources.push_back(in.fd);
  }
  if (!arrange_descriptors(sources)) {
    return kWorkerExitSandboxFailure;
  }
  std::vector<int> fds;
  for (std::size_t i = 0; i < spec.inherited.size(); ++i) {
    fds.push_back(kWorkerFirstInheritedFd + static_cast<int>(i));
  }

  auto report = apply_worker_sandbox(spec, fds, parent);
  if (!report) {
    ipc::WorkerResponse response;
    response.error = std::move(report).error();
    static_cast<void>(
        ipc::send_frame(kWorkerIpcFd, ipc::FrameType::WorkerResponse, ipc::encode(response)));
    return kWorkerExitSandboxFailure;
  }
  if (auto r = ipc::send_frame(kWorkerIpcFd, ipc::FrameType::SandboxReport, ipc::encode(*report));
      !r) {
    return kWorkerExitProtocol;
  }
  WorkerContext ctx;
  ctx.ipc_fd = kWorkerIpcFd;
  ctx.fds = std::move(fds);
  ctx.report = std::move(*report);
  return body(ctx);
}

[[noreturn]] void run_child(const WorkerSpec& spec, WorkerBody& body, int ipc_fd, int devnull_fd,
                            pid_t parent) noexcept {
  int status = kWorkerExitInternal;
  try {
    status = child_main(spec, body, ipc_fd, devnull_fd, parent);
  } catch (...) {
    status = kWorkerExitInternal;
  }
  // Never return into the supervisor's stack and never run its destructors
  // (they would, for example, delete the workspace).
  ::_exit(status);
}

// --- Parent side --------------------------------------------------------------------

Result<int> thread_count() {
  auto status = read_regular_file("/proc/self/status", 64 * 1024);
  if (!status) {
    return fail(std::move(status).error());
  }
  const auto pos = status->find("\nThreads:");
  if (pos == std::string::npos) {
    return fail(ErrorCode::InternalInvariant, "cannot determine the thread count");
  }
  return std::atoi(status->c_str() + pos + 9);
}

void ensure_sigchld_not_ignored() noexcept {
  struct sigaction current {};
  if (::sigaction(SIGCHLD, nullptr, &current) == 0 && current.sa_handler == SIG_IGN) {
    struct sigaction dfl {};
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    static_cast<void>(::sigaction(SIGCHLD, &dfl, nullptr));
  }
}

void sleep_briefly() noexcept {
  struct timespec ts {};
  ts.tv_nsec = 5'000'000;  // 5 ms
  static_cast<void>(::nanosleep(&ts, nullptr));
}

std::string signal_name(int sig) {
  switch (sig) {
    case SIGSYS:
      return "SIGSYS (blocked system call: seccomp violation)";
    case SIGKILL:
      return "SIGKILL";
    case SIGSEGV:
      return "SIGSEGV (memory fault)";
    case SIGBUS:
      return "SIGBUS (bus error)";
    case SIGABRT:
      return "SIGABRT (aborted)";
    case SIGFPE:
      return "SIGFPE (arithmetic fault)";
    case SIGILL:
      return "SIGILL (illegal instruction)";
    case SIGXCPU:
      return "SIGXCPU (CPU time limit exceeded)";
    case SIGXFSZ:
      return "SIGXFSZ (file size limit exceeded)";
    default:
      return "signal " + std::to_string(sig);
  }
}

}  // namespace

std::string describe_wait_status(int status) {
  if (WIFEXITED(status)) {
    const int code = WEXITSTATUS(status);
    std::string s = "exited with status " + std::to_string(code);
    if (code == kWorkerExitSandboxFailure) {
      s += " (sandbox setup failed)";
    } else if (code == kWorkerExitProtocol) {
      s += " (IPC failure)";
    } else if (code == kWorkerExitInternal) {
      s += " (internal error)";
    } else if (code == kWorkerExitParentGone) {
      s += " (supervisor vanished)";
    }
    return s;
  }
  if (WIFSIGNALED(status)) {
    return "was killed by " + signal_name(WTERMSIG(status));
  }
  return "terminated abnormally (wait status " + std::to_string(status) + ")";
}

Result<WorkerProcess> spawn_worker(const WorkerSpec& spec, WorkerBody body) {
  if (cancellation_requested()) {
    return fail(ErrorCode::SandboxInterrupted, "scan cancelled by signal");
  }
  if (spec.inherited.size() > kMaxInheritedFds) {
    return fail(ErrorCode::InternalInvariant, "too many inherited descriptors");
  }
  if (spec.timeout.count() <= 0) {
    return fail(ErrorCode::InternalInvariant, "worker timeout must be positive");
  }
  // fork() duplicates only the calling thread; the child may run arbitrary
  // code (malloc, locale loading, ...) only if the parent is single-threaded.
  if (auto threads = thread_count(); !threads || *threads != 1) {
    return fail(ErrorCode::InternalInvariant,
                "refusing to fork a worker from a multi-threaded process");
  }
  auto sockets = ipc::make_socket_pair();
  if (!sockets) {
    return fail(std::move(sockets).error());
  }
  UniqueFd devnull{::open("/dev/null", O_RDWR | O_CLOEXEC | O_NOCTTY)};
  if (!devnull) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "open /dev/null", errno));
  }
  ensure_sigchld_not_ignored();
  const pid_t parent = ::getpid();
  const auto deadline = ipc::Clock::now() + spec.timeout;
  const pid_t pid = ::fork();
  if (pid < 0) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "fork", errno));
  }
  if (pid == 0) {
    run_child(spec, body, sockets->child.get(), devnull.get(), parent);
  }
  sockets->child.reset();
  const int flags = ::fcntl(sockets->parent.get(), F_GETFL);
  if (flags < 0 || ::fcntl(sockets->parent.get(), F_SETFL, flags | O_NONBLOCK) != 0) {
    WorkerProcess doomed{pid, std::move(sockets->parent), deadline, spec.timeout, spec.role};
    doomed.kill_and_reap();
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "fcntl(O_NONBLOCK)", errno));
  }
  return WorkerProcess{pid, std::move(sockets->parent), deadline, spec.timeout, spec.role};
}

WorkerProcess::WorkerProcess(pid_t pid, UniqueFd ipc, ipc::Deadline deadline,
                             std::chrono::seconds timeout, ipc::WorkerRole role) noexcept
    : pid_(pid), ipc_(std::move(ipc)), deadline_(deadline), timeout_(timeout), role_(role) {}

WorkerProcess::WorkerProcess(WorkerProcess&& other) noexcept
    : pid_(other.pid_),
      ipc_(std::move(other.ipc_)),
      deadline_(other.deadline_),
      timeout_(other.timeout_),
      role_(other.role_),
      reaped_(other.reaped_),
      status_(other.status_),
      assembler_(std::move(other.assembler_)) {
  other.pid_ = -1;
  other.reaped_ = true;
}

WorkerProcess::~WorkerProcess() {
  kill_and_reap();
}

void WorkerProcess::kill_and_reap() noexcept {
  if (reaped_ || pid_ <= 0) {
    return;
  }
  static_cast<void>(::kill(pid_, SIGKILL));
  int status = 0;
  for (;;) {
    const pid_t r = ::waitpid(pid_, &status, 0);
    if (r == pid_) {
      status_ = status;
      break;
    }
    if (r < 0 && errno != EINTR) {
      break;  // ECHILD: already reaped elsewhere
    }
  }
  reaped_ = true;
}

bool WorkerProcess::reap_until(ipc::Deadline deadline) noexcept {
  if (reaped_) {
    return true;
  }
  for (;;) {
    int status = 0;
    const pid_t r = ::waitpid(pid_, &status, WNOHANG);
    if (r == pid_) {
      status_ = status;
      reaped_ = true;
      return true;
    }
    if (r < 0 && errno != EINTR) {
      status_ = -1;
      reaped_ = true;
      return true;
    }
    if (ipc::Clock::now() >= deadline || cancellation_requested()) {
      return false;
    }
    sleep_briefly();
  }
}

Error WorkerProcess::timeout_error() const {
  return Error{ErrorCode::TimeoutExpired, role_name(role_) + " exceeded its wall-clock budget of " +
                                              std::to_string(timeout_.count()) +
                                              " s and was killed"};
}

Error WorkerProcess::death_error() {
  if (!reap_until(deadline_)) {
    kill_and_reap();
    if (cancellation_requested()) {
      return Error{ErrorCode::SandboxInterrupted, "scan cancelled by signal"};
    }
    return timeout_error();
  }
  if (status_ == -1) {
    return Error{ErrorCode::SandboxWorkerCrashed, role_name(role_) + " vanished (status unknown)"};
  }
  return Error{
      ErrorCode::SandboxWorkerCrashed,
      role_name(role_) + " " + describe_wait_status(status_) + " before completing its reply"};
}

Error WorkerProcess::translate(Error error) {
  switch (error.code) {
    case ErrorCode::TimeoutExpired:
      kill_and_reap();
      return timeout_error();
    case ErrorCode::SandboxInterrupted:
      kill_and_reap();
      return error;
    default:
      break;
  }
  if (error.message == "IPC peer closed the connection") {
    return death_error();
  }
  kill_and_reap();  // protocol violation: the worker is not trusted any further
  error.message = role_name(role_) + ": " + error.message;
  return error;
}

Result<ipc::Frame> WorkerProcess::receive() {
  for (;;) {
    auto packet = ipc::recv_packet(ipc_.get(), deadline_);
    if (!packet) {
      return fail(translate(std::move(packet).error()));
    }
    if (!packet->has_value()) {
      return fail(death_error());
    }
    auto frame = assembler_.feed(**packet);
    if (!frame) {
      return fail(translate(std::move(frame).error()));
    }
    if (frame->has_value()) {
      return std::move(**frame);
    }
  }
}

Result<void> WorkerProcess::send(ipc::FrameType type, std::span<const std::byte> payload) {
  if (auto r = ipc::send_frame(ipc_.get(), type, payload, deadline_); !r) {
    return fail(translate(std::move(r).error()));
  }
  return ok();
}

Result<ipc::SandboxReport> WorkerProcess::await_sandbox_report() {
  auto frame = receive();
  if (!frame) {
    return fail(std::move(frame).error());
  }
  if (frame->type == ipc::FrameType::SandboxReport) {
    auto report = ipc::decode_sandbox_report(frame->payload);
    if (!report) {
      kill_and_reap();
      return fail(std::move(report).error());
    }
    return report;
  }
  if (frame->type == ipc::FrameType::WorkerResponse) {
    auto response = ipc::decode_worker_response(frame->payload);
    kill_and_reap();
    if (response && response->error.has_value()) {
      Error e = std::move(*response->error);
      e.message = role_name(role_) + " could not build its sandbox: " + e.message;
      // Only sandbox-category errors are plausible here.
      if (e.category() != ErrorCategory::Sandbox) {
        e.code = ErrorCode::SandboxSetupFailed;
      }
      return fail(std::move(e));
    }
  }
  kill_and_reap();
  return fail(ErrorCode::InternalProtocol,
              role_name(role_) + ": IPC protocol violation: expected a sandbox report");
}

Result<void> WorkerProcess::finish() {
  auto packet = ipc::recv_packet(ipc_.get(), deadline_);
  if (!packet) {
    return fail(translate(std::move(packet).error()));
  }
  if (packet->has_value()) {
    kill_and_reap();
    return fail(ErrorCode::InternalProtocol,
                role_name(role_) + ": IPC protocol violation: data after the final response");
  }
  if (!reap_until(deadline_)) {
    kill_and_reap();
    if (cancellation_requested()) {
      return fail(ErrorCode::SandboxInterrupted, "scan cancelled by signal");
    }
    return fail(timeout_error());
  }
  if (status_ == -1 || !WIFEXITED(status_) || WEXITSTATUS(status_) != kWorkerExitOk) {
    return fail(ErrorCode::SandboxWorkerCrashed,
                role_name(role_) + " " +
                    (status_ == -1 ? std::string("vanished") : describe_wait_status(status_)) +
                    " after replying");
  }
  return ok();
}

}  // namespace packguard::sandbox
