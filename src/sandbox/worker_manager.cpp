// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <fcntl.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <climits>
#include <cstring>
#include <exception>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <packguard/core/file_io.hpp>
#include <packguard/sandbox/cancellation.hpp>
#include <packguard/sandbox/worker_manager.hpp>

namespace packguard::sandbox {

namespace {

// Worker stderr always goes to a non-blocking pipe that the supervisor
// drains (Phase 5A). Sanitizer builds also forward the raw bytes to the
// supervisor's stderr so that sanitizer reports stay visible; production
// builds never let a (possibly compromised) worker write to the terminal.
#if defined(PACKGUARD_SANITIZER_BUILD) || defined(PACKGUARD_ASAN_BUILD)
constexpr int kForwardWorkerStderrFd = STDERR_FILENO;
#else
constexpr int kForwardWorkerStderrFd = -1;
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

int child_main(const WorkerSpec& spec, WorkerBody& body, int ipc_fd, int devnull_fd, int stderr_fd,
               pid_t parent) {
  reset_signals();
  static_cast<void>(::setpgid(0, 0));  // terminal signals reach the supervisor only
  if (::prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL) != 0 || ::getppid() != parent) {
    return kWorkerExitParentGone;
  }

  std::vector<int> sources{devnull_fd, devnull_fd, stderr_fd, ipc_fd};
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

// Last words of a worker that hit an unexpected exception: one bounded line
// on its stderr pipe (non-blocking, so this can never hang), which the
// supervisor captures. write(2) on fd 2 is in every role's seccomp allowlist.
void report_fatal(std::string_view what) noexcept {
  std::array<char, 512> line{};
  constexpr std::string_view kPrefix = "packguard worker: fatal: ";
  std::size_t n = 0;
  for (const char c : kPrefix) {
    line[n++] = c;
  }
  for (const char c : what) {
    if (n + 1 >= line.size()) {
      break;
    }
    line[n++] = c;
  }
  line[n++] = '\n';
  // Best effort: a full or closed pipe loses the line (the worker never blocks).
  if (::write(STDERR_FILENO, line.data(), n) < 0) {
    return;
  }
}

[[noreturn]] void run_child(const WorkerSpec& spec, WorkerBody& body, int ipc_fd, int devnull_fd,
                            int stderr_fd, pid_t parent) noexcept {
  int status = kWorkerExitInternal;
  try {
    status = child_main(spec, body, ipc_fd, devnull_fd, stderr_fd, parent);
  } catch (const std::bad_alloc&) {
    report_fatal("out of memory");
    status = kWorkerExitInternal;
  } catch (const std::exception& e) {
    report_fatal(e.what());
    status = kWorkerExitInternal;
  } catch (...) {
    report_fatal("unknown exception");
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
  // Phase 5A: worker stderr. Both ends are non-blocking: the worker drops
  // what does not fit instead of blocking, the supervisor never waits on it.
  std::array<int, 2> err_pipe{-1, -1};
  if (::pipe2(err_pipe.data(), O_CLOEXEC | O_NONBLOCK) != 0) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "pipe2 (worker stderr)", errno));
  }
  UniqueFd err_read{err_pipe[0]};
  UniqueFd err_write{err_pipe[1]};
  ensure_sigchld_not_ignored();
  const pid_t parent = ::getpid();
  const auto deadline = ipc::Clock::now() + spec.timeout;
  const pid_t pid = ::fork();
  if (pid < 0) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "fork", errno));
  }
  if (pid == 0) {
    run_child(spec, body, sockets->child.get(), devnull.get(), err_write.get(), parent);
  }
  sockets->child.reset();
  err_write.reset();  // the worker holds the only write end: EOF once it is gone
  const int flags = ::fcntl(sockets->parent.get(), F_GETFL);
  if (flags < 0 || ::fcntl(sockets->parent.get(), F_SETFL, flags | O_NONBLOCK) != 0) {
    const int err = errno;
    WorkerProcess doomed{
        pid, std::move(sockets->parent), std::move(err_read), deadline, spec.timeout, spec.role};
    doomed.kill_and_reap();
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "fcntl(O_NONBLOCK)", err));
  }
  return WorkerProcess{
      pid, std::move(sockets->parent), std::move(err_read), deadline, spec.timeout, spec.role};
}

WorkerProcess::WorkerProcess(pid_t pid, UniqueFd ipc, UniqueFd stderr_pipe, ipc::Deadline deadline,
                             std::chrono::seconds timeout, ipc::WorkerRole role) noexcept
    : pid_(pid),
      ipc_(std::move(ipc)),
      stderr_(std::move(stderr_pipe)),
      deadline_(deadline),
      timeout_(timeout),
      role_(role) {}

WorkerProcess::WorkerProcess(WorkerProcess&& other) noexcept
    : pid_(other.pid_),
      ipc_(std::move(other.ipc_)),
      stderr_(std::move(other.stderr_)),
      deadline_(other.deadline_),
      timeout_(other.timeout_),
      role_(other.role_),
      reaped_(other.reaped_),
      status_(other.status_),
      assembler_(std::move(other.assembler_)),
      stderr_capture_(std::move(other.stderr_capture_)) {
  other.pid_ = -1;
  other.reaped_ = true;
}

WorkerProcess::~WorkerProcess() {
  kill_and_reap();
  if constexpr (kForwardWorkerStderrFd >= 0) {
    drain_stderr();  // sanitizer builds: never lose a worker's report
  }
}

void WorkerProcess::drain_stderr() noexcept {
  if (!stderr_) {
    return;
  }
  // A reaped worker has closed its write end: read to end of file. The
  // remaining bytes are bounded by the pipe capacity, and the budget bounds
  // the loop even if that capacity was raised.
  const DrainResult r = drain_stderr_fd(stderr_.get(), stderr_capture_, kWorkerStderrDrainBudget,
                                        kForwardWorkerStderrFd);
  if (r == DrainResult::EndOfFile || r == DrainResult::Error) {
    stderr_.reset();
  }
}

Error WorkerProcess::annotate(Error error) {
  drain_stderr();
  if (!stderr_capture_.empty()) {
    error.message += " [" + describe_worker_stderr(role_name(role_), stderr_capture_) + "]";
  }
  return error;
}

const StderrCapture& WorkerProcess::stderr_capture() {
  drain_stderr();
  return stderr_capture_;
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
      return annotate(Error{ErrorCode::SandboxInterrupted, "scan cancelled by signal"});
    }
    return annotate(timeout_error());
  }
  if (status_ == -1) {
    return annotate(
        Error{ErrorCode::SandboxWorkerCrashed, role_name(role_) + " vanished (status unknown)"});
  }
  return annotate(Error{
      ErrorCode::SandboxWorkerCrashed,
      role_name(role_) + " " + describe_wait_status(status_) + " before completing its reply"});
}

Error WorkerProcess::translate(Error error) {
  switch (error.code) {
    case ErrorCode::TimeoutExpired:
      kill_and_reap();
      return annotate(timeout_error());
    case ErrorCode::SandboxInterrupted:
      kill_and_reap();
      return annotate(std::move(error));
    default:
      break;
  }
  if (error.message == "IPC peer closed the connection") {
    return death_error();
  }
  kill_and_reap();  // protocol violation: the worker is not trusted any further
  error.message = role_name(role_) + ": " + error.message;
  return annotate(std::move(error));
}

Result<ipc::Frame> WorkerProcess::receive() {
  for (;;) {
    auto packet = ipc::recv_packet(ipc_.get(), deadline_);
    drain_stderr();  // never blocks; keeps the worker's pipe from filling up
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
      return fail(annotate(std::move(report).error()));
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
      return fail(annotate(std::move(e)));
    }
  }
  kill_and_reap();
  return fail(
      annotate(Error{ErrorCode::InternalProtocol,
                     role_name(role_) + ": IPC protocol violation: expected a sandbox report"}));
}

Result<void> WorkerProcess::finish() {
  auto packet = ipc::recv_packet(ipc_.get(), deadline_);
  if (!packet) {
    return fail(translate(std::move(packet).error()));
  }
  if (packet->has_value()) {
    kill_and_reap();
    return fail(annotate(
        Error{ErrorCode::InternalProtocol,
              role_name(role_) + ": IPC protocol violation: data after the final response"}));
  }
  if (!reap_until(deadline_)) {
    kill_and_reap();
    if (cancellation_requested()) {
      return fail(annotate(Error{ErrorCode::SandboxInterrupted, "scan cancelled by signal"}));
    }
    return fail(annotate(timeout_error()));
  }
  // Reaped: collect whatever the worker wrote (sanitizer builds forward it).
  drain_stderr();
  if (status_ == -1 || !WIFEXITED(status_) || WEXITSTATUS(status_) != kWorkerExitOk) {
    return fail(annotate(
        Error{ErrorCode::SandboxWorkerCrashed,
              role_name(role_) + " " +
                  (status_ == -1 ? std::string("vanished") : describe_wait_status(status_)) +
                  " after replying"}));
  }
  return ok();
}

}  // namespace packguard::sandbox
