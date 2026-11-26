// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Worker lifecycle: sandbox report, confinement observed from inside a real
// worker, wall-clock timeouts, crashes, protocol violations, cancellation and
// strict-profile degradation handling.

#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdlib>
#include <optional>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/sandbox/cancellation.hpp>
#include <packguard/sandbox/worker_manager.hpp>

#include "integration_support.hpp"

using namespace packguard;
using namespace packguard::sandbox;
using namespace std::chrono_literals;

namespace {

class Harness {
 public:
  Harness() {
    identity_ =
        resolve_worker_identity(std::string(rules::kDefaultWorkerUser), FallbackPolicy::AllowNobody)
            .value();
    workspace_.emplace(Workspace::create(base_.path(), identity_).value());
  }

  WorkerSpec spec(ipc::WorkerRole role, rules::Profile profile = rules::Profile::Balanced,
                  std::chrono::seconds timeout = 20s) const {
    WorkerSpec s;
    s.role = role;
    s.profile = profile;
    s.settings = test::test_sandbox_settings();
    s.expected_identity = identity_;
    s.resources = worker_resource_limits(role, rules::Limits{});
    s.timeout = timeout;
    s.inherited = {InheritedFd{
        workspace_->ingest_fd(),
        role == ipc::WorkerRole::Ingestion ? LandlockAccess::ReadWrite : LandlockAccess::ReadOnly,
        true}};
    return s;
  }

  [[nodiscard]] const std::optional<Identity>& identity() const noexcept { return identity_; }
  [[nodiscard]] const std::filesystem::path& base() const noexcept { return base_.path(); }

 private:
  test::TempDir base_;
  std::optional<Identity> identity_;
  std::optional<Workspace> workspace_;
};

int reply_ok(WorkerContext& ctx) {
  return ipc::send_frame(ctx.ipc_fd, ipc::FrameType::WorkerResponse,
                         ipc::encode(ipc::WorkerResponse{}))
             ? kWorkerExitOk
             : kWorkerExitProtocol;
}

// Runs a worker whose body is `body`, expecting a reply and a clean exit.
Result<ipc::SandboxReport> run_to_completion(const WorkerSpec& spec, WorkerBody body) {
  auto worker = spawn_worker(spec, std::move(body));
  if (!worker) {
    return fail(std::move(worker).error());
  }
  auto report = worker->await_sandbox_report();
  if (!report) {
    return fail(std::move(report).error());
  }
  auto frame = worker->receive();
  if (!frame) {
    return fail(std::move(frame).error());
  }
  if (frame->type != ipc::FrameType::WorkerResponse) {
    return fail(ErrorCode::InternalProtocol, "unexpected frame");
  }
  if (auto r = worker->finish(); !r) {
    return fail(std::move(r).error());
  }
  return report;
}

Error expect_failure(const WorkerSpec& spec, WorkerBody body) {
  auto r = run_to_completion(spec, std::move(body));
  REQUIRE_FALSE(r.has_value());
  return r.error();
}

bool process_gone(pid_t pid) {
  return ::kill(pid, 0) != 0 && errno == ESRCH;
}

}  // namespace

TEST_CASE("A worker runs fully sandboxed and reports what was applied", "[worker]") {
  Harness h;
  for (const auto role : {ipc::WorkerRole::Ingestion, ipc::WorkerRole::StaticAnalysis}) {
    INFO(ipc::to_string(role));
    auto report = run_to_completion(h.spec(role), reply_ok);
    REQUIRE(report.has_value());
    CHECK(report->seccomp_enforced);
    CHECK(report->uid != 0);
    CHECK(report->gid != 0);
    if (h.identity().has_value()) {
      CHECK(report->privileges_dropped);
      CHECK(report->uid == h.identity()->uid);
    }
    const auto probe = test::probe_userns();
    INFO("host probe: " << probe.detail);
    CHECK(report->namespaces_isolated == probe.supported);
    CHECK((report->landlock_abi > 0) == test::host_supports_landlock());
    CHECK(report->address_space_limited == !kAddressSanitizerBuild);
  }
}

TEST_CASE("Inside the sandbox only the workspace is reachable", "[worker][landlock]") {
  if (!test::host_supports_landlock()) {
    SKIP("this kernel does not provide Landlock");
  }
  Harness h;
  auto report = run_to_completion(h.spec(ipc::WorkerRole::Ingestion), [](WorkerContext& ctx) {
    if (::open("/etc/passwd", O_RDONLY | O_CLOEXEC) >= 0) {
      return 20;
    }
    if (::open("/proc/self/status", O_RDONLY | O_CLOEXEC) >= 0) {
      return 21;
    }
    UniqueFd blob{
        ::openat(ctx.fds.at(0), "00000000.blob", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600)};
    if (!blob || ::write(blob.get(), "x", 1) != 1) {
      return 22;
    }
    return reply_ok(ctx);
  });
  INFO((report.has_value() ? std::string("ok") : report.error().describe()));
  CHECK(report.has_value());
}

TEST_CASE("Forbidden operations kill the worker and fail closed", "[worker][seccomp][failclosed]") {
  Harness h;
  struct Probe {
    const char* what;
    ipc::WorkerRole role;
    void (*action)(WorkerContext&);
  };
  const Probe probes[] = {
      {"network socket", ipc::WorkerRole::Ingestion,
       [](WorkerContext&) { static_cast<void>(::socket(AF_INET, SOCK_STREAM, 0)); }},
      {"fork", ipc::WorkerRole::Ingestion,
       [](WorkerContext&) { static_cast<void>(::syscall(SYS_fork)); }},
      {"execve", ipc::WorkerRole::StaticAnalysis,
       [](WorkerContext&) {
         char arg0[] = "/bin/sh";
         char* const argv[] = {arg0, nullptr};
         ::execv(arg0, argv);
       }},
      {"write access in the analysis worker", ipc::WorkerRole::StaticAnalysis,
       [](WorkerContext& ctx) {
         static_cast<void>(::openat(ctx.fds.at(0), "x", O_CREAT | O_WRONLY | O_CLOEXEC, 0600));
       }},
  };
  for (const Probe& p : probes) {
    INFO(p.what);
    const Error e = expect_failure(h.spec(p.role), [&p](WorkerContext& ctx) {
      p.action(ctx);
      return reply_ok(ctx);
    });
    CHECK(e.code == ErrorCode::SandboxWorkerCrashed);
    CHECK(e.message.find("SIGSYS") != std::string::npos);
  }
}

TEST_CASE("The wall-clock timeout kills and reaps a hung worker", "[worker][timeout][failclosed]") {
  Harness h;
  auto worker = spawn_worker(h.spec(ipc::WorkerRole::Ingestion, rules::Profile::Balanced, 1s),
                             [](WorkerContext&) {
                               volatile unsigned long spin = 0;
                               for (;;) {
                                 spin = spin + 1;
                               }
                               return 0;
                             });
  REQUIRE(worker.has_value());
  const pid_t pid = worker->pid();
  const auto start = std::chrono::steady_clock::now();
  REQUIRE(worker->await_sandbox_report().has_value());
  auto frame = worker->receive();
  const auto elapsed = std::chrono::steady_clock::now() - start;
  REQUIRE_FALSE(frame.has_value());
  CHECK(frame.error().code == ErrorCode::TimeoutExpired);
  CHECK(frame.error().message.find("wall-clock budget of 1 s") != std::string::npos);
  CHECK(elapsed >= 900ms);
  CHECK(elapsed < 10s);
  CHECK(process_gone(pid));  // killed and reaped: no zombie left behind
}

TEST_CASE("Crashes, bad exits and silence are worker failures", "[worker][failclosed]") {
  Harness h;
  const auto spec = h.spec(ipc::WorkerRole::Ingestion);
  {
    const Error e = expect_failure(spec, [](WorkerContext&) -> int { std::abort(); });
    CHECK(e.code == ErrorCode::SandboxWorkerCrashed);
    CHECK(e.message.find("SIGABRT") != std::string::npos);
  }
  {
    const Error e = expect_failure(spec, [](WorkerContext& ctx) {
      static_cast<void>(reply_ok(ctx));
      return 3;
    });
    CHECK(e.code == ErrorCode::SandboxWorkerCrashed);
    CHECK(e.message.find("exited with status 3") != std::string::npos);
  }
  {
    const Error e = expect_failure(spec, [](WorkerContext&) { return 0; });
    CHECK(e.code == ErrorCode::SandboxWorkerCrashed);
    CHECK(e.message.find("before completing its reply") != std::string::npos);
  }
  {
    const Error e = expect_failure(spec, [](WorkerContext& ctx) {
      static_cast<void>(::send(ctx.ipc_fd, "garbage-garbage", 15, MSG_NOSIGNAL));
      return 0;
    });
    CHECK(e.code == ErrorCode::InternalProtocol);
  }
  {
    const Error e = expect_failure(spec, [](WorkerContext& ctx) {
      static_cast<void>(reply_ok(ctx));
      static_cast<void>(reply_ok(ctx));  // data after the final response
      return 0;
    });
    CHECK(e.code == ErrorCode::InternalProtocol);
  }
}

namespace {
extern "C" void cancel_on_alarm(int) {
  request_cancellation();
}
}  // namespace

TEST_CASE("Cancellation stops a running worker and fails closed", "[worker][cancel]") {
  Harness h;
  request_cancellation();
  auto refused = spawn_worker(h.spec(ipc::WorkerRole::Ingestion), reply_ok);
  reset_cancellation();
  REQUIRE_FALSE(refused.has_value());
  CHECK(refused.error().code == ErrorCode::SandboxInterrupted);

  auto worker = spawn_worker(h.spec(ipc::WorkerRole::Ingestion), [](WorkerContext&) {
    volatile unsigned long spin = 0;
    for (;;) {
      spin = spin + 1;
    }
    return 0;
  });
  REQUIRE(worker.has_value());
  const pid_t pid = worker->pid();
  REQUIRE(worker->await_sandbox_report().has_value());
  struct sigaction sa {};
  struct sigaction old {};
  sa.sa_handler = cancel_on_alarm;
  sigemptyset(&sa.sa_mask);
  ::sigaction(SIGALRM, &sa, &old);
  ::alarm(1);
  auto frame = worker->receive();
  ::alarm(0);
  ::sigaction(SIGALRM, &old, nullptr);
  reset_cancellation();
  REQUIRE_FALSE(frame.has_value());
  CHECK(frame.error().code == ErrorCode::SandboxInterrupted);
  CHECK(process_gone(pid));
}

TEST_CASE("Workers die with their supervisor (PDEATHSIG)", "[worker]") {
  REQUIRE(::prctl(PR_SET_CHILD_SUBREAPER, 1UL, 0UL, 0UL, 0UL) == 0);
  std::array<int, 2> pipefd{};
  REQUIRE(::pipe2(pipefd.data(), O_CLOEXEC) == 0);
  Harness h;
  const auto spec = h.spec(ipc::WorkerRole::Ingestion);
  const pid_t supervisor = ::fork();
  REQUIRE(supervisor >= 0);
  if (supervisor == 0) {
    auto worker = spawn_worker(spec, [](WorkerContext&) {
      volatile unsigned long spin = 0;
      for (;;) {
        spin = spin + 1;
      }
      return 0;
    });
    if (!worker || !worker->await_sandbox_report()) {
      ::_exit(1);
    }
    const pid_t pid = worker->pid();
    const bool sent = ::write(pipefd[1], &pid, sizeof(pid)) == static_cast<ssize_t>(sizeof(pid));
    ::_exit(sent ? 0 : 1);  // the worker must not outlive us
  }
  ::close(pipefd[1]);
  pid_t worker_pid = -1;
  REQUIRE(::read(pipefd[0], &worker_pid, sizeof(worker_pid)) ==
          static_cast<ssize_t>(sizeof(worker_pid)));
  ::close(pipefd[0]);
  int status = 0;
  REQUIRE(::waitpid(supervisor, &status, 0) == supervisor);
  // Re-parented to us (subreaper); it must have been SIGKILLed.
  int worker_status = 0;
  REQUIRE(::waitpid(worker_pid, &worker_status, 0) == worker_pid);
  CHECK(test::killed_by(worker_status, SIGKILL));
  ::prctl(PR_SET_CHILD_SUBREAPER, 0UL, 0UL, 0UL, 0UL);
}

TEST_CASE("Without unprivileged user namespaces strict fails closed and balanced warns",
          "[worker][degradation]") {
  if (!test::running_as_root() || !test::host_supports_userns()) {
    SKIP("needs root to restrict nested user namespaces for the test");
  }
  test::TempDir base;
  const int status = test::run_in_child([&] {
    // A child enters a fresh user namespace in which no further user
    // namespace may be created (what kernel.unprivileged_userns_clone=0 looks
    // like to a worker). Only a process outside it may map the full ID range,
    // so this process writes the child's uid_map/gid_map.
    std::array<int, 2> up{};
    std::array<int, 2> down{};
    if (::pipe2(up.data(), O_CLOEXEC) != 0 || ::pipe2(down.data(), O_CLOEXEC) != 0) {
      return 77;
    }
    const pid_t child = ::fork();
    if (child < 0) {
      return 77;
    }
    if (child == 0) {
      char c = 'u';
      if (::unshare(CLONE_NEWUSER) != 0 || ::write(up[1], &c, 1) != 1 ||
          ::read(down[0], &c, 1) != 1 || c != 'm') {
        ::_exit(77);
      }
      const int lim = ::open("/proc/sys/user/max_user_namespaces", O_WRONLY | O_CLOEXEC);
      if (lim < 0 || ::write(lim, "0\n", 2) != 2) {
        ::_exit(77);
      }
      ::close(lim);
      auto identity = resolve_worker_identity(std::string(rules::kDefaultWorkerUser),
                                              FallbackPolicy::AllowNobody);
      if (!identity) {
        ::_exit(30);
      }
      auto ws = Workspace::create(base.path(), *identity);
      if (!ws) {
        ::_exit(31);
      }
      const auto make_spec = [&](rules::Profile profile) {
        WorkerSpec s;
        s.role = ipc::WorkerRole::Ingestion;
        s.profile = profile;
        s.settings = test::test_sandbox_settings();
        s.expected_identity = *identity;
        s.resources = worker_resource_limits(s.role, rules::Limits{});
        s.timeout = 20s;
        s.inherited = {InheritedFd{ws->ingest_fd(), LandlockAccess::ReadWrite, true}};
        return s;
      };
      {
        auto worker = spawn_worker(make_spec(rules::Profile::Strict), reply_ok);
        if (!worker) {
          ::_exit(32);
        }
        auto report = worker->await_sandbox_report();
        if (report.has_value() || report.error().code != ErrorCode::SandboxSetupFailed ||
            report.error().message.find("strict profile") == std::string::npos) {
          ::_exit(33);
        }
      }
      {
        auto report = run_to_completion(make_spec(rules::Profile::Balanced), reply_ok);
        if (!report || report->namespaces_isolated || report->degradations.empty() ||
            report->degradations.front().find("namespace isolation unavailable") ==
                std::string::npos) {
          ::_exit(34);
        }
      }
      ::_exit(0);
    }
    char c = 0;
    if (::read(up[0], &c, 1) != 1 || c != 'u') {
      ::kill(child, SIGKILL);
      ::waitpid(child, nullptr, 0);
      return 77;
    }
    bool mapped = true;
    for (const char* which : {"uid_map", "gid_map"}) {
      const std::string path = "/proc/" + std::to_string(child) + "/" + which;
      const int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
      const std::string all = "0 0 4294967295\n";
      mapped = mapped && fd >= 0 &&
               ::write(fd, all.data(), all.size()) == static_cast<ssize_t>(all.size());
      if (fd >= 0) {
        ::close(fd);
      }
    }
    c = mapped ? 'm' : 'x';
    if (::write(down[1], &c, 1) != 1) {
      ::kill(child, SIGKILL);
    }
    int child_status = 0;
    ::waitpid(child, &child_status, 0);
    return WIFEXITED(child_status) ? WEXITSTATUS(child_status) : 99;
  });
  if (test::exited_with(status, 77)) {
    SKIP("this kernel does not allow restricting nested user namespaces");
  }
  CHECK(test::exited_with(status, 0));
}
