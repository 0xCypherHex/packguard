// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5A: worker stderr capture with real sandboxed workers. Workers
// write to a non-blocking pipe; the supervisor captures a bounded, sanitised
// excerpt and attaches it to the error of a failed worker. A worker that
// floods stderr can neither block itself nor stall the supervisor.

#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <optional>
#include <stdexcept>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/sandbox/worker_manager.hpp>

#include "integration_support.hpp"

using namespace packguard;
using namespace packguard::sandbox;
using namespace std::chrono_literals;

namespace {

class StderrHarness {
 public:
  StderrHarness() {
    identity_ =
        resolve_worker_identity(std::string(rules::kDefaultWorkerUser), FallbackPolicy::AllowNobody)
            .value();
    workspace_.emplace(Workspace::create(base_.path(), identity_).value());
  }

  WorkerSpec spec(ipc::WorkerRole role, std::chrono::seconds timeout = 20s) const {
    WorkerSpec s;
    s.role = role;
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

// Writes to the worker's stderr pipe. A full pipe drops the write (EAGAIN);
// that is the behaviour under test, so the result is deliberately unused.
void say(std::string_view text) {
  if (::write(STDERR_FILENO, text.data(), text.size()) < 0) {
    return;
  }
}

// Runs the worker to its final reply; returns the first error.
Result<void> run_worker(WorkerProcess& worker) {
  if (auto report = worker.await_sandbox_report(); !report) {
    return fail(std::move(report).error());
  }
  auto frame = worker.receive();
  if (!frame) {
    return fail(std::move(frame).error());
  }
  return worker.finish();
}

constexpr ipc::WorkerRole kRoles[] = {ipc::WorkerRole::Ingestion, ipc::WorkerRole::StaticAnalysis};

}  // namespace

TEST_CASE("A crashing worker's stderr is attached to its error, sanitised", "[worker][stderr]") {
  StderrHarness h;
  for (const auto role : kRoles) {
    INFO(ipc::to_string(role));
    auto worker = spawn_worker(h.spec(role), [](WorkerContext&) {
      say("parser: fatal: \x1b[31mcorrupted state\x1b[0m at offset 42\n");
      return kWorkerExitInternal;  // dies before replying
    });
    REQUIRE(worker.has_value());
    const auto r = run_worker(*worker);
    REQUIRE_FALSE(r.has_value());
    const Error& e = r.error();
    CHECK(e.code == ErrorCode::SandboxWorkerCrashed);
    CHECK(e.message.find("exited with status 70") != std::string::npos);
    CHECK(e.message.find(std::string(ipc::to_string(role)) + " stderr (") != std::string::npos);
    CHECK(e.message.find("parser: fatal: ?[31mcorrupted state?[0m at offset 42") !=
          std::string::npos);
    CHECK(e.message.find('\x1b') == std::string::npos);
    CHECK(e.message.find('\n') == std::string::npos);
  }
}

TEST_CASE("A worker flooding stderr cannot deadlock the supervisor",
          "[worker][stderr][failclosed]") {
  StderrHarness h;
  for (const auto role : kRoles) {
    INFO(ipc::to_string(role));
    // 4 MiB is 64 times the default pipe capacity. With a blocking pipe the
    // worker would hang until the 20 s budget expires; with the non-blocking
    // pipe its excess writes fail with EAGAIN and it reaches abort() at once.
    auto worker = spawn_worker(h.spec(role), [](WorkerContext&) -> int {
      const std::string chunk(4096, 'A');
      for (int i = 0; i < 1024; ++i) {
        say(chunk);
      }
      say("\nfinal words that may not fit\n");
      std::abort();
    });
    REQUIRE(worker.has_value());
    const auto start = std::chrono::steady_clock::now();
    const auto r = run_worker(*worker);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::SandboxWorkerCrashed);
    CHECK(r.error().message.find("SIGABRT") != std::string::npos);
    CHECK(r.error().message.find("AAAAAAAA") != std::string::npos);
    CHECK(r.error().message.find("bytes omitted") != std::string::npos);
    // Bounded: head and tail only, never the megabytes the worker wrote.
    CHECK(r.error().message.size() < 4096);
    CHECK(elapsed < 10s);
  }
}

TEST_CASE("Stderr of a successful worker does not fail it and stays available",
          "[worker][stderr]") {
  StderrHarness h;
  auto worker = spawn_worker(h.spec(ipc::WorkerRole::StaticAnalysis), [](WorkerContext& ctx) {
    say("note: analysed 3 scripts\n");
    return reply_ok(ctx);
  });
  REQUIRE(worker.has_value());
  REQUIRE(run_worker(*worker).has_value());
  CHECK(worker->stderr_capture().render() == "note: analysed 3 scripts");
  // annotate() attaches the capture to errors the caller detects itself.
  const Error e = worker->annotate(Error{ErrorCode::InternalProtocol, "bad manifest"});
  CHECK(e.message ==
        "bad manifest [static-analysis worker stderr (25 bytes): note: analysed 3 scripts]");
}

TEST_CASE("A timed-out worker's stderr is reported with the timeout", "[worker][stderr][timeout]") {
  StderrHarness h;
  auto worker = spawn_worker(h.spec(ipc::WorkerRole::Ingestion, 1s), [](WorkerContext&) {
    say("decompressor: stuck on member 7\n");
    volatile unsigned long spin = 0;
    for (;;) {
      spin = spin + 1;
    }
    return 0;
  });
  REQUIRE(worker.has_value());
  const auto r = run_worker(*worker);
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::TimeoutExpired);
  CHECK(r.error().message.find("decompressor: stuck on member 7") != std::string::npos);
}

TEST_CASE("An uncaught exception in a worker leaves its last words on stderr", "[worker][stderr]") {
  StderrHarness h;
  auto worker = spawn_worker(h.spec(ipc::WorkerRole::StaticAnalysis), [](WorkerContext&) -> int {
    throw std::runtime_error("model invariant violated");
  });
  REQUIRE(worker.has_value());
  const auto r = run_worker(*worker);
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::SandboxWorkerCrashed);
  CHECK(r.error().message.find("exited with status 70") != std::string::npos);
  CHECK(r.error().message.find("packguard worker: fatal: model invariant violated") !=
        std::string::npos);
}
