// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5A end to end: Pipeline::scan_upgrade() with real sandboxed workers
// (the baseline is used only when it analyses completely and is exactly the
// installed package; every other case is a full scan of the candidate, and
// candidate failures still fail closed), and the /dev/tty confirmation
// prompt driven through a real pseudo-terminal.

#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <filesystem>
#include <memory>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/orchestrator/hook_decision.hpp>
#include <packguard/orchestrator/pipeline.hpp>
#include <packguard/sandbox/backend.hpp>

#include "integration_support.hpp"

using namespace packguard;
using namespace packguard::sandbox;
using namespace std::chrono_literals;
namespace fs = std::filesystem;

namespace {

const fs::path& fixtures() {
  static test::TempDir dir;
  static const bool written = [] {
    const auto put = [](const corpus::Fixture& f) {
      const fs::path path = dir / f.name;
      fs::create_directories(path.parent_path());
      test::write_file(path, f.bytes, 0644);
    };
    for (const auto& f : corpus::upgrade_corpus()) {
      put(f);
    }
    for (const auto& f : corpus::hook_corpus()) {
      put(f);
    }
    for (const auto& f : corpus::standard_corpus()) {
      if (f.name == "postinst-perl.deb" || f.name == "bomb.deb" || f.name == "clean.deb") {
        put(f);
      }
    }
    for (const auto& entry : fs::recursive_directory_iterator(dir.path())) {
      if (entry.is_directory()) {
        fs::permissions(entry.path(), fs::perms::owner_all | fs::perms::group_read |
                                          fs::perms::group_exec | fs::perms::others_read |
                                          fs::perms::others_exec);
      }
    }
    fs::permissions(dir.path(), fs::perms::owner_all | fs::perms::group_read |
                                    fs::perms::group_exec | fs::perms::others_read |
                                    fs::perms::others_exec);
    return true;
  }();
  static_cast<void>(written);
  return dir.path();
}

struct UpgradeRun {
  UpgradeRun() {
    policy.sandbox = test::test_sandbox_settings();
    BackendConfig config;
    config.profile = policy.profile;
    config.sandbox = policy.sandbox;
    config.workspace_base = workspaces.path();
    pipeline = std::make_unique<orchestrator::Pipeline>(
        policy, std::make_unique<SandboxedAnalysisBackend>(std::move(config)));
  }

  orchestrator::UpgradeResult run(const std::string& candidate, const std::string& baseline,
                                  std::string version = "1.0-1",
                                  std::string package = "packguard-fixture",
                                  std::optional<std::string> arch = "amd64") {
    orchestrator::UpgradeBaseline b{fixtures() / baseline, std::move(package), std::move(version),
                                    std::move(arch)};
    return pipeline->scan_upgrade(fixtures() / candidate, b, orchestrator::ScanOptions{});
  }

  [[nodiscard]] bool workspaces_empty() const { return fs::is_empty(workspaces.path()); }

  rules::Policy policy;
  test::TempDir workspaces;
  std::unique_ptr<orchestrator::Pipeline> pipeline;
};

const char* const kCachedV1 = "hook/apt-cache/packguard-fixture_1.0-1_amd64.deb";

}  // namespace

TEST_CASE("Upgrades are compared with a usable installed baseline", "[hooks][upgrade]") {
  UpgradeRun u;
  // Pre-existing findings (ELF-HARD-001, AST-NET-001) do not count.
  auto r = u.run("upgrade-unchanged-v2.deb", kCachedV1);
  REQUIRE(r.result.has_value());
  CHECK_FALSE(r.baseline_fallback.has_value());
  REQUIRE(r.result->diff.has_value());
  CHECK(r.result->target.kind == ArtifactKind::PackageDiff);
  CHECK(r.result->target.baseline_path == (fixtures() / kCachedV1).string());
  CHECK(r.result->assessment.verdict == rules::Verdict::Allow);
  CHECK(r.result->assessment.exit_code == ExitCode::Clean);
  CHECK(r.result->diff->counts.unchanged == 2);

  // ... while what the new version adds still decides the verdict.
  auto escalated = u.run("upgrade-escalated-v2.deb", kCachedV1);
  REQUIRE(escalated.result.has_value());
  CHECK_FALSE(escalated.baseline_fallback.has_value());
  CHECK(escalated.result->assessment.exit_code == ExitCode::Critical);
  CHECK(escalated.result->assessment.verdict == rules::Verdict::Block);
  CHECK(u.workspaces_empty());
}

TEST_CASE("The epoch of the installed version is part of its identity", "[hooks][upgrade]") {
  UpgradeRun u;
  auto r =
      u.run("hook/candidates/packguard-epoch_1%3a2.0-1_amd64.deb",
            "hook/apt-cache/packguard-epoch_1%3a1.0-1_amd64.deb", "1:1.0-1", "packguard-epoch");
  REQUIRE(r.result.has_value());
  CHECK_FALSE(r.baseline_fallback.has_value());
  CHECK(r.result->diff.has_value());
  CHECK(r.result->assessment.exit_code == ExitCode::Clean);
  // Without the epoch the cached file is not the installed version.
  auto wrong =
      u.run("hook/candidates/packguard-epoch_1%3a2.0-1_amd64.deb",
            "hook/apt-cache/packguard-epoch_1%3a1.0-1_amd64.deb", "1.0-1", "packguard-epoch");
  REQUIRE(wrong.result.has_value());
  REQUIRE(wrong.baseline_fallback.has_value());
  CHECK(wrong.baseline_fallback->find("version '1:1.0-1', not the installed version '1.0-1'") !=
        std::string::npos);
}

TEST_CASE("A baseline that is not the installed package falls back to a full scan",
          "[hooks][upgrade][failclosed]") {
  UpgradeRun u;
  SECTION("another version behind the right name") {
    auto r = u.run("upgrade-unchanged-v2.deb",
                   "hook/apt-cache-mismatch/packguard-fixture_1.0-1_amd64.deb");
    REQUIRE(r.result.has_value());
    REQUIRE(r.baseline_fallback.has_value());
    CHECK(r.baseline_fallback->find("is version '9.9-1'") != std::string::npos);
    CHECK_FALSE(r.result->diff.has_value());
    CHECK(r.result->target.kind == ArtifactKind::DebPackage);
    // A full scan counts the pre-existing findings again.
    CHECK(r.result->assessment.exit_code == ExitCode::High);
  }
  SECTION("another architecture") {
    auto r = u.run("upgrade-unchanged-v2.deb", kCachedV1, "1.0-1", "packguard-fixture", "arm64");
    REQUIRE(r.baseline_fallback.has_value());
    CHECK(r.baseline_fallback->find("built for 'amd64', not 'arm64'") != std::string::npos);
  }
  SECTION("another package") {
    auto r = u.run("upgrade-unchanged-v2.deb", kCachedV1, "1.0-1", "something-else");
    REQUIRE(r.baseline_fallback.has_value());
    CHECK(r.baseline_fallback->find("is package 'packguard-fixture', not 'something-else'") !=
          std::string::npos);
  }
  SECTION("a candidate that renames the package") {
    auto r = u.run("upgrade-renamed-v2.deb", "upgrade-clean-v1.deb");
    REQUIRE(r.result.has_value());
    REQUIRE(r.baseline_fallback.has_value());
    CHECK(r.baseline_fallback->find("the candidate is package 'packguard-other'") !=
          std::string::npos);
    CHECK(r.result->target.package_name == std::optional<std::string>("packguard-other"));
  }
  SECTION("a byte-identical baseline") {
    auto r = u.run("upgrade-unchanged-v1.deb", kCachedV1);
    REQUIRE(r.baseline_fallback.has_value());
    CHECK(r.baseline_fallback->find("byte-identical") != std::string::npos);
    REQUIRE(r.result.has_value());
    CHECK(r.result->assessment.exit_code == ExitCode::High);
  }
  CHECK(u.workspaces_empty());
}

TEST_CASE("An unusable baseline never fails the candidate's scan", "[hooks][upgrade]") {
  UpgradeRun u;
  SECTION("a baseline with content no analyzer verifies") {
    auto r = u.run("upgrade-clean-v2.deb", "postinst-perl.deb");
    REQUIRE(r.result.has_value());
    REQUIRE(r.baseline_fallback.has_value());
    CHECK(r.baseline_fallback->find("cannot verify") != std::string::npos);
    CHECK(r.result->assessment.exit_code == ExitCode::Clean);
    CHECK_FALSE(r.result->diff.has_value());
  }
  SECTION("a corrupt baseline (decompression bomb)") {
    auto r = u.run("upgrade-clean-v2.deb", "bomb.deb");
    REQUIRE(r.result.has_value());
    REQUIRE(r.baseline_fallback.has_value());
    CHECK(r.baseline_fallback->find("its analysis failed") != std::string::npos);
    CHECK(r.baseline_fallback->find("CONT-BOMB-001") != std::string::npos);
  }
  SECTION("a baseline of another package kind") {
    auto r = u.run("upgrade-clean-v2.deb", "upgrade-clean-v1.pkg.tar.zst");
    REQUIRE(r.baseline_fallback.has_value());
    CHECK(r.baseline_fallback->find("not a deb package") != std::string::npos);
  }
  CHECK(u.workspaces_empty());
}

TEST_CASE("Candidate failures fail closed even with a good baseline",
          "[hooks][upgrade][failclosed]") {
  UpgradeRun u;
  auto bomb = u.run("bomb.deb", "upgrade-clean-v1.deb");
  REQUIRE_FALSE(bomb.result.has_value());
  CHECK(bomb.result.error().exit_code() == ExitCode::SecurityAbort);
  CHECK(bomb.result.error().error.code == ErrorCode::ContainerDecompressionBomb);
  auto gap = u.run("upgrade-python-v2.deb", "upgrade-clean-v1.deb");
  REQUIRE_FALSE(gap.result.has_value());
  CHECK(gap.result.error().error.code == ErrorCode::InternalAnalyzerUnavailable);
  CHECK(u.workspaces_empty());
}

// --- The confirmation prompt on a real terminal ----------------------------------------

namespace {

struct Pty {
  int master{-1};
  std::string slave_name;
  Pty() {
    int slave = -1;
    std::array<char, 256> name{};
    REQUIRE(::openpty(&master, &slave, name.data(), nullptr, nullptr) == 0);
    slave_name = name.data();
    ::close(slave);
  }
  Pty(const Pty&) = delete;
  Pty& operator=(const Pty&) = delete;
  ~Pty() { ::close(master); }

  // Reads from the master until `marker` appears or `timeout` passes.
  std::string read_until(std::string_view marker, std::chrono::milliseconds timeout) const {
    std::string seen;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (seen.find(marker) == std::string::npos && std::chrono::steady_clock::now() < deadline) {
      struct pollfd pfd {
        master, POLLIN, 0
      };
      if (::poll(&pfd, 1, 50) > 0) {
        std::array<char, 512> buf{};
        const ssize_t n = ::read(master, buf.data(), buf.size());
        if (n <= 0) {
          // EIO while no process has the slave open (not yet, or no more).
          ::usleep(20'000);
          continue;
        }
        seen.append(buf.data(), static_cast<std::size_t>(n));
      }
    }
    return seen;
  }
  void type(std::string_view text) const {
    REQUIRE(::write(master, text.data(), text.size()) == static_cast<ssize_t>(text.size()));
  }
};

// Runs the prompt in a child that owns the pty as its controlling terminal
// (a new session in the foreground). Exit status: 0 yes, 1 no, 2 unavailable.
pid_t spawn_prompt(const Pty& pty, std::chrono::milliseconds timeout, bool controlling = true,
                   int delay_ms = 0) {
  const pid_t pid = ::fork();
  REQUIRE(pid >= 0);
  if (pid == 0) {
    int rc = 3;
    if (::setsid() >= 0) {
      // A session leader acquires the terminal it opens unless O_NOCTTY.
      const int fd =
          ::open(pty.slave_name.c_str(), O_RDWR | O_CLOEXEC | (controlling ? 0 : O_NOCTTY));
      if (fd >= 0 && (!controlling || ::ioctl(fd, TIOCSCTTY, 0) == 0)) {
        if (delay_ms > 0) {
          ::usleep(static_cast<useconds_t>(delay_ms) * 1000U);
        }
        orchestrator::TtyPrompt prompt{pty.slave_name, timeout};
        switch (prompt.ask("install packguard-fixture 2.0-1 anyway?\x1b[2J")) {
          case orchestrator::PromptAnswer::Yes:
            rc = 0;
            break;
          case orchestrator::PromptAnswer::No:
            rc = 1;
            break;
          case orchestrator::PromptAnswer::Unavailable:
            rc = 2;
            break;
        }
      }
    }
    ::_exit(rc);
  }
  return pid;
}

int wait_exit(pid_t pid) {
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) {
  }
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

}  // namespace

TEST_CASE("The prompt asks on the terminal and accepts only yes", "[hooks][tty]") {
  for (const auto& [answer, expected] :
       {std::pair{"y\n", 0}, std::pair{"YES\n", 0}, std::pair{" yes \n", 0}, std::pair{"n\n", 1},
        std::pair{"\n", 1}, std::pair{"yess\n", 1}, std::pair{"ok\n", 1}}) {
    INFO(answer);
    Pty pty;
    const pid_t pid = spawn_prompt(pty, 10s);
    const std::string shown = pty.read_until("[y/N] ", 5s);
    CHECK(shown.find("install packguard-fixture 2.0-1 anyway?") != std::string::npos);
    CHECK(shown.find('\x1b') == std::string::npos);  // the question is printable ASCII
    pty.type(answer);
    CHECK(wait_exit(pid) == expected);
  }
}

TEST_CASE("Type-ahead cannot answer the prompt", "[hooks][tty]") {
  Pty pty;
  const pid_t pid = spawn_prompt(pty, 10s, true, 600);
  ::usleep(150'000);
  pty.type("y\n");  // typed while the child holds the terminal, before the question
  const std::string shown = pty.read_until("[y/N] ", 5s);
  CHECK(shown.find("[y/N]") != std::string::npos);
  pty.type("no\n");
  CHECK(wait_exit(pid) == 1);
}

TEST_CASE("An unanswered prompt times out as a refusal", "[hooks][tty]") {
  Pty pty;
  const auto start = std::chrono::steady_clock::now();
  const pid_t pid = spawn_prompt(pty, 500ms);
  const std::string shown = pty.read_until("not confirmed", 5s);
  CHECK(wait_exit(pid) == 1);
  CHECK(shown.find("(no answer: not confirmed)") != std::string::npos);
  CHECK(std::chrono::steady_clock::now() - start < 5s);
}

TEST_CASE("A terminal that is not the controlling one is unavailable", "[hooks][tty]") {
  Pty pty;
  const pid_t pid = spawn_prompt(pty, 2s, /*controlling=*/false);
  CHECK(wait_exit(pid) == 2);
}
