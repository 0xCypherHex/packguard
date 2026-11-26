// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Pure-logic tests of the sandbox layer (no forking).

#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/analyzers/container_analyzer.hpp>
#include <packguard/sandbox/backend.hpp>
#include <packguard/sandbox/landlock.hpp>
#include <packguard/sandbox/namespaces.hpp>
#include <packguard/sandbox/rlimits.hpp>
#include <packguard/sandbox/seccomp.hpp>
#include <packguard/sandbox/worker_manager.hpp>

#include "test_support.hpp"

using namespace packguard;
using namespace packguard::sandbox;

TEST_CASE("Degradation policy: strict fails closed, others warn", "[sandbox]") {
  CHECK(decide_degradation(rules::Profile::Strict) == DegradationDecision::FailClosed);
  CHECK(decide_degradation(rules::Profile::Balanced) == DegradationDecision::ProceedWithWarning);
  CHECK(decide_degradation(rules::Profile::Permissive) == DegradationDecision::ProceedWithWarning);
}

TEST_CASE("Worker resource limits follow the policy", "[sandbox][rlimits]") {
  rules::Limits limits;
  limits.max_memory_mb = 256;
  limits.worker_timeout_sec = 30;
  limits.max_extracted_bytes = 5 * rules::kMiB;
  const auto a = worker_resource_limits(ipc::WorkerRole::Ingestion, limits);
  CHECK(a.address_space_bytes == 256 * rules::kMiB);
  CHECK(a.cpu_seconds == 30);
  CHECK(a.file_size_bytes == 5 * rules::kMiB);
  CHECK(a.open_files > 0);
  const auto b = worker_resource_limits(ipc::WorkerRole::StaticAnalysis, limits);
  CHECK(b.file_size_bytes == 0);  // the analysis worker never writes files
  CHECK(b.address_space_bytes == a.address_space_bytes);
}

TEST_CASE("Seccomp allowlists exclude dangerous system calls", "[sandbox][seccomp]") {
  for (const auto profile :
       {SeccompProfile::IngestionWorker, SeccompProfile::StaticAnalysisWorker}) {
    const auto allowed = seccomp_allowlist(profile);
    for (const char* forbidden : {"execve",
                                  "execveat",
                                  "fork",
                                  "vfork",
                                  "clone",
                                  "clone3",
                                  "ptrace",
                                  "socket",
                                  "connect",
                                  "bind",
                                  "listen",
                                  "accept",
                                  "accept4",
                                  "mount",
                                  "umount2",
                                  "pivot_root",
                                  "chroot",
                                  "unshare",
                                  "setns",
                                  "kill",
                                  "process_vm_writev",
                                  "bpf",
                                  "perf_event_open",
                                  "keyctl",
                                  "init_module",
                                  "finit_module",
                                  "setuid",
                                  "setresuid",
                                  "capset",
                                  "personality",
                                  "userfaultfd",
                                  "io_uring_setup",
                                  "memfd_create",
                                  "symlinkat",
                                  "linkat",
                                  "mknodat",
                                  "unlinkat",
                                  "renameat2",
                                  "chmod",
                                  "fchmod",
                                  "chown",
                                  "fchown"}) {
      INFO(forbidden);
      CHECK(std::find(allowed.begin(), allowed.end(), forbidden) == allowed.end());
    }
  }
  const auto ingestion = seccomp_allowlist(SeccompProfile::IngestionWorker);
  CHECK(std::find(ingestion.begin(), ingestion.end(), "pwrite64") != ingestion.end());
  const auto analysis = seccomp_allowlist(SeccompProfile::StaticAnalysisWorker);
  CHECK(std::find(analysis.begin(), analysis.end(), "pwrite64") == analysis.end());
  CHECK(std::find(analysis.begin(), analysis.end(), "getdents64") == analysis.end());
}

TEST_CASE("Wait statuses are described for operators", "[sandbox]") {
  CHECK(describe_wait_status(0) == "exited with status 0");
  CHECK(describe_wait_status(kWorkerExitSandboxFailure << 8).find("sandbox setup failed") !=
        std::string::npos);
  CHECK(describe_wait_status(SIGSYS).find("seccomp") != std::string::npos);
  CHECK(describe_wait_status(SIGKILL).find("SIGKILL") != std::string::npos);
}

TEST_CASE("Sandbox reports are verified by the supervisor", "[sandbox][failclosed]") {
  ipc::SandboxReport good;
  good.privileges_dropped = true;
  good.uid = 65534;
  good.gid = 65534;
  good.namespaces_isolated = true;
  good.landlock_abi = 4;
  good.seccomp_enforced = true;
  const Identity nobody{65534, 65534, "nobody"};
  CHECK(check_sandbox_report(good, ipc::WorkerRole::Ingestion, rules::Profile::Strict, nobody)
            .has_value());

  auto no_seccomp = good;
  no_seccomp.seccomp_enforced = false;
  CHECK_FALSE(
      check_sandbox_report(no_seccomp, ipc::WorkerRole::Ingestion, rules::Profile::Balanced, nobody)
          .has_value());
  auto wrong_user = good;
  wrong_user.uid = 1000;
  CHECK_FALSE(
      check_sandbox_report(wrong_user, ipc::WorkerRole::Ingestion, rules::Profile::Balanced, nobody)
          .has_value());
  auto root = good;
  root.uid = 0;
  CHECK_FALSE(
      check_sandbox_report(root, ipc::WorkerRole::Ingestion, rules::Profile::Balanced, std::nullopt)
          .has_value());

  auto degraded = good;
  degraded.namespaces_isolated = false;
  degraded.degradations = {"namespace isolation unavailable"};
  auto strict =
      check_sandbox_report(degraded, ipc::WorkerRole::Ingestion, rules::Profile::Strict, nobody);
  REQUIRE_FALSE(strict.has_value());
  CHECK(strict.error().code == ErrorCode::SandboxSetupFailed);
  auto balanced =
      check_sandbox_report(degraded, ipc::WorkerRole::Ingestion, rules::Profile::Balanced, nobody);
  REQUIRE(balanced.has_value());
  CHECK(*balanced == std::vector<std::string>{"namespace isolation unavailable"});
  auto no_landlock = good;
  no_landlock.landlock_abi = 0;
  CHECK_FALSE(check_sandbox_report(no_landlock, ipc::WorkerRole::StaticAnalysis,
                                   rules::Profile::Strict, nobody)
                  .has_value());
}

// Phase 2 test, kept under its original name. Phase 3 changed the contract
// (phase3-design-notes.md, "Coverage gate"): regular script members are
// analysed by the AST script analyzer, so coverage_gaps() lists only the
// install-time script entries no analyzer can read (non-regular files);
// script content the analyzer rejects is reported by script_coverage_gaps().
TEST_CASE("Coverage gaps list every install-time script", "[sandbox][coverage]") {
  ingestion::PackageManifest m;
  m.format = ingestion::PackageFormat::Deb;
  ingestion::ManifestEntry postinst;
  postinst.stream = ingestion::EntryStream::DebControl;
  postinst.path = "./postinst";
  postinst.size = 5;
  postinst.sha256 = test::digest_of("true\n");
  postinst.has_blob = true;
  ingestion::ManifestEntry payload;
  payload.stream = ingestion::EntryStream::DebData;
  payload.path = "./usr/bin/x";
  ingestion::ManifestEntry link;
  link.stream = ingestion::EntryStream::DebControl;
  link.type = ingestion::EntryType::Symlink;
  link.path = "./prerm";
  link.link_target = "/tmp/x";
  m.entries = {postinst, payload, link};
  CHECK(coverage_gaps(m).empty());
  m.script_entries = {0};
  CHECK(coverage_gaps(m).empty());
  m.script_entries = {0, 2};
  const auto gaps = coverage_gaps(m);
  REQUIRE(gaps.size() == 1);
  CHECK(gaps[0].starts_with("control/prerm (maintainer script: a symlink"));

  ingestion::PackageManifest p;
  p.format = ingestion::PackageFormat::Pkgbuild;
  ingestion::ManifestEntry pkgbuild;
  pkgbuild.stream = ingestion::EntryStream::BuildDirectory;
  pkgbuild.path = "PKGBUILD";
  pkgbuild.size = 5;
  pkgbuild.sha256 = test::digest_of("true\n");
  pkgbuild.has_blob = true;
  p.entries = {pkgbuild};
  p.script_entries = {0};
  CHECK(coverage_gaps(p).empty());

  SECTION("worker coverage reports are validated and turned into gaps") {
    using analyzers::CoverageStatus;
    using analyzers::ScriptCoverage;
    const std::vector<ScriptCoverage> good = {
        {0, CoverageStatus::Analyzed, ""},
        {2, CoverageStatus::Unanalyzable, "install-time script is a symlink"}};
    CHECK(validate_script_coverage(m, good).has_value());
    CHECK(script_coverage_gaps(m, good).empty());  // the symlink is a structural gap already

    const std::vector<ScriptCoverage> failed = {
        {0, CoverageStatus::Unanalyzable, "unterminated here-document at line 3"},
        {2, CoverageStatus::Unanalyzable, "symlink"}};
    REQUIRE(validate_script_coverage(m, failed).has_value());
    CHECK(script_coverage_gaps(m, failed) ==
          std::vector<std::string>{
              "control/postinst (maintainer script: unterminated here-document at line 3)"});

    const auto rejects = [&](std::vector<ScriptCoverage> c) {
      auto r = validate_script_coverage(m, c);
      return !r.has_value() && r.error().code == ErrorCode::InternalProtocol;
    };
    CHECK(rejects({good[0]}));                                         // missing record
    CHECK(rejects({good[1], good[0]}));                                // wrong order
    CHECK(rejects({good[0], good[1], good[1]}));                       // extra record
    CHECK(rejects({{0, CoverageStatus::Analyzed, "x"}, good[1]}));     // detail on success
    CHECK(rejects({{0, CoverageStatus::Unanalyzable, ""}, good[1]}));  // no reason
    CHECK(rejects({good[0], {2, CoverageStatus::Analyzed, ""}}));      // "analysed" a symlink
    CHECK(rejects({{0, CoverageStatus::Unanalyzable,
                    std::string(analyzers::kMaxCoverageDetailBytes + 1, 'x')},
                   good[1]}));
  }

  SECTION("script findings must carry the digest of the script they name") {
    const Sha256Digest artifact = test::digest_of("artifact");
    Finding f = test::make_finding("AST-NET-001", Severity::Critical);
    f.artifact_path = "control/postinst";
    f.artifact_sha256 = *m.entries[0].sha256;
    CHECK(validate_worker_findings({f}, m, artifact).has_value());

    Finding wrong_digest = f;
    wrong_digest.artifact_sha256 = artifact;  // the artifact digest is not enough
    CHECK(validate_worker_findings({wrong_digest}, m, artifact).error().code ==
          ErrorCode::InternalProtocol);
    Finding wrong_path = f;
    wrong_path.artifact_path = "control/prerm";  // not a regular script entry
    CHECK_FALSE(validate_worker_findings({wrong_path}, m, artifact).has_value());

    std::vector<Finding> flood(analyzers::kMaxFindingsPerRule + 1, f);
    CHECK_FALSE(validate_worker_findings(flood, m, artifact).has_value());
    flood.pop_back();
    CHECK(validate_worker_findings(flood, m, artifact).has_value());

    Finding container = test::make_finding("CONT-DEV-001", Severity::High);
    container.category = Category::Container;
    container.artifact_sha256 = artifact;
    CHECK(validate_worker_findings({container}, m, artifact).has_value());
    container.artifact_sha256 = test::digest_of("elsewhere");
    CHECK_FALSE(validate_worker_findings({container}, m, artifact).has_value());
  }
}

TEST_CASE("Workspaces are private and removed without following symlinks", "[sandbox][workspace]") {
  test::TempDir base;
  test::TempDir outside;
  test::write_file(outside / "keep", "must survive");
  std::filesystem::path root;
  {
    const mode_t old = ::umask(0277);  // a hostile umask must not weaken the modes
    auto ws = Workspace::create(base.path(), std::nullopt);
    ::umask(old);
    REQUIRE(ws.has_value());
    root = ws->root();
    struct stat st {};
    REQUIRE(::stat(root.c_str(), &st) == 0);
    CHECK((st.st_mode & 07777) == 0700);
    REQUIRE(::stat((root / "ingest").c_str(), &st) == 0);
    CHECK((st.st_mode & 07777) == 0700);
    // Simulate what a hostile worker could leave behind.
    REQUIRE(::symlinkat(outside.path().c_str(), ws->ingest_fd(), "escape") == 0);
    REQUIRE(::mkdirat(ws->ingest_fd(), "nested", 0000) == 0);
    UniqueFd blob{::openat(ws->ingest_fd(), "00000000.blob", O_CREAT | O_WRONLY | O_CLOEXEC, 0600)};
    REQUIRE(blob.valid());
  }
  CHECK_FALSE(std::filesystem::exists(root));
  CHECK(test::read_file(outside / "keep") == "must survive");

  auto ws = Workspace::create(base.path(), std::nullopt);
  REQUIRE(ws.has_value());
  const auto r2 = ws->root();
  REQUIRE(ws->remove().has_value());
  CHECK_FALSE(std::filesystem::exists(r2));
  CHECK(ws->remove().has_value());  // idempotent

  auto missing = Workspace::create(base / "does-not-exist", std::nullopt);
  REQUIRE_FALSE(missing.has_value());
  CHECK(missing.error().code == ErrorCode::SandboxSetupFailed);
  CHECK_FALSE(remove_tree_at(AT_FDCWD, "../x").has_value());
}

TEST_CASE("Host isolation features can be probed", "[sandbox]") {
  // Informational on hosts without Landlock; never fails.
  const std::uint32_t abi = landlock_abi_version();
  INFO("Landlock ABI " << abi);
  CHECK(abi < 100);
  const std::string restrictions = describe_userns_restrictions();
  INFO("userns restrictions: " << restrictions);
  CHECK(restrictions.size() < 1024);
  CHECK_FALSE(default_workspace_base().empty());
}
