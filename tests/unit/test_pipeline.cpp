// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <sys/stat.h>
#include <unistd.h>

#include <memory>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/orchestrator/pipeline.hpp>

#include "diff_test_support.hpp"
#include "test_support.hpp"

using packguard::ArtifactKind;
using packguard::ErrorCode;
using packguard::ExitCode;
using packguard::Result;
using packguard::Severity;
using packguard::orchestrator::AnalysisBackend;
using packguard::orchestrator::AnalysisOutput;
using packguard::orchestrator::ArtifactDescriptor;
using packguard::orchestrator::Pipeline;
using packguard::orchestrator::ScanOptions;
using packguard::rules::Policy;
using packguard::test::make_finding;
using packguard::test::TempDir;
using packguard::test::write_file;

namespace {

// Test double standing in for the sandboxed worker backend: records what the
// pipeline sends across the boundary and replies with a scripted result.
class RecordingBackend final : public AnalysisBackend {
 public:
  explicit RecordingBackend(Result<AnalysisOutput>&& reply) : reply_(std::move(reply)) {}

  Result<AnalysisOutput> analyze(const ArtifactDescriptor& artifact,
                                 const packguard::rules::Limits& limits) override {
    calls.push_back(artifact);
    seen_limits = limits;
    return reply_;
  }

  std::vector<ArtifactDescriptor> calls;
  packguard::rules::Limits seen_limits;

 private:
  Result<AnalysisOutput> reply_;
};

struct Harness {
  explicit Harness(Result<AnalysisOutput> reply, Policy policy = {}) {
    auto backend_ptr = std::make_unique<RecordingBackend>(std::move(reply));
    backend = backend_ptr.get();
    pipeline = std::make_unique<Pipeline>(std::move(policy), std::move(backend_ptr));
  }
  RecordingBackend* backend{nullptr};  // non-owning; owned by pipeline
  std::unique_ptr<Pipeline> pipeline;
};

AnalysisOutput output_with(std::vector<packguard::Finding> findings,
                           std::optional<std::string> package = std::nullopt) {
  AnalysisOutput out;
  out.findings = std::move(findings);
  out.package_name = std::move(package);
  return out;
}

}  // namespace

TEST_CASE("Package paths are classified by file name", "[pipeline]") {
  using packguard::orchestrator::classify_package_path;
  CHECK(classify_package_path("/x/foo_1.0_amd64.deb").value() == ArtifactKind::DebPackage);
  CHECK(classify_package_path("foo-1.0-1-x86_64.pkg.tar.zst").value() == ArtifactKind::ArchPackage);
  CHECK(classify_package_path("foo-1.0-1-any.pkg.tar.xz").value() == ArtifactKind::ArchPackage);
  CHECK(classify_package_path("foo-1.0-1-any.pkg.tar").value() == ArtifactKind::ArchPackage);
  for (const char* bad : {"foo.tar.zst", "foo.deb.txt", ".deb", "foo.pkg.tar.zst.sig",
                          "foo.pkg.tar.rar", ".pkg.tar.zst", "foo.udeb", "README"}) {
    INFO(bad);
    const auto r = classify_package_path(bad);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::CliUnsupportedArtifact);
  }
}

TEST_CASE("Without a backend every scan fails closed with exit 2", "[pipeline][failclosed]") {
  TempDir dir;
  const auto deb = dir / "foo_1.0_amd64.deb";
  write_file(deb, "!<arch>\n");
  Pipeline pipeline{Policy{}, nullptr};
  CHECK_FALSE(pipeline.has_backend());

  const auto r = pipeline.scan_package(deb, {});
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().error.code == ErrorCode::InternalAnalyzerUnavailable);
  CHECK(r.error().exit_code() == ExitCode::SecurityAbort);
  REQUIRE(r.error().target.has_value());
  CHECK(r.error().target->sha256 == packguard::test::digest_of("!<arch>\n"));

  // Even a package that "looks" harmless (empty) is never reported clean.
  const auto empty = dir / "empty.pkg.tar.zst";
  write_file(empty, "");
  const auto r2 = pipeline.scan_package(empty, {});
  REQUIRE_FALSE(r2.has_value());
  CHECK(r2.error().exit_code() == ExitCode::SecurityAbort);
}

TEST_CASE("Successful scan hashes the artifact and applies the policy", "[pipeline]") {
  TempDir dir;
  const auto deb = dir / "demo_1.0_amd64.deb";
  write_file(deb, "package-bytes");

  Policy policy;
  policy.profile = packguard::rules::Profile::Strict;
  policy.limits.worker_timeout_sec = 7;
  Harness h{output_with({make_finding("PG-SCRIPT-001", Severity::High)}, "demo"), policy};

  const auto r = h.pipeline->scan_package(deb, {});
  REQUIRE(r.has_value());
  REQUIRE(h.backend->calls.size() == 1);
  const ArtifactDescriptor& sent = h.backend->calls[0];
  CHECK(sent.kind == ArtifactKind::DebPackage);
  CHECK(sent.path == deb);
  CHECK(sent.sha256 == packguard::test::digest_of("package-bytes"));
  CHECK(h.backend->seen_limits.worker_timeout_sec == 7U);

  CHECK(r->target.sha256 == sent.sha256);
  REQUIRE(r->target.package_name.has_value());
  CHECK(*r->target.package_name == "demo");
  CHECK(r->assessment.exit_code == ExitCode::High);
  CHECK(r->assessment.verdict == packguard::rules::Verdict::Block);
  CHECK(r->assessment.profile == packguard::rules::Profile::Strict);
}

TEST_CASE("Clean analysis exits 0 only after the backend analysed it", "[pipeline]") {
  TempDir dir;
  const auto pkg = dir / "ok-1-1-any.pkg.tar.zst";
  write_file(pkg, "x");
  Harness h{output_with({make_finding("PG-INFO-1", Severity::Info)})};
  const auto r = h.pipeline->scan_package(pkg, {});
  REQUIRE(r.has_value());
  CHECK(h.backend->calls.size() == 1);
  CHECK(r->assessment.exit_code == ExitCode::Clean);
  CHECK(r->assessment.verdict == packguard::rules::Verdict::Allow);
}

TEST_CASE("Backend failures always map to a security abort", "[pipeline][failclosed]") {
  TempDir dir;
  const auto deb = dir / "foo.deb";
  write_file(deb, "x");

  SECTION("container error passes through") {
    Harness h{packguard::fail(ErrorCode::ContainerDecompressionBomb, "ratio")};
    const auto r = h.pipeline->scan_package(deb, {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::ContainerDecompressionBomb);
    CHECK(r.error().exit_code() == ExitCode::SecurityAbort);
  }
  SECTION("timeout passes through") {
    Harness h{packguard::fail(ErrorCode::TimeoutExpired, "120s")};
    const auto r = h.pipeline->scan_package(deb, {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().exit_code() == ExitCode::SecurityAbort);
  }
  SECTION("operational-looking backend errors are upgraded to exit 2") {
    Harness h{packguard::fail(ErrorCode::IoReadFailed, "vanished")};
    const auto r = h.pipeline->scan_package(deb, {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::InternalProtocol);
    CHECK(r.error().error.message.find("io_read_failed") != std::string::npos);
    CHECK(r.error().exit_code() == ExitCode::SecurityAbort);
  }
  SECTION("invalid findings from the backend") {
    auto f = make_finding("PG-X-1", Severity::Low);
    f.score_weight = -1.0;
    Harness h{output_with({f})};
    const auto r = h.pipeline->scan_package(deb, {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::InternalProtocol);
    CHECK(r.error().exit_code() == ExitCode::SecurityAbort);
  }
  SECTION("invalid package name from the backend") {
    Harness h{output_with({}, "Evil Name\n")};
    const auto r = h.pipeline->scan_package(deb, {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::InternalProtocol);
  }
}

TEST_CASE("Target validation errors", "[pipeline]") {
  TempDir dir;
  Harness h{output_with({})};

  SECTION("missing file is operational") {
    const auto r = h.pipeline->scan_package(dir / "missing.deb", {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::IoNotFound);
    CHECK(r.error().exit_code() == ExitCode::OperationalError);
  }
  SECTION("unsupported extension") {
    write_file(dir / "x.rpm", "x");
    const auto r = h.pipeline->scan_package(dir / "x.rpm", {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::CliUnsupportedArtifact);
  }
  SECTION("directory named like a package") {
    std::filesystem::create_directory(dir / "dir.deb");
    const auto r = h.pipeline->scan_package(dir / "dir.deb", {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::IoNotRegularFile);
  }
  SECTION("package larger than the extraction budget fails closed") {
    Policy policy;
    policy.limits.max_extracted_bytes = packguard::rules::kMiB;
    Harness small{output_with({}), policy};
    write_file(dir / "big.deb", std::string(packguard::rules::kMiB + 1, 'x'));
    const auto r = small.pipeline->scan_package(dir / "big.deb", {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::ContainerLimitExceeded);
    CHECK(r.error().exit_code() == ExitCode::SecurityAbort);
    CHECK(small.backend->calls.empty());
  }
  CHECK(h.backend->calls.empty());
}

TEST_CASE("scan-pkgbuild requires a regular PKGBUILD file", "[pipeline][pkgbuild]") {
  TempDir dir;
  Harness h{output_with({})};

  SECTION("valid directory") {
    write_file(dir / "PKGBUILD", "pkgname=demo\n");
    const auto r = h.pipeline->scan_pkgbuild(dir.path(), {});
    REQUIRE(r.has_value());
    REQUIRE(h.backend->calls.size() == 1);
    CHECK(h.backend->calls[0].kind == ArtifactKind::Pkgbuild);
    CHECK(h.backend->calls[0].path == dir.path());
    CHECK(h.backend->calls[0].sha256 == packguard::test::digest_of("pkgname=demo\n"));
    CHECK(r->target.kind == ArtifactKind::Pkgbuild);
  }
  SECTION("missing PKGBUILD") {
    const auto r = h.pipeline->scan_pkgbuild(dir.path(), {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::IoNotFound);
  }
  SECTION("symlinked PKGBUILD is treated as hostile") {
    write_file(dir / "real", "pkgname=x\n");
    REQUIRE(::symlink("real", (dir / "PKGBUILD").c_str()) == 0);
    const auto r = h.pipeline->scan_pkgbuild(dir.path(), {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::ContainerMalformed);
    CHECK(r.error().exit_code() == ExitCode::SecurityAbort);
  }
  SECTION("FIFO PKGBUILD is refused without blocking") {
    REQUIRE(::mkfifo((dir / "PKGBUILD").c_str(), 0600) == 0);
    const auto r = h.pipeline->scan_pkgbuild(dir.path(), {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::ContainerMalformed);
  }
  SECTION("target is not a directory") {
    write_file(dir / "file", "x");
    const auto r = h.pipeline->scan_pkgbuild(dir / "file", {});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().exit_code() == ExitCode::OperationalError);
  }
  CHECK(h.backend->calls.size() <= 1);
}

TEST_CASE("diff sends both packages across the boundary", "[pipeline][diff]") {
  TempDir dir;
  write_file(dir / "a_1.deb", "old");
  write_file(dir / "a_2.deb", "new");
  // Phase 4C: a diff reply carries both package analyses.
  Harness h{packguard::test::diff_output(packguard::test::digest_of("old"),
                                         packguard::test::digest_of("new"))};

  const auto r = h.pipeline->diff(dir / "a_1.deb", dir / "a_2.deb", {});
  REQUIRE(r.has_value());
  REQUIRE(h.backend->calls.size() == 1);
  const auto& sent = h.backend->calls[0];
  CHECK(sent.kind == ArtifactKind::PackageDiff);
  CHECK(sent.package_kind == ArtifactKind::DebPackage);
  CHECK(sent.sha256 == packguard::test::digest_of("new"));
  REQUIRE(sent.baseline_sha256.has_value());
  CHECK(*sent.baseline_sha256 == packguard::test::digest_of("old"));
  CHECK(r->target.baseline_path == (dir / "a_1.deb").string());

  write_file(dir / "b-1-1-any.pkg.tar.zst", "arch");
  const auto mixed = h.pipeline->diff(dir / "a_1.deb", dir / "b-1-1-any.pkg.tar.zst", {});
  REQUIRE_FALSE(mixed.has_value());
  CHECK(mixed.error().error.code == ErrorCode::CliInvalidArgument);
}

TEST_CASE("Interactive flag reaches the verdict", "[pipeline]") {
  TempDir dir;
  write_file(dir / "p.deb", "x");
  Harness h{output_with({make_finding("PG-H-1", Severity::High)})};  // balanced: prompt

  ScanOptions interactive;
  interactive.interactive = true;
  const auto a = h.pipeline->scan_package(dir / "p.deb", interactive);
  REQUIRE(a.has_value());
  CHECK(a->assessment.verdict == packguard::rules::Verdict::Prompt);

  const auto b = h.pipeline->scan_package(dir / "p.deb", ScanOptions{});
  REQUIRE(b.has_value());
  CHECK(b->assessment.verdict == packguard::rules::Verdict::Block);
  CHECK(b->assessment.prompt_escalated);
}
