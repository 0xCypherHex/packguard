// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5A: Pipeline::scan_upgrade() behind the AnalysisBackend boundary.
// The backend's reply is untrusted: an optional baseline is requested only
// by scan_upgrade(), inconsistent replies are protocol violations, and every
// reason not to compare ends in a full scan of the candidate.

#include <memory>
#include <string>
#include <utility>

#include <catch2/catch_test_macros.hpp>

#include <packguard/orchestrator/pipeline.hpp>

#include "diff_test_support.hpp"
#include "test_support.hpp"

using namespace packguard;
using packguard::test::digest_of;

namespace {

class ScriptedBackend final : public orchestrator::AnalysisBackend {
 public:
  explicit ScriptedBackend(Result<orchestrator::AnalysisOutput>&& reply)
      : reply_(std::move(reply)) {}
  Result<orchestrator::AnalysisOutput> analyze(const orchestrator::ArtifactDescriptor& artifact,
                                               const rules::Limits& /*limits*/) override {
    seen.push_back(artifact);
    return reply_;
  }
  std::vector<orchestrator::ArtifactDescriptor> seen;

 private:
  Result<orchestrator::AnalysisOutput> reply_;
};

struct UpgradeHarness {
  test::TempDir dir;
  std::filesystem::path old_path;
  std::filesystem::path new_path;
  ScriptedBackend* backend{nullptr};
  std::unique_ptr<orchestrator::Pipeline> pipeline;

  explicit UpgradeHarness(Result<orchestrator::AnalysisOutput>&& reply) {
    old_path = dir / "demo_1.0-1_amd64.deb";
    new_path = dir / "demo_2.0-1_amd64.deb";
    test::write_file(old_path, "old bytes");
    test::write_file(new_path, "new bytes");
    auto b = std::make_unique<ScriptedBackend>(std::move(reply));
    backend = b.get();
    pipeline = std::make_unique<orchestrator::Pipeline>(rules::Policy{}, std::move(b));
  }

  orchestrator::UpgradeResult run(std::string version = "1.0-1",
                                  std::optional<std::string> arch = "amd64") {
    orchestrator::UpgradeBaseline b{old_path, "demo", std::move(version), std::move(arch)};
    return pipeline->scan_upgrade(new_path, b, orchestrator::ScanOptions{});
  }
};

orchestrator::AnalysisOutput scan_output(std::vector<Finding> findings) {
  orchestrator::AnalysisOutput out;
  out.findings = std::move(findings);
  out.package_name = "demo";
  return out;
}

}  // namespace

TEST_CASE("A matching baseline yields a diff report from an optional-baseline request",
          "[hook][upgrade]") {
  UpgradeHarness h{test::diff_output(digest_of("old bytes"), digest_of("new bytes"))};
  const auto r = h.run();
  REQUIRE(r.result.has_value());
  CHECK_FALSE(r.baseline_fallback.has_value());
  CHECK(r.result->diff.has_value());
  CHECK(r.result->target.kind == ArtifactKind::PackageDiff);
  CHECK(r.result->target.baseline_path == h.old_path.string());
  REQUIRE(h.backend->seen.size() == 1);
  CHECK(h.backend->seen[0].kind == ArtifactKind::PackageDiff);
  CHECK(h.backend->seen[0].baseline_optional);
  CHECK(h.backend->seen[0].baseline_sha256 == digest_of("old bytes"));
}

TEST_CASE("A baseline that is not the installed version is never compared", "[hook][upgrade]") {
  UpgradeHarness h{test::diff_output(digest_of("old bytes"), digest_of("new bytes"))};
  const auto version = h.run("0.9-1");
  REQUIRE(version.result.has_value());
  REQUIRE(version.baseline_fallback.has_value());
  CHECK(version.baseline_fallback->find("version '1.0-1', not the installed version '0.9-1'") !=
        std::string::npos);
  CHECK_FALSE(version.result->diff.has_value());
  CHECK(version.result->target.kind == ArtifactKind::DebPackage);
  CHECK_FALSE(version.result->target.baseline_path.has_value());

  const auto arch = h.run("1.0-1", "arm64");
  REQUIRE(arch.baseline_fallback.has_value());
  CHECK(arch.baseline_fallback->find("built for 'amd64', not 'arm64'") != std::string::npos);
  // Without an expected architecture, the architecture is not compared.
  CHECK_FALSE(h.run("1.0-1", std::nullopt).baseline_fallback.has_value());
}

TEST_CASE("An unusable baseline reported by the backend gives a full scan", "[hook][upgrade]") {
  auto out = scan_output({test::make_finding("AST-NET-001", Severity::High)});
  out.baseline_unusable = "its analysis failed: container_malformed: truncated";
  UpgradeHarness h{std::move(out)};
  const auto r = h.run();
  REQUIRE(r.result.has_value());
  REQUIRE(r.baseline_fallback.has_value());
  CHECK(*r.baseline_fallback ==
        "the cached baseline could not be used: its analysis failed: container_malformed: "
        "truncated");
  CHECK(r.result->assessment.exit_code == ExitCode::High);
  CHECK_FALSE(r.result->diff.has_value());
}

TEST_CASE("Inconsistent optional-baseline replies are protocol violations",
          "[hook][upgrade][failclosed]") {
  SECTION("a diff together with an unusable baseline") {
    auto out = test::diff_output(digest_of("old bytes"), digest_of("new bytes"));
    out.baseline_unusable = "contradiction";
    UpgradeHarness h{std::move(out)};
    const auto r = h.run();
    REQUIRE_FALSE(r.result.has_value());
    CHECK(r.result.error().error.code == ErrorCode::InternalProtocol);
  }
  SECTION("an empty reason") {
    auto out = scan_output({});
    out.baseline_unusable = "";
    UpgradeHarness h{std::move(out)};
    CHECK(h.run().result.error().error.code == ErrorCode::InternalProtocol);
  }
  SECTION("neither a diff nor a reason") {
    UpgradeHarness h{scan_output({})};
    CHECK(h.run().result.error().error.code == ErrorCode::InternalProtocol);
  }
  SECTION("a snapshot of another artifact") {
    UpgradeHarness h{test::diff_output(digest_of("something else"), digest_of("new bytes"))};
    CHECK(h.run().result.error().error.code == ErrorCode::InternalProtocol);
  }
  SECTION("a baseline note for a plain scan") {
    auto out = scan_output({});
    out.baseline_unusable = "not asked for";
    UpgradeHarness h{std::move(out)};
    const auto r = h.pipeline->scan_package(h.new_path, orchestrator::ScanOptions{});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::InternalProtocol);
  }
  SECTION("a baseline note for packguard diff") {
    auto out = test::diff_output(digest_of("old bytes"), digest_of("new bytes"));
    out.baseline_unusable = "not asked for";
    UpgradeHarness h{std::move(out)};
    const auto r = h.pipeline->diff(h.old_path, h.new_path, orchestrator::ScanOptions{});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error.code == ErrorCode::InternalProtocol);
    REQUIRE(h.backend->seen.size() == 1);
    CHECK_FALSE(h.backend->seen[0].baseline_optional);  // diff never tolerates a baseline
  }
}

TEST_CASE("Backend failures of an upgrade fail closed", "[hook][upgrade][failclosed]") {
  UpgradeHarness h{Result<orchestrator::AnalysisOutput>(
      Unexpected<Error>(Error{ErrorCode::IoReadFailed, "backend hiccup"}))};
  const auto r = h.run();
  REQUIRE_FALSE(r.result.has_value());
  CHECK(r.result.error().exit_code() == ExitCode::SecurityAbort);
  CHECK(r.result.error().error.code == ErrorCode::InternalProtocol);
  CHECK_FALSE(r.baseline_fallback.has_value());
}

TEST_CASE("Identical and foreign baselines are scanned without a comparison", "[hook][upgrade]") {
  SECTION("byte-identical files") {
    UpgradeHarness h{scan_output({})};
    test::write_file(h.old_path, "new bytes");
    const auto r = h.run();
    REQUIRE(r.baseline_fallback.has_value());
    CHECK(r.baseline_fallback->find("byte-identical") != std::string::npos);
    REQUIRE(h.backend->seen.size() == 1);
    CHECK(h.backend->seen[0].kind == ArtifactKind::DebPackage);  // a plain scan request
  }
  SECTION("a baseline of another package kind") {
    UpgradeHarness h{scan_output({})};
    h.old_path = h.dir / "demo-1.0-1-x86_64.pkg.tar.zst";
    test::write_file(h.old_path, "arch bytes");
    const auto r = h.run();
    REQUIRE(r.baseline_fallback.has_value());
    CHECK(r.baseline_fallback->find("not a deb package file") != std::string::npos);
  }
  SECTION("an unreadable baseline") {
    UpgradeHarness h{scan_output({})};
    h.old_path = h.dir / "missing_1.0-1_amd64.deb";
    const auto r = h.run();
    REQUIRE(r.baseline_fallback.has_value());
    CHECK(r.baseline_fallback->find("could not be read") != std::string::npos);
  }
  SECTION("no baseline at all is a scan") {
    UpgradeHarness h{scan_output({})};
    const auto r = h.pipeline->scan_upgrade(h.new_path, std::nullopt, orchestrator::ScanOptions{});
    REQUIRE(r.result.has_value());
    CHECK_FALSE(r.baseline_fallback.has_value());
    CHECK(r.result->target.kind == ArtifactKind::DebPackage);
  }
}
