// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// End-to-end: the sandboxed backend (Worker A + Worker B) over the
// adversarial corpus, through the coverage gate and the Phase 1 pipeline.

#include <algorithm>
#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <tuple>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/orchestrator/pipeline.hpp>
#include <packguard/sandbox/backend.hpp>

#include "integration_support.hpp"

using namespace packguard;
using namespace packguard::sandbox;
namespace fs = std::filesystem;

namespace {

const fs::path& corpus_dir() {
  static test::TempDir dir;
  static const bool written = [] {
    test::write_corpus(dir.path());
    const fs::path clean = dir / "pkgbuild-clean";
    fs::create_directory(clean);
    test::write_file(clean / "PKGBUILD", "pkgname=packguard-fixture\npkgver=1.0\n");
    test::write_file(clean / "fix.patch", "--- a\n+++ b\n");
    const fs::path escape = dir / "pkgbuild-escape";
    fs::create_directory(escape);
    test::write_file(escape / "PKGBUILD", "pkgname=packguard-fixture\n");
    fs::create_symlink("/etc/shadow", escape / "fix.patch");
    const fs::path linked = dir / "pkgbuild-symlinked";
    fs::create_directory(linked);
    test::write_file(linked / "real", "pkgname=x\n");
    fs::create_symlink("real", linked / "PKGBUILD");
    for (const auto& d : {dir.path(), clean, escape, linked}) {
      fs::permissions(d, fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec |
                             fs::perms::others_read | fs::perms::others_exec);
    }
    return true;
  }();
  static_cast<void>(written);
  return dir.path();
}

struct Backend {
  explicit Backend(rules::Profile profile = rules::Profile::Balanced) {
    BackendConfig config;
    config.profile = profile;
    config.sandbox = test::test_sandbox_settings();
    config.workspace_base = workspaces.path();
    backend = std::make_unique<SandboxedAnalysisBackend>(
        std::move(config), [this](std::string_view w) { warnings.emplace_back(w); });
  }

  Result<ContainerRun> run(const std::string& name, ArtifactKind kind) {
    const fs::path path = corpus_dir() / name;
    const Sha256Digest digest =
        kind == ArtifactKind::Pkgbuild
            ? sha256_file(fs::is_directory(path) ? path / "PKGBUILD" : path).value()
            : sha256_file(path).value();
    return backend->run_container_analysis(kind, path, digest, rules::Limits{});
  }

  [[nodiscard]] bool workspaces_empty() const { return fs::is_empty(workspaces.path()); }

  test::TempDir workspaces;
  std::vector<std::string> warnings;
  std::unique_ptr<SandboxedAnalysisBackend> backend;
};

std::map<std::string, std::size_t> rule_counts(const std::vector<Finding>& findings) {
  std::map<std::string, std::size_t> out;
  for (const Finding& f : findings) {
    ++out[f.rule_id];
  }
  return out;
}

ArtifactKind kind_of(const std::string& name) {
  return name.ends_with(".deb") ? ArtifactKind::DebPackage : ArtifactKind::ArchPackage;
}

}  // namespace

TEST_CASE("Every container threat class is detected through the sandbox", "[backend][corpus]") {
  const std::map<std::string, std::map<std::string, std::size_t>> expected = {
      {"clean.deb", {}},
      {"clean-zstd.deb", {}},
      {"clean-gzip.deb", {}},
      {"zipslip.deb", {{"CONT-ZIPSLIP-001", 4}}},
      {"shadow.deb", {{"CONT-SHADOW-001", 1}}},
      {"device.deb", {{"CONT-DEV-001", 3}}},
      {"disguised-elf.deb", {{"CONT-MAGIC-001", 1}}},
      {"polyglot.deb", {{"CONT-POLYGLOT-001", 2}}},
      {"clean.pkg.tar.zst", {}},
      {"clean.pkg.tar.xz", {}},
      {"clean.pkg.tar.gz", {}},
      {"clean.pkg.tar", {}},
      {"zipslip.pkg.tar.zst", {{"CONT-ZIPSLIP-001", 4}}},
      {"shadow.pkg.tar.zst", {{"CONT-SHADOW-001", 1}}},
      {"device.pkg.tar.zst", {{"CONT-DEV-001", 3}}},
      {"disguised-elf.pkg.tar.zst", {{"CONT-MAGIC-001", 1}}},
      {"mislabeled.pkg.tar.zst", {{"CONT-MAGIC-001", 1}}},
  };
  Backend b;
  for (const auto& [name, rules] : expected) {
    INFO(name);
    auto run = b.run(name, kind_of(name));
    REQUIRE(run.has_value());
    CHECK(rule_counts(run->findings) == rules);
    CHECK(run->manifest.metadata.name == "packguard-fixture");
    for (const Finding& f : run->findings) {
      CHECK(f.artifact_sha256 == sha256_file(corpus_dir() / name).value());
    }
    CHECK(b.workspaces_empty());
  }
}

TEST_CASE("Decompression bombs abort the scan with exit code 2", "[backend][bomb][failclosed]") {
  Backend b;
  for (const char* name : {"bomb.deb", "bomb.pkg.tar.zst"}) {
    INFO(name);
    auto run = b.run(name, kind_of(name));
    REQUIRE_FALSE(run.has_value());
    CHECK(run.error().code == ErrorCode::ContainerDecompressionBomb);
    CHECK(run.error().message.find("CONT-BOMB-001") != std::string::npos);
    CHECK(exit_code_for(run.error()) == ExitCode::SecurityAbort);
    CHECK(b.workspaces_empty());
  }
  auto elf = b.run("elf-named.deb", ArtifactKind::DebPackage);
  REQUIRE_FALSE(elf.has_value());
  CHECK(elf.error().code == ErrorCode::ContainerMalformed);
  CHECK(b.workspaces_empty());
}

TEST_CASE("PKGBUILD directories are ingested and analysed in the sandbox", "[backend][pkgbuild]") {
  Backend b;
  auto clean = b.run("pkgbuild-clean", ArtifactKind::Pkgbuild);
  REQUIRE(clean.has_value());
  CHECK(clean->findings.empty());
  CHECK(clean->manifest.metadata.name == "packguard-fixture");
  auto escape = b.run("pkgbuild-escape", ArtifactKind::Pkgbuild);
  REQUIRE(escape.has_value());
  CHECK(rule_counts(escape->findings) ==
        std::map<std::string, std::size_t>{{"CONT-ZIPSLIP-001", 1}});
  auto linked =
      b.backend->run_container_analysis(ArtifactKind::Pkgbuild, corpus_dir() / "pkgbuild-symlinked",
                                        test::digest_of("pkgname=x\n"), rules::Limits{});
  REQUIRE_FALSE(linked.has_value());
  CHECK(linked.error().code == ErrorCode::ContainerMalformed);
  CHECK(b.workspaces_empty());
}

TEST_CASE("A swapped artifact (digest mismatch) fails closed", "[backend][failclosed]") {
  Backend b;
  auto r = b.backend->run_container_analysis(ArtifactKind::DebPackage, corpus_dir() / "clean.deb",
                                             test::digest_of("not the file"), rules::Limits{});
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::ContainerMalformed);
  CHECK(b.workspaces_empty());
}

TEST_CASE("The coverage gate never reports unanalysed scripts as clean",
          "[backend][coverage][failclosed]") {
  Backend b;
  const auto analyze = [&](const std::string& name, ArtifactKind kind) {
    orchestrator::ArtifactDescriptor d;
    d.kind = kind;
    d.path = corpus_dir() / name;
    d.sha256 = sha256_file(kind == ArtifactKind::Pkgbuild ? d.path / "PKGBUILD" : d.path).value();
    return b.backend->analyze(d, rules::Limits{});
  };
  auto clean = analyze("clean.deb", ArtifactKind::DebPackage);
  REQUIRE(clean.has_value());
  CHECK(clean->findings.empty());
  CHECK(clean->package_name == "packguard-fixture");

  for (const auto& [name, kind, gap] :
       {std::tuple{"postinst.deb", ArtifactKind::DebPackage, "control/postinst"},
        std::tuple{"install.pkg.tar.zst", ArtifactKind::ArchPackage, ".INSTALL"},
        std::tuple{"pkgbuild-clean", ArtifactKind::Pkgbuild, "PKGBUILD"}}) {
    INFO(name);
    auto r = analyze(name, kind);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::InternalAnalyzerUnavailable);
    CHECK(r.error().message.find(gap) != std::string::npos);
    CHECK(r.error().message.find("NOT fully verified") != std::string::npos);
  }

  orchestrator::ArtifactDescriptor diff;
  diff.kind = ArtifactKind::PackageDiff;
  diff.package_kind = ArtifactKind::DebPackage;
  diff.path = corpus_dir() / "zipslip.deb";
  diff.sha256 = sha256_file(diff.path).value();
  diff.baseline_path = corpus_dir() / "clean.deb";
  diff.baseline_sha256 = sha256_file(*diff.baseline_path).value();
  auto d = b.backend->analyze(diff, rules::Limits{});
  REQUIRE_FALSE(d.has_value());
  CHECK(d.error().code == ErrorCode::InternalAnalyzerUnavailable);
  CHECK(d.error().message.find("CONT-ZIPSLIP-001") != std::string::npos);
  CHECK(b.workspaces_empty());
}

TEST_CASE("The pipeline runs end-to-end with exact exit codes", "[backend][pipeline]") {
  const auto scan = [](const std::string& name, rules::Policy policy = {}) {
    policy.sandbox = test::test_sandbox_settings();
    BackendConfig config;
    config.profile = policy.profile;
    config.sandbox = policy.sandbox;
    orchestrator::Pipeline pipeline{policy, std::make_unique<SandboxedAnalysisBackend>(config)};
    return pipeline.scan_package(corpus_dir() / name, orchestrator::ScanOptions{});
  };
  const std::map<std::string, ExitCode> expected = {
      {"clean.deb", ExitCode::Clean},
      {"clean.pkg.tar.zst", ExitCode::Clean},
      {"zipslip.deb", ExitCode::Critical},
      {"shadow.pkg.tar.zst", ExitCode::Critical},
      {"device.deb", ExitCode::Critical},
      {"disguised-elf.deb", ExitCode::High},
      {"polyglot.deb", ExitCode::High},
      {"bomb.deb", ExitCode::SecurityAbort},
      {"postinst.deb", ExitCode::SecurityAbort},
      {"elf-named.deb", ExitCode::SecurityAbort},
  };
  for (const auto& [name, code] : expected) {
    INFO(name);
    auto r = scan(name);
    const ExitCode got = r.has_value() ? r->assessment.exit_code : r.error().exit_code();
    CHECK(got == code);
  }

  // Strict profile: the host's isolation is complete or the scan fails closed.
  rules::Policy strict;
  strict.profile = rules::Profile::Strict;
  auto s = scan("zipslip.deb", strict);
  if (test::host_supports_userns() && test::host_supports_landlock()) {
    REQUIRE(s.has_value());
    CHECK(s->assessment.verdict == rules::Verdict::Block);
  } else {
    REQUIRE_FALSE(s.has_value());
    CHECK(s.error().exit_code() == ExitCode::SecurityAbort);
  }

  // Hash-pinned allowlist entries suppress container findings.
  rules::Policy allow;
  allow.allowlist.push_back(rules::AllowlistEntry{
      "CONT-MAGIC-001", sha256_file(corpus_dir() / "disguised-elf.deb").value(),
      std::string("packguard-fixture"), "reviewed"});
  auto suppressed = scan("disguised-elf.deb", allow);
  REQUIRE(suppressed.has_value());
  CHECK(suppressed->assessment.exit_code == ExitCode::Clean);
  CHECK(suppressed->assessment.counts.suppressed == 1);
  CHECK(suppressed->target.package_name == "packguard-fixture");
}
