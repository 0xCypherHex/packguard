// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// The privilege-separated analysis backend behind
// orchestrator::AnalysisBackend.
//
//   parent (supervisor)          never parses artifact content
//     |-- Worker A (ingestion)        RW workspace, RO artifact descriptor
//     |      magic bytes, libarchive, bomb guard, blobs, PackageManifest
//     |-- parent validates the manifest
//     `-- Worker B (static analysis)  RO workspace
//            container integrity analyzer -> findings
//
// Coverage gate: findings are only reported as a completed scan when every
// kind of install-time executable content in the artifact was analysed by
// this build. Phase 2 analyses containers but not script content, so an
// artifact that carries maintainer scripts, an .INSTALL scriptlet or a
// PKGBUILD - and every `diff` - fails closed with InternalAnalyzerUnavailable
// (exit code 2) after the full container analysis has run; the error lists
// what was not analysed and summarises the container findings. It never
// reports such an artifact as clean.
#pragma once

#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/finding.hpp>
#include <packguard/core/result.hpp>
#include <packguard/ingestion/manifest.hpp>
#include <packguard/orchestrator/pipeline.hpp>
#include <packguard/rules/policy.hpp>
#include <packguard/sandbox/ipc.hpp>
#include <packguard/sandbox/worker_manager.hpp>

namespace packguard::sandbox {

struct BackendConfig {
  rules::Profile profile{rules::Profile::Balanced};
  rules::SandboxSettings sandbox;
  // Parent directory for per-artifact workspaces (default_workspace_base()).
  std::optional<std::filesystem::path> workspace_base;
};

// Receives human-readable warnings (sandbox degradations, cleanup problems).
using DiagnosticSink = std::function<void(std::string_view)>;

struct ContainerRun {
  ingestion::PackageManifest manifest;
  std::vector<Finding> findings;
  std::vector<std::string> warnings;
};

class SandboxedAnalysisBackend final : public orchestrator::AnalysisBackend {
 public:
  explicit SandboxedAnalysisBackend(BackendConfig config, DiagnosticSink sink = {});

  [[nodiscard]] Result<orchestrator::AnalysisOutput> analyze(
      const orchestrator::ArtifactDescriptor& artifact, const rules::Limits& limits) override;

  // Runs one artifact through Worker A and Worker B, without the coverage
  // gate. `kind` is DebPackage, ArchPackage or Pkgbuild.
  [[nodiscard]] Result<ContainerRun> run_container_analysis(ArtifactKind kind,
                                                            const std::filesystem::path& path,
                                                            const Sha256Digest& expected_sha256,
                                                            const rules::Limits& limits);

 private:
  void emit(const std::vector<std::string>& warnings) const;

  BackendConfig config_;
  DiagnosticSink sink_;
};

// Install-time executable content this build cannot analyse yet, as display
// paths with a short description (Phase 2: every maintainer script, .INSTALL,
// PKGBUILD and *.install file).
[[nodiscard]] std::vector<std::string> coverage_gaps(const ingestion::PackageManifest& manifest);

// Worker entry points (run inside the sandboxed children).
[[nodiscard]] int ingestion_worker_main(WorkerContext& ctx);
[[nodiscard]] int static_analysis_worker_main(WorkerContext& ctx);

// Checks a worker's sandbox report against the profile and the expected
// identity; returns the warnings to surface.
[[nodiscard]] Result<std::vector<std::string>> check_sandbox_report(
    const ipc::SandboxReport& report, ipc::WorkerRole role, rules::Profile profile,
    const std::optional<Identity>& expected_identity);

}  // namespace packguard::sandbox
