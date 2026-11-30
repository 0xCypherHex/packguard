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
//     `-- Worker B (static analysis)  RO workspace + validated rule pack (IPC)
//            container integrity analyzer + AST script analyzer -> findings
//            (batched WorkerFindings frames) + per-script coverage
//
// Coverage gate: findings are only reported as a completed scan when every
// kind of install-time executable content in the artifact was analysed by
// this build. Phase 3 analyses Debian maintainer scripts, Arch .INSTALL and
// *.install scriptlets and PKGBUILDs; Phase 4B adds Perl maintainer scripts.
// A script that is not a regular file, or whose content the analyzers could
// not fully judge (an interpreter other than a Bourne-family shell or perl,
// unparsable or parser-inconsistent syntax, obfuscated or unverifiable Perl,
// size/nesting limits), remains a gap: the scan then fails closed with
// InternalAnalyzerUnavailable (exit code 2) after the full sandboxed analysis
// has run; the error lists what was not analysed and summarises the
// findings. Such an artifact is never reported as clean.
//
// Phase 4C (`packguard diff <old> <new>`): both packages run through the
// complete Worker A + Worker B analysis, one after the other, each with its
// own workspace and workers. The coverage gate applies to BOTH: a gap in
// either package fails the diff closed (exit 2), and so does any container,
// sandbox or protocol failure of either run. On success analyze() returns
// the two validated snapshots (manifest, findings, coverage, ELF summaries)
// in AnalysisOutput::diff; the supervisor-side diff engine
// (packguard/diff/diff_engine.hpp) compares them. No artifact byte is ever
// read by the supervisor.
//
// Phase 5A (package-manager hooks, ArtifactDescriptor::baseline_optional):
// the baseline is the installed version's cached file and only narrows the
// verdict. When its analysis fails or it has coverage gaps, analyze() still
// analyses the candidate and returns it as a scan with
// AnalysisOutput::baseline_unusable set. Candidate failures and gaps fail
// closed exactly as for a scan; cancellation is never absorbed.
#pragma once

#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/analyzers/coverage.hpp>
#include <packguard/analyzers/elf_summary.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/core/result.hpp>
#include <packguard/ingestion/manifest.hpp>
#include <packguard/orchestrator/pipeline.hpp>
#include <packguard/rules/policy.hpp>
#include <packguard/rules/rule_pack.hpp>
#include <packguard/sandbox/ipc.hpp>
#include <packguard/sandbox/worker_manager.hpp>

namespace packguard::sandbox {

struct BackendConfig {
  rules::Profile profile{rules::Profile::Balanced};
  rules::SandboxSettings sandbox;
  // Parent directory for per-artifact workspaces (default_workspace_base()).
  std::optional<std::filesystem::path> workspace_base;
  // Validated script rules sent to every static-analysis worker. When null,
  // the compiled-in default pack is used.
  std::shared_ptr<const rules::RulePack> rules;
};

// Receives human-readable warnings (sandbox degradations, cleanup problems).
using DiagnosticSink = std::function<void(std::string_view)>;

struct ContainerRun {
  ingestion::PackageManifest manifest;
  std::vector<Finding> findings;  // container and script findings
  std::vector<std::string> warnings;
  // One record per manifest.script_entries item, in the same order.
  std::vector<analyzers::ScriptCoverage> script_coverage;
  // Phase 4C: one record per manifest.elf_candidates item, in the same order.
  std::vector<analyzers::ElfSummaryRecord> elf_summaries{};
};

class SandboxedAnalysisBackend final : public orchestrator::AnalysisBackend {
 public:
  explicit SandboxedAnalysisBackend(BackendConfig config, DiagnosticSink sink = {});

  [[nodiscard]] Result<orchestrator::AnalysisOutput> analyze(
      const orchestrator::ArtifactDescriptor& artifact, const rules::Limits& limits) override;

  // Runs one artifact through Worker A and Worker B, without the coverage
  // gate. `kind` is DebPackage, ArchPackage or Pkgbuild. Fails when the
  // rule pack is invalid (PolicyInvalidValue) or the workers misbehave.
  [[nodiscard]] Result<ContainerRun> run_container_analysis(ArtifactKind kind,
                                                            const std::filesystem::path& path,
                                                            const Sha256Digest& expected_sha256,
                                                            const rules::Limits& limits);

 private:
  // Phase 5A: PackageDiff with baseline_optional (package-manager hooks).
  [[nodiscard]] Result<orchestrator::AnalysisOutput> analyze_upgrade(
      const orchestrator::ArtifactDescriptor& artifact, const rules::Limits& limits);
  void emit(const std::vector<std::string>& warnings) const;
  [[nodiscard]] Result<std::shared_ptr<const rules::RulePack>> rule_pack();

  BackendConfig config_;
  DiagnosticSink sink_;
};

// Install-time executable content that this build cannot analyse by
// construction, decided from the manifest alone (display path plus a short
// description). Phase 3 covers maintainer scripts, .INSTALL, *.install and
// PKGBUILD content; what remains are script entries that are not regular
// files with a stored payload (symlinks, hardlinks, devices, directories).
// The gate itself stays: future content classes are added here.
[[nodiscard]] std::vector<std::string> coverage_gaps(const ingestion::PackageManifest& manifest);

// Scripts the static-analysis worker reported as not fully analysed.
[[nodiscard]] std::vector<std::string> script_coverage_gaps(
    const ingestion::PackageManifest& manifest,
    const std::vector<analyzers::ScriptCoverage>& coverage);

// Supervisor-side check of the worker's coverage report: exactly one record
// per manifest.script_entries item, in order; `Analyzed` only for regular
// entries that are not ELF files; ScriptAnalyzer::Perl only for Debian
// maintainer scripts (control.tar) that Worker A classified as #! scripts.
// InternalProtocol otherwise.
[[nodiscard]] Result<void> validate_script_coverage(
    const ingestion::PackageManifest& manifest,
    const std::vector<analyzers::ScriptCoverage>& coverage);

// Supervisor-side check of the worker's ELF summaries (Phase 4C): exactly one
// record per manifest.elf_candidates item, in order, each consistent with its
// entry (analyzers::elf_summary_problem). InternalProtocol otherwise.
[[nodiscard]] Result<void> validate_elf_summaries(
    const ingestion::PackageManifest& manifest,
    const std::vector<analyzers::ElfSummaryRecord>& summaries);

// Supervisor-side check of worker findings: field bounds (validate_finding),
// at most analyzers::kMaxFindingsPerRule per rule and ipc::kMaxWorkerFindings
// in total, and digest binding (container findings to the artifact or a
// member, script findings to the digest of the script entry they name).
// Phase 4C: a worker never emits Category::Diff findings; those come only
// from the supervisor's diff engine.
[[nodiscard]] Result<void> validate_worker_findings(const std::vector<Finding>& findings,
                                                    const ingestion::PackageManifest& manifest,
                                                    const Sha256Digest& artifact);

// Worker entry points (run inside the sandboxed children).
[[nodiscard]] int ingestion_worker_main(WorkerContext& ctx);
[[nodiscard]] int static_analysis_worker_main(WorkerContext& ctx);

// Checks a worker's sandbox report against the profile and the expected
// identity; returns the warnings to surface.
[[nodiscard]] Result<std::vector<std::string>> check_sandbox_report(
    const ipc::SandboxReport& report, ipc::WorkerRole role, rules::Profile profile,
    const std::optional<Identity>& expected_identity);

}  // namespace packguard::sandbox
