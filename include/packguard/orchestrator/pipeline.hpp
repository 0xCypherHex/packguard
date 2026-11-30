// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Scan orchestration. The pipeline runs in the (possibly privileged) parent
// process and therefore never parses artifact contents itself. It:
//
//   1. validates and classifies the target by file name / directory layout;
//   2. streams the artifact through SHA-256 (hashing is not parsing);
//   3. hands an ArtifactDescriptor to an AnalysisBackend — the boundary
//      behind which sandboxed, unprivileged workers parse hostile input;
//   4. re-validates everything the backend returns (it is untrusted output);
//   5. applies the policy: allowlist, scoring, verdict, exit code.
//
// If no backend is available the pipeline fails closed with
// InternalAnalyzerUnavailable (exit 2). It never reports an artifact as
// clean without analysing it. The production backend is
// sandbox::SandboxedAnalysisBackend (packguard/sandbox/backend.hpp).
#pragma once

#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <packguard/core/artifact.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/core/result.hpp>
#include <packguard/core/sha256.hpp>
#include <packguard/diff/diff_engine.hpp>
#include <packguard/reporting/report.hpp>
#include <packguard/rules/policy.hpp>

namespace packguard::orchestrator {

struct ArtifactDescriptor {
  ArtifactKind kind{ArtifactKind::DebPackage};
  // DebPackage/ArchPackage: the package file. Pkgbuild: the build directory
  // or a lone PKGBUILD file (sha256 is the digest of the PKGBUILD).
  // PackageDiff: the new package.
  std::filesystem::path path;
  Sha256Digest sha256;
  // PackageDiff only: the old package and the kind shared by both packages.
  std::optional<std::filesystem::path> baseline_path;
  std::optional<Sha256Digest> baseline_sha256;
  std::optional<ArtifactKind> package_kind;
  // Phase 5A (hooks): the baseline is an optimisation, not a requirement.
  // When it cannot be analysed or has coverage gaps the backend still
  // analyses the candidate and returns it as a scan (findings and
  // package_name, no `diff`) with AnalysisOutput::baseline_unusable set.
  // Candidate failures keep failing the request. Never set by `packguard
  // diff`, which fails closed on either side.
  bool baseline_optional{false};
};

struct AnalysisOutput {
  // Package scans: the findings. Diffs: empty (see `diff`).
  std::vector<Finding> findings;
  // Package scans: the package. Diffs: the candidate (new) package.
  std::optional<std::string> package_name;
  // PackageDiff only (Phase 4C): both complete package analyses. The
  // pipeline re-validates them and runs the supervisor-side diff engine.
  std::optional<diff::SnapshotPair> diff{};
  // Phase 5A: only for a PackageDiff with baseline_optional, and then only
  // without `diff`: why the baseline was not used. `findings` and
  // `package_name` are then the candidate's scan results.
  std::optional<std::string> baseline_unusable{};
};

// Boundary to the analysis engine. Implementations must perform all parsing
// of artifact contents in an isolated, unprivileged worker and translate any
// worker failure into an Error of category Container, Sandbox, Timeout or
// Internal so that the scan fails closed.
class AnalysisBackend {
 public:
  AnalysisBackend() = default;
  AnalysisBackend(const AnalysisBackend&) = delete;
  AnalysisBackend& operator=(const AnalysisBackend&) = delete;
  AnalysisBackend(AnalysisBackend&&) = delete;
  AnalysisBackend& operator=(AnalysisBackend&&) = delete;
  virtual ~AnalysisBackend() = default;

  [[nodiscard]] virtual Result<AnalysisOutput> analyze(const ArtifactDescriptor& artifact,
                                                       const rules::Limits& limits) = 0;
};

struct ScanOptions {
  bool interactive{false};
};

using ScanResult = Result<reporting::ScanReport, reporting::ErrorReport>;

// Phase 5A (package-manager hooks): the installed version that a candidate
// package replaces, as a cached package file. The hook only offers a file
// that passed its trust checks (orchestrator/package_cache.hpp).
struct UpgradeBaseline {
  std::filesystem::path path;               // cached package file of the installed version
  std::string package;                      // the package name both files must carry
  std::string version;                      // the installed version, epoch included
  std::optional<std::string> architecture;  // the installed architecture, when known
};

struct UpgradeResult {
  ScanResult result;
  // Set when a baseline was offered but not used; `result` is then a full
  // scan of the candidate, never a diff.
  std::optional<std::string> baseline_fallback;
};

// Classifies a package path by file name. CliUnsupportedArtifact otherwise.
[[nodiscard]] Result<ArtifactKind> classify_package_path(const std::filesystem::path& path);

class Pipeline {
 public:
  // `backend` may be null, in which case every scan fails closed.
  Pipeline(rules::Policy policy, std::unique_ptr<AnalysisBackend> backend);

  [[nodiscard]] const rules::Policy& policy() const noexcept { return policy_; }
  [[nodiscard]] bool has_backend() const noexcept { return backend_ != nullptr; }

  // `packguard scan <path>` — a .deb or .pkg.tar.* file.
  [[nodiscard]] ScanResult scan_package(const std::filesystem::path& path,
                                        const ScanOptions& options);

  // `packguard scan-pkgbuild <dir>` — a directory containing PKGBUILD, or a
  // PKGBUILD file itself (which must be a regular file, never a symlink).
  [[nodiscard]] ScanResult scan_pkgbuild(const std::filesystem::path& directory,
                                         const ScanOptions& options);

  // `packguard diff <old> <new>` — two packages of the same kind. Both are
  // analysed completely (coverage gate included); the verdict and exit code
  // come from the findings the new package introduces (added or escalated),
  // while pre-existing and resolved findings stay in the report.
  [[nodiscard]] ScanResult diff(const std::filesystem::path& old_path,
                                const std::filesystem::path& new_path, const ScanOptions& options);

  // Phase 5A, `packguard scan-hook`: audits the package file `candidate`.
  // Without a baseline this is scan_package(). With one, the candidate is
  // compared with it (diff semantics: only what the candidate introduces
  // decides the verdict) — but only when the baseline is a package of the
  // same kind with a different digest, analyses completely (no failure, no
  // coverage gap) and is exactly the expected package, version and
  // architecture, and the candidate carries the same package name.
  // Otherwise the result is a full scan of the candidate and
  // baseline_fallback says why. Candidate failures always fail closed.
  [[nodiscard]] UpgradeResult scan_upgrade(const std::filesystem::path& candidate,
                                           const std::optional<UpgradeBaseline>& baseline,
                                           const ScanOptions& options);

 private:
  [[nodiscard]] ScanResult run(const ArtifactDescriptor& artifact, reporting::TargetInfo target,
                               const ScanOptions& options);
  [[nodiscard]] ScanResult finish_scan(std::vector<Finding> findings,
                                       std::optional<std::string> package_name,
                                       reporting::TargetInfo target, const ScanOptions& options);
  [[nodiscard]] ScanResult finish_diff(const ArtifactDescriptor& artifact, AnalysisOutput output,
                                       reporting::TargetInfo target, const ScanOptions& options);
  [[nodiscard]] UpgradeResult finish_upgrade(const ArtifactDescriptor& artifact,
                                             const UpgradeBaseline& baseline, AnalysisOutput output,
                                             reporting::TargetInfo target,
                                             const ScanOptions& options);
  [[nodiscard]] reporting::ErrorReport make_error(
      Error error, std::optional<reporting::TargetInfo> target) const;

  rules::Policy policy_;
  std::unique_ptr<AnalysisBackend> backend_;
};

}  // namespace packguard::orchestrator
