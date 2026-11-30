// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <sys/stat.h>

#include <string>
#include <utility>

#include <packguard/core/exit_codes.hpp>
#include <packguard/core/file_io.hpp>
#include <packguard/orchestrator/pipeline.hpp>
#include <packguard/rules/scorer.hpp>

namespace packguard::orchestrator {
namespace fs = std::filesystem;

namespace {

constexpr std::string_view kPkgbuildName = "PKGBUILD";
constexpr std::uint64_t kMaxPkgbuildBytes = 16ULL * 1024ULL * 1024ULL;

Unexpected<reporting::ErrorReport> fail_scan(reporting::ErrorReport report) {
  return Unexpected<reporting::ErrorReport>(std::move(report));
}

// A package larger than the extraction budget cannot be analysed within
// policy limits: treat it as a container limit violation (fail closed).
Error map_hash_error(Error e) {
  if (e.code == ErrorCode::IoTooLarge) {
    e.code = ErrorCode::ContainerLimitExceeded;
  }
  return e;
}

}  // namespace

Result<ArtifactKind> classify_package_path(const fs::path& path) {
  const std::string name = path.filename().string();
  const auto kind = classify_package_filename(name);
  if (!kind.has_value()) {
    return fail(ErrorCode::CliUnsupportedArtifact,
                path.string() +
                    ": unsupported artifact; expected a Debian package (*.deb) or an Arch "
                    "package (*.pkg.tar, *.pkg.tar.zst, *.pkg.tar.xz, ...)");
  }
  return *kind;
}

Pipeline::Pipeline(rules::Policy policy, std::unique_ptr<AnalysisBackend> backend)
    : policy_(std::move(policy)), backend_(std::move(backend)) {}

reporting::ErrorReport Pipeline::make_error(Error error,
                                            std::optional<reporting::TargetInfo> target) const {
  return reporting::ErrorReport{std::move(error), std::move(target), policy_.source};
}

ScanResult Pipeline::scan_package(const fs::path& path, const ScanOptions& options) {
  auto kind = classify_package_path(path);
  if (!kind) {
    return fail_scan(make_error(std::move(kind).error(), std::nullopt));
  }
  reporting::TargetInfo target;
  target.path = path.string();
  target.kind = *kind;

  auto digest = sha256_file(path, policy_.limits.max_extracted_bytes);
  if (!digest) {
    return fail_scan(make_error(map_hash_error(std::move(digest).error()), target));
  }
  target.sha256 = *digest;

  ArtifactDescriptor artifact;
  artifact.kind = *kind;
  artifact.path = path;
  artifact.sha256 = *digest;
  return run(artifact, std::move(target), options);
}

ScanResult Pipeline::scan_pkgbuild(const fs::path& directory, const ScanOptions& options) {
  reporting::TargetInfo target;
  target.path = directory.string();
  target.kind = ArtifactKind::Pkgbuild;

  // A lone PKGBUILD file is accepted as well as a build directory. It must be
  // a regular file: a symlink named PKGBUILD is an attack, not a usage error.
  struct stat lst {};
  if (directory.filename() == kPkgbuildName && ::lstat(directory.c_str(), &lst) == 0 &&
      !S_ISDIR(lst.st_mode)) {
    auto fd = open_regular_file(directory, SymlinkPolicy::Refuse);
    if (!fd) {
      Error e = std::move(fd).error();
      if (e.code == ErrorCode::IoNotRegularFile) {
        e = Error{ErrorCode::ContainerMalformed,
                  directory.string() +
                      ": PKGBUILD must be a regular file, not a symlink, directory or device"};
      }
      return fail_scan(make_error(std::move(e), target));
    }
    auto digest = sha256_fd(fd->get(), kMaxPkgbuildBytes);
    if (!digest) {
      Error e = map_hash_error(std::move(digest).error());
      e.message = directory.string() + ": " + e.message;
      return fail_scan(make_error(std::move(e), target));
    }
    target.sha256 = *digest;
    ArtifactDescriptor artifact;
    artifact.kind = ArtifactKind::Pkgbuild;
    artifact.path = directory;
    artifact.sha256 = *digest;
    return run(artifact, std::move(target), options);
  }

  auto dir_fd = open_directory(directory);
  if (!dir_fd) {
    return fail_scan(make_error(std::move(dir_fd).error(), target));
  }
  const fs::path pkgbuild_path = directory / kPkgbuildName;
  auto fd = open_regular_file_at(dir_fd->get(), std::string(kPkgbuildName), pkgbuild_path,
                                 SymlinkPolicy::Refuse);
  if (!fd) {
    Error e = std::move(fd).error();
    if (e.code == ErrorCode::IoNotRegularFile) {
      // A PKGBUILD that is a symlink, FIFO or device is an attack on the
      // scanner (e.g. pointing at /etc/shadow), not a usage mistake.
      e = Error{ErrorCode::ContainerMalformed,
                pkgbuild_path.string() +
                    ": PKGBUILD must be a regular file, not a symlink, "
                    "directory or device"};
    }
    return fail_scan(make_error(std::move(e), target));
  }
  auto digest = sha256_fd(fd->get(), kMaxPkgbuildBytes);
  if (!digest) {
    Error e = map_hash_error(std::move(digest).error());
    e.message = pkgbuild_path.string() + ": " + e.message;
    return fail_scan(make_error(std::move(e), target));
  }
  target.sha256 = *digest;

  ArtifactDescriptor artifact;
  artifact.kind = ArtifactKind::Pkgbuild;
  artifact.path = directory;
  artifact.sha256 = *digest;
  return run(artifact, std::move(target), options);
}

ScanResult Pipeline::diff(const fs::path& old_path, const fs::path& new_path,
                          const ScanOptions& options) {
  auto old_kind = classify_package_path(old_path);
  if (!old_kind) {
    return fail_scan(make_error(std::move(old_kind).error(), std::nullopt));
  }
  auto new_kind = classify_package_path(new_path);
  if (!new_kind) {
    return fail_scan(make_error(std::move(new_kind).error(), std::nullopt));
  }

  reporting::TargetInfo target;
  target.path = new_path.string();
  target.kind = ArtifactKind::PackageDiff;
  target.baseline_path = old_path.string();

  if (*old_kind != *new_kind) {
    return fail_scan(make_error(
        Error{ErrorCode::CliInvalidArgument, "cannot diff a " + std::string(to_string(*old_kind)) +
                                                 " package against a " +
                                                 std::string(to_string(*new_kind)) + " package"},
        target));
  }

  auto old_digest = sha256_file(old_path, policy_.limits.max_extracted_bytes);
  if (!old_digest) {
    return fail_scan(make_error(map_hash_error(std::move(old_digest).error()), target));
  }
  target.baseline_sha256 = *old_digest;
  auto new_digest = sha256_file(new_path, policy_.limits.max_extracted_bytes);
  if (!new_digest) {
    return fail_scan(make_error(map_hash_error(std::move(new_digest).error()), target));
  }
  target.sha256 = *new_digest;

  ArtifactDescriptor artifact;
  artifact.kind = ArtifactKind::PackageDiff;
  artifact.path = new_path;
  artifact.sha256 = *new_digest;
  artifact.baseline_path = old_path;
  artifact.baseline_sha256 = *old_digest;
  artifact.package_kind = *new_kind;
  return run(artifact, std::move(target), options);
}

ScanResult Pipeline::run(const ArtifactDescriptor& artifact, reporting::TargetInfo target,
                         const ScanOptions& options) {
  if (!backend_) {
    return fail_scan(make_error(
        Error{ErrorCode::InternalAnalyzerUnavailable,
              "no sandboxed analysis backend is available in this build; '" +
                  artifact.path.string() + "' was NOT analysed and must not be treated as safe"},
        std::move(target)));
  }

  auto output = backend_->analyze(artifact, policy_.limits);
  if (!output) {
    Error e = std::move(output).error();
    // Backend failures are worker failures: they must always fail closed
    // with exit 2, whatever category the backend chose.
    if (exit_code_for(e) != ExitCode::SecurityAbort) {
      e = Error{ErrorCode::InternalProtocol, "analysis backend failed: " + e.describe()};
    }
    return fail_scan(make_error(std::move(e), std::move(target)));
  }

  if (const auto& name = output->package_name;
      name.has_value() && !rules::is_valid_package_name(*name)) {
    return fail_scan(make_error(
        Error{ErrorCode::InternalProtocol, "analysis backend reported an invalid package name"},
        std::move(target)));
  }

  // Phase 5A: only scan_upgrade() asks for an optional baseline; run() never
  // does, so a baseline note here is a protocol violation.
  if (output->baseline_unusable.has_value()) {
    return fail_scan(make_error(Error{ErrorCode::InternalProtocol,
                                      "analysis backend reported an unusable baseline for a "
                                      "request without an optional baseline"},
                                std::move(target)));
  }
  if (artifact.kind == ArtifactKind::PackageDiff) {
    return finish_diff(artifact, std::move(*output), std::move(target), options);
  }
  if (output->diff.has_value()) {
    return fail_scan(make_error(
        Error{ErrorCode::InternalProtocol, "analysis backend returned diff data for a scan"},
        std::move(target)));
  }
  return finish_scan(std::move(output->findings), std::move(output->package_name),
                     std::move(target), options);
}

ScanResult Pipeline::finish_scan(std::vector<Finding> findings,
                                 std::optional<std::string> package_name,
                                 reporting::TargetInfo target, const ScanOptions& options) {
  rules::ScoringOptions scoring;
  scoring.interactive = options.interactive;
  scoring.package_name = package_name;
  auto assessment = rules::assess(std::move(findings), policy_, scoring);
  if (!assessment) {
    return fail_scan(make_error(std::move(assessment).error(), std::move(target)));
  }
  target.package_name = std::move(package_name);
  return reporting::ScanReport{std::move(target), policy_.source, std::move(*assessment)};
}

// --- Phase 5A: upgrades seen by the package-manager hooks ---------------------------------

UpgradeResult Pipeline::scan_upgrade(const fs::path& candidate,
                                     const std::optional<UpgradeBaseline>& baseline,
                                     const ScanOptions& options) {
  if (!baseline.has_value()) {
    return UpgradeResult{scan_package(candidate, options), std::nullopt};
  }
  auto kind = classify_package_path(candidate);
  if (!kind) {
    return UpgradeResult{fail_scan(make_error(std::move(kind).error(), std::nullopt)),
                         std::nullopt};
  }
  reporting::TargetInfo target;
  target.path = candidate.string();
  target.kind = *kind;
  auto digest = sha256_file(candidate, policy_.limits.max_extracted_bytes);
  if (!digest) {
    return UpgradeResult{fail_scan(make_error(map_hash_error(std::move(digest).error()), target)),
                         std::nullopt};
  }
  target.sha256 = *digest;

  ArtifactDescriptor scan_artifact;
  scan_artifact.kind = *kind;
  scan_artifact.path = candidate;
  scan_artifact.sha256 = *digest;
  // Every reason not to compare ends in a full scan of the candidate.
  const auto full_scan = [&](std::string reason) {
    return UpgradeResult{run(scan_artifact, target, options), std::move(reason)};
  };

  const auto base_kind = classify_package_path(baseline->path);
  if (!base_kind || *base_kind != *kind) {
    return full_scan("the cached baseline is not a " + std::string(to_string(*kind)) +
                     " package file");
  }
  auto base_digest = sha256_file(baseline->path, policy_.limits.max_extracted_bytes);
  if (!base_digest) {
    return full_scan("the cached baseline could not be read: " + base_digest.error().describe());
  }
  if (*base_digest == *digest) {
    // A diff of a file against itself would hide every finding.
    return full_scan("the cached baseline is byte-identical to the candidate");
  }
  if (!backend_) {
    return UpgradeResult{run(scan_artifact, target, options), std::nullopt};  // fails closed
  }

  ArtifactDescriptor artifact;
  artifact.kind = ArtifactKind::PackageDiff;
  artifact.path = candidate;
  artifact.sha256 = *digest;
  artifact.baseline_path = baseline->path;
  artifact.baseline_sha256 = *base_digest;
  artifact.package_kind = *kind;
  artifact.baseline_optional = true;
  auto output = backend_->analyze(artifact, policy_.limits);
  if (!output) {
    Error e = std::move(output).error();
    if (exit_code_for(e) != ExitCode::SecurityAbort) {
      e = Error{ErrorCode::InternalProtocol, "analysis backend failed: " + e.describe()};
    }
    return UpgradeResult{fail_scan(make_error(std::move(e), std::move(target))), std::nullopt};
  }
  return finish_upgrade(artifact, *baseline, std::move(*output), std::move(target), options);
}

UpgradeResult Pipeline::finish_upgrade(const ArtifactDescriptor& artifact,
                                       const UpgradeBaseline& baseline, AnalysisOutput output,
                                       reporting::TargetInfo target, const ScanOptions& options) {
  const auto protocol = [&](std::string message) {
    return UpgradeResult{
        fail_scan(make_error(Error{ErrorCode::InternalProtocol, std::move(message)}, target)),
        std::nullopt};
  };
  if (const auto& name = output.package_name;
      name.has_value() && !rules::is_valid_package_name(*name)) {
    return protocol("analysis backend reported an invalid package name");
  }

  // The backend could not use the baseline: it analysed the candidate alone.
  if (output.baseline_unusable.has_value()) {
    if (output.diff.has_value() || output.baseline_unusable->empty()) {
      return protocol("analysis backend returned an inconsistent unusable-baseline reply");
    }
    std::string reason =
        "the cached baseline could not be used: " + output.baseline_unusable->substr(0, 2048);
    return UpgradeResult{finish_scan(std::move(output.findings), std::move(output.package_name),
                                     std::move(target), options),
                         std::move(reason)};
  }

  // Both analyses: the invariants finish_diff() relies on, checked before the
  // identity of the two packages is compared with what the hook expects.
  if (!output.diff.has_value() || !output.findings.empty() ||
      !artifact.baseline_sha256.has_value() || !artifact.package_kind.has_value()) {
    return protocol("analysis backend did not return both package analyses for the upgrade");
  }
  diff::SnapshotPair& pair = *output.diff;
  if (auto r = diff::validate_snapshot(pair.baseline, *artifact.baseline_sha256,
                                       policy_.limits.max_extracted_bytes);
      !r) {
    return protocol("baseline (installed) package: " + r.error().message);
  }
  if (auto r = diff::validate_snapshot(pair.candidate, artifact.sha256,
                                       policy_.limits.max_extracted_bytes);
      !r) {
    return protocol("candidate (new) package: " + r.error().message);
  }
  if (output.package_name != pair.candidate.manifest.metadata.name) {
    return protocol("analysis backend reported a package name the candidate manifest lacks");
  }

  const ingestion::PackageMetadata& base = pair.baseline.manifest.metadata;
  const ingestion::PackageMetadata& cand = pair.candidate.manifest.metadata;
  const auto shown = [](const std::optional<std::string>& v) {
    return v.has_value() ? "'" + v->substr(0, 256) + "'" : std::string("(none)");
  };
  std::optional<std::string> mismatch;
  if (base.name != baseline.package) {
    mismatch =
        "the cached baseline is package " + shown(base.name) + ", not '" + baseline.package + "'";
  } else if (base.version != baseline.version) {
    mismatch = "the cached baseline is version " + shown(base.version) +
               ", not the installed version '" + baseline.version + "'";
  } else if (baseline.architecture.has_value() && base.architecture != baseline.architecture) {
    mismatch = "the cached baseline is built for " + shown(base.architecture) + ", not '" +
               *baseline.architecture + "'";
  } else if (cand.name != baseline.package) {
    mismatch = "the candidate is package " + shown(cand.name) + ", not '" + baseline.package + "'";
  }
  if (mismatch.has_value()) {
    return UpgradeResult{finish_scan(std::move(pair.candidate.findings),
                                     std::move(output.package_name), std::move(target), options),
                         std::move(mismatch)};
  }

  target.kind = ArtifactKind::PackageDiff;
  target.baseline_path = baseline.path.string();
  target.baseline_sha256 = *artifact.baseline_sha256;
  return UpgradeResult{finish_diff(artifact, std::move(output), std::move(target), options),
                       std::nullopt};
}

ScanResult Pipeline::finish_diff(const ArtifactDescriptor& artifact, AnalysisOutput output,
                                 reporting::TargetInfo target, const ScanOptions& options) {
  const auto protocol = [&](std::string message) {
    return fail_scan(
        make_error(Error{ErrorCode::InternalProtocol, std::move(message)}, std::move(target)));
  };
  // The backend's results are untrusted input to the supervisor: check every
  // invariant the diff engine relies on before comparing anything.
  if (!output.diff.has_value() || !output.findings.empty() ||
      output.baseline_unusable.has_value() || !artifact.baseline_sha256.has_value() ||
      !artifact.package_kind.has_value()) {
    return protocol("analysis backend did not return both package analyses for the diff");
  }
  const diff::SnapshotPair& pair = *output.diff;
  if (auto r = diff::validate_snapshot(pair.baseline, *artifact.baseline_sha256,
                                       policy_.limits.max_extracted_bytes);
      !r) {
    return protocol("baseline (old) package: " + r.error().message);
  }
  if (auto r =
          diff::validate_snapshot(pair.candidate, artifact.sha256, policy_.limits.max_extracted_bytes);
      !r) {
    return protocol("candidate (new) package: " + r.error().message);
  }
  const ingestion::PackageFormat expected = *artifact.package_kind == ArtifactKind::ArchPackage
                                                ? ingestion::PackageFormat::Arch
                                                : ingestion::PackageFormat::Deb;
  if (pair.baseline.manifest.format != expected || pair.candidate.manifest.format != expected) {
    return protocol("analysis backend returned a manifest of another package format");
  }
  if (output.package_name != pair.candidate.manifest.metadata.name) {
    return protocol("analysis backend reported a package name the candidate manifest lacks");
  }

  diff::DiffResult result = diff::compare(pair.baseline, pair.candidate);

  rules::ScoringOptions candidate;
  candidate.interactive = options.interactive;
  candidate.package_name = pair.candidate.manifest.metadata.name;
  rules::ScoringOptions baseline;
  baseline.interactive = options.interactive;
  baseline.package_name = pair.baseline.manifest.metadata.name;
  auto assessment = rules::assess_diff(std::move(result.findings), policy_, candidate, baseline);
  if (!assessment) {
    return fail_scan(make_error(std::move(assessment).error(), std::move(target)));
  }

  reporting::DiffReport report;
  report.identical = result.identical;
  report.counts = rules::count_deltas(*assessment);
  report.diff_findings_omitted = result.diff_findings_omitted;
  report.metadata = std::move(result.metadata);
  report.surface = std::move(result.surface);

  target.package_name = std::move(output.package_name);
  reporting::ScanReport scan{std::move(target), policy_.source, std::move(*assessment)};
  scan.diff = std::move(report);
  return scan;
}

}  // namespace packguard::orchestrator
