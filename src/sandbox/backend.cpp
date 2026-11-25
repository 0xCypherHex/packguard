// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <sys/stat.h>

#include <algorithm>
#include <set>
#include <string>
#include <utility>

#include <packguard/core/file_io.hpp>
#include <packguard/rules/scorer.hpp>
#include <packguard/sandbox/backend.hpp>
#include <packguard/sandbox/cancellation.hpp>

namespace packguard::sandbox {
namespace fs = std::filesystem;

namespace {

constexpr std::size_t kMaxGapsInMessage = 8;
constexpr std::size_t kMaxFindingsInMessage = 5;

struct OpenedArtifact {
  UniqueFd fd;
  bool is_directory{false};
  std::string name;
  std::string build_root;
};

std::string role_name(ipc::WorkerRole role) {
  return std::string(ipc::to_string(role));
}

Result<OpenedArtifact> open_artifact(ArtifactKind kind, const fs::path& path) {
  OpenedArtifact out;
  if (kind == ArtifactKind::Pkgbuild) {
    struct stat lst {};
    const bool lstat_ok = ::lstat(path.c_str(), &lst) == 0;
    if (lstat_ok && !S_ISDIR(lst.st_mode) && path.filename() == "PKGBUILD") {
      auto fd = open_regular_file(path, SymlinkPolicy::Refuse);
      if (!fd) {
        Error e = std::move(fd).error();
        if (e.code == ErrorCode::IoNotRegularFile) {
          e = Error{ErrorCode::ContainerMalformed,
                    path.string() +
                        ": PKGBUILD must be a regular file, not a symlink, "
                        "directory or device"};
        }
        return fail(std::move(e));
      }
      out.fd = std::move(*fd);
      out.name = "PKGBUILD";
      return out;
    }
    auto fd = open_directory(path);
    if (!fd) {
      return fail(std::move(fd).error());
    }
    out.fd = std::move(*fd);
    out.is_directory = true;
    std::error_code ec;
    fs::path canonical = fs::canonical(path, ec);
    if (ec) {
      canonical = fs::absolute(path, ec);
    }
    out.build_root = canonical.string();
    out.name = canonical.filename().string();
    if (out.name.empty() || out.name.size() > ingestion::kMaxArtifactNameBytes) {
      out.name = "build-directory";
    }
    return out;
  }
  auto fd = open_regular_file(path, SymlinkPolicy::Follow);
  if (!fd) {
    return fail(std::move(fd).error());
  }
  out.fd = std::move(*fd);
  out.name = path.filename().string();
  if (out.name.empty() || out.name.size() > ingestion::kMaxArtifactNameBytes) {
    return fail(ErrorCode::CliUnsupportedArtifact, path.string() + ": invalid package file name");
  }
  return out;
}

ingestion::PackageFormat format_for(ArtifactKind kind) noexcept {
  switch (kind) {
    case ArtifactKind::DebPackage:
      return ingestion::PackageFormat::Deb;
    case ArtifactKind::ArchPackage:
      return ingestion::PackageFormat::Arch;
    default:
      return ingestion::PackageFormat::Pkgbuild;
  }
}

Result<void> validate_findings(const std::vector<Finding>& findings,
                               const ingestion::PackageManifest& manifest,
                               const Sha256Digest& artifact) {
  if (findings.size() > rules::kMaxFindingsPerArtifact) {
    return fail(ErrorCode::InternalProtocol, "analysis worker returned too many findings");
  }
  std::set<Sha256Digest> member_digests;
  for (const auto& e : manifest.entries) {
    if (e.sha256.has_value()) {
      member_digests.insert(*e.sha256);
    }
  }
  for (const Finding& f : findings) {
    if (auto r = validate_finding(f); !r) {
      return r;
    }
    // Allowlist entries match on (rule_id, artifact_sha256): a finding may
    // only be bound to the analysed artifact or one of its members.
    if (f.artifact_sha256 != artifact && member_digests.count(f.artifact_sha256) == 0) {
      return fail(ErrorCode::InternalProtocol,
                  "analysis worker bound a finding to a digest that is neither the artifact "
                  "nor one of its members");
    }
  }
  return ok();
}

std::string summarize_findings(const std::vector<Finding>& findings) {
  if (findings.empty()) {
    return "no container findings";
  }
  std::vector<const Finding*> sorted;
  sorted.reserve(findings.size());
  for (const Finding& f : findings) {
    sorted.push_back(&f);
  }
  std::stable_sort(sorted.begin(), sorted.end(),
                   [](const Finding* a, const Finding* b) { return a->severity > b->severity; });
  std::string out = std::to_string(findings.size()) + " container finding(s): ";
  for (std::size_t i = 0; i < sorted.size() && i < kMaxFindingsInMessage; ++i) {
    if (i != 0) {
      out += "; ";
    }
    out += std::string(to_string(sorted[i]->severity)) + " " + sorted[i]->rule_id + " at " +
           sorted[i]->artifact_path.substr(0, 256);
  }
  if (sorted.size() > kMaxFindingsInMessage) {
    out += "; ...";
  }
  return out;
}

std::string gate_message(const std::vector<std::string>& gaps,
                         const std::vector<Finding>& findings) {
  std::string out =
      "install-time executable content was extracted, but this build has no analyzer for it; "
      "the artifact was NOT fully verified and must be treated as unsafe. Not analysed: ";
  for (std::size_t i = 0; i < gaps.size() && i < kMaxGapsInMessage; ++i) {
    if (i != 0) {
      out += ", ";
    }
    out += gaps[i];
  }
  if (gaps.size() > kMaxGapsInMessage) {
    out += ", and " + std::to_string(gaps.size() - kMaxGapsInMessage) + " more";
  }
  out += ". Sandboxed container integrity analysis completed with " + summarize_findings(findings) +
         ".";
  return out;
}

}  // namespace

std::vector<std::string> coverage_gaps(const ingestion::PackageManifest& manifest) {
  std::vector<std::string> gaps;
  for (const std::uint32_t index : manifest.script_entries) {
    const ingestion::ManifestEntry& e = manifest.entries[index];
    std::string what;
    switch (e.stream) {
      case ingestion::EntryStream::DebControl:
        what = "maintainer script";
        break;
      case ingestion::EntryStream::ArchPackage:
        what = "install scriptlet";
        break;
      case ingestion::EntryStream::BuildDirectory:
        what = ingestion::normalize_member_path(e.path).path == "PKGBUILD" ? "PKGBUILD build script"
                                                                           : "install scriptlet";
        break;
      case ingestion::EntryStream::DebData:
        what = "script";
        break;
    }
    gaps.push_back(ingestion::display_path(e).substr(0, 512) + " (" + what + ")");
  }
  return gaps;
}

Result<std::vector<std::string>> check_sandbox_report(const ipc::SandboxReport& report,
                                                      ipc::WorkerRole role, rules::Profile profile,
                                                      const std::optional<Identity>& expected) {
  const std::string who = role_name(role);
  if (!report.seccomp_enforced) {
    return fail(ErrorCode::SandboxVerificationFailed, who + " did not enforce its seccomp filter");
  }
  if (report.uid == 0 || report.gid == 0) {
    return fail(ErrorCode::SandboxVerificationFailed, who + " reports running as UID/GID 0");
  }
  if (expected.has_value() &&
      (!report.privileges_dropped || report.uid != expected->uid || report.gid != expected->gid)) {
    return fail(ErrorCode::SandboxVerificationFailed,
                who + " did not switch to the expected worker identity '" + expected->user + "'");
  }
  if (decide_degradation(profile) == DegradationDecision::FailClosed &&
      (!report.namespaces_isolated || report.landlock_abi == 0)) {
    return fail(ErrorCode::SandboxSetupFailed,
                who +
                    " runs without namespace or Landlock isolation, which the strict profile "
                    "does not permit");
  }
  return report.degradations;
}

SandboxedAnalysisBackend::SandboxedAnalysisBackend(BackendConfig config, DiagnosticSink sink)
    : config_(std::move(config)), sink_(std::move(sink)) {}

void SandboxedAnalysisBackend::emit(const std::vector<std::string>& warnings) const {
  if (!sink_) {
    return;
  }
  std::set<std::string> seen;
  for (const std::string& w : warnings) {
    if (seen.insert(w).second) {
      sink_(w);
    }
  }
}

Result<ContainerRun> SandboxedAnalysisBackend::run_container_analysis(
    ArtifactKind kind, const fs::path& path, const Sha256Digest& expected_sha256,
    const rules::Limits& limits) {
  if (kind != ArtifactKind::DebPackage && kind != ArtifactKind::ArchPackage &&
      kind != ArtifactKind::Pkgbuild) {
    return fail(ErrorCode::InternalInvariant, "run_container_analysis: unsupported artifact kind");
  }
  if (cancellation_requested()) {
    return fail(ErrorCode::SandboxInterrupted, "scan cancelled by signal");
  }
  const FallbackPolicy fallback =
      config_.sandbox.allow_nobody_fallback ? FallbackPolicy::AllowNobody : FallbackPolicy::Deny;
  auto identity = resolve_worker_identity(config_.sandbox.worker_user, fallback);
  if (!identity) {
    return fail(std::move(identity).error());
  }
  auto opened = open_artifact(kind, path);
  if (!opened) {
    return fail(std::move(opened).error());
  }
  auto workspace =
      Workspace::create(config_.workspace_base.value_or(default_workspace_base()), *identity);
  if (!workspace) {
    return fail(std::move(workspace).error());
  }

  ContainerRun run;
  WorkerSpec base;
  base.profile = config_.profile;
  base.settings = config_.sandbox;
  base.expected_identity = *identity;
  base.timeout = std::chrono::seconds(limits.worker_timeout_sec);

  ipc::WorkerRequest request;
  request.role = ipc::WorkerRole::Ingestion;
  request.artifact_kind = kind;
  request.artifact_is_directory = opened->is_directory;
  request.artifact_name = opened->name;
  request.build_root = opened->build_root;
  request.artifact_sha256 = expected_sha256;
  request.limits = limits;

  // --- Worker A: ingestion -------------------------------------------------------
  ingestion::PackageManifest manifest;
  {
    WorkerSpec spec = base;
    spec.role = ipc::WorkerRole::Ingestion;
    spec.resources = worker_resource_limits(spec.role, limits);
    spec.inherited = {InheritedFd{opened->fd.get(), LandlockAccess::ReadOnly, opened->is_directory},
                      InheritedFd{workspace->ingest_fd(), LandlockAccess::ReadWrite, true}};
    spec.utf8_locale = true;
    auto worker = spawn_worker(spec, ingestion_worker_main);
    if (!worker) {
      return fail(std::move(worker).error());
    }
    auto report = worker->await_sandbox_report();
    if (!report) {
      return fail(std::move(report).error());
    }
    auto warnings = check_sandbox_report(*report, spec.role, config_.profile, *identity);
    if (!warnings) {
      return fail(std::move(warnings).error());
    }
    run.warnings.insert(run.warnings.end(), warnings->begin(), warnings->end());
    if (auto r = worker->send(ipc::FrameType::WorkerRequest, ipc::encode(request)); !r) {
      return fail(std::move(r).error());
    }
    ipc::ManifestDecoder decoder;
    for (;;) {
      auto frame = worker->receive();
      if (!frame) {
        return fail(std::move(frame).error());
      }
      if (frame->type == ipc::FrameType::WorkerResponse) {
        auto response = ipc::decode_worker_response(frame->payload);
        if (!response) {
          worker->kill_and_reap();
          return fail(std::move(response).error());
        }
        if (response->error.has_value()) {
          static_cast<void>(worker->finish());
          return fail(std::move(*response->error));
        }
        if (!response->findings.empty() || !decoder.complete()) {
          worker->kill_and_reap();
          return fail(ErrorCode::InternalProtocol,
                      "ingestion worker: IPC protocol violation: incomplete manifest");
        }
        break;
      }
      if (frame->type != ipc::FrameType::ManifestHeader &&
          frame->type != ipc::FrameType::ManifestEntries) {
        worker->kill_and_reap();
        return fail(ErrorCode::InternalProtocol,
                    "ingestion worker: IPC protocol violation: unexpected " +
                        std::string(ipc::to_string(frame->type)) + " frame");
      }
      if (auto r = decoder.feed(*frame); !r) {
        worker->kill_and_reap();
        return fail(std::move(r).error());
      }
    }
    if (auto r = worker->finish(); !r) {
      return fail(std::move(r).error());
    }
    auto decoded = decoder.take();
    if (!decoded) {
      return fail(std::move(decoded).error());
    }
    manifest = std::move(*decoded);
  }
  if (auto r = ingestion::validate_manifest(manifest, limits.max_extracted_bytes); !r) {
    return fail(std::move(r).error());
  }
  if (manifest.format != format_for(kind) || manifest.artifact_sha256 != expected_sha256) {
    return fail(ErrorCode::InternalProtocol,
                "ingestion worker returned a manifest for a different artifact");
  }
  opened->fd.reset();  // Worker B never sees the original artifact

  // --- Worker B: static analysis --------------------------------------------------
  {
    WorkerSpec spec = base;
    spec.role = ipc::WorkerRole::StaticAnalysis;
    spec.resources = worker_resource_limits(spec.role, limits);
    spec.inherited = {InheritedFd{workspace->ingest_fd(), LandlockAccess::ReadOnly, true}};
    auto worker = spawn_worker(spec, static_analysis_worker_main);
    if (!worker) {
      return fail(std::move(worker).error());
    }
    auto report = worker->await_sandbox_report();
    if (!report) {
      return fail(std::move(report).error());
    }
    auto warnings = check_sandbox_report(*report, spec.role, config_.profile, *identity);
    if (!warnings) {
      return fail(std::move(warnings).error());
    }
    run.warnings.insert(run.warnings.end(), warnings->begin(), warnings->end());
    ipc::WorkerRequest analysis_request = request;
    analysis_request.role = ipc::WorkerRole::StaticAnalysis;
    if (auto r = worker->send(ipc::FrameType::WorkerRequest, ipc::encode(analysis_request)); !r) {
      return fail(std::move(r).error());
    }
    for (const ipc::Frame& frame : ipc::encode_manifest(manifest)) {
      if (auto r = worker->send(frame.type, frame.payload); !r) {
        return fail(std::move(r).error());
      }
    }
    auto frame = worker->receive();
    if (!frame) {
      return fail(std::move(frame).error());
    }
    if (frame->type != ipc::FrameType::WorkerResponse) {
      worker->kill_and_reap();
      return fail(ErrorCode::InternalProtocol,
                  "static-analysis worker: IPC protocol violation: expected a response");
    }
    auto response = ipc::decode_worker_response(frame->payload);
    if (!response) {
      worker->kill_and_reap();
      return fail(std::move(response).error());
    }
    if (response->error.has_value()) {
      static_cast<void>(worker->finish());
      return fail(std::move(*response->error));
    }
    if (auto r = worker->finish(); !r) {
      return fail(std::move(r).error());
    }
    if (auto r = validate_findings(response->findings, manifest, expected_sha256); !r) {
      return fail(std::move(r).error());
    }
    run.findings = std::move(response->findings);
  }

  if (auto r = workspace->remove(); !r) {
    run.warnings.push_back("could not remove the temporary workspace " +
                           workspace->root().string() + ": " + r.error().describe());
  }
  run.manifest = std::move(manifest);
  return run;
}

Result<orchestrator::AnalysisOutput> SandboxedAnalysisBackend::analyze(
    const orchestrator::ArtifactDescriptor& artifact, const rules::Limits& limits) {
  switch (artifact.kind) {
    case ArtifactKind::DebPackage:
    case ArtifactKind::ArchPackage:
    case ArtifactKind::Pkgbuild: {
      auto run = run_container_analysis(artifact.kind, artifact.path, artifact.sha256, limits);
      if (!run) {
        return fail(std::move(run).error());
      }
      emit(run->warnings);
      if (const auto gaps = coverage_gaps(run->manifest); !gaps.empty()) {
        return fail(ErrorCode::InternalAnalyzerUnavailable, gate_message(gaps, run->findings));
      }
      orchestrator::AnalysisOutput out;
      out.findings = std::move(run->findings);
      out.package_name = run->manifest.metadata.name;
      return out;
    }
    case ArtifactKind::PackageDiff: {
      if (!artifact.baseline_path.has_value() || !artifact.baseline_sha256.has_value() ||
          !artifact.package_kind.has_value()) {
        return fail(ErrorCode::InternalInvariant, "diff descriptor without a baseline");
      }
      auto baseline = run_container_analysis(*artifact.package_kind, *artifact.baseline_path,
                                             *artifact.baseline_sha256, limits);
      if (!baseline) {
        return fail(std::move(baseline).error());
      }
      emit(baseline->warnings);
      auto candidate =
          run_container_analysis(*artifact.package_kind, artifact.path, artifact.sha256, limits);
      if (!candidate) {
        return fail(std::move(candidate).error());
      }
      emit(candidate->warnings);
      return fail(ErrorCode::InternalAnalyzerUnavailable,
                  "package diff analysis is not available in this build; both packages passed "
                  "sandboxed container ingestion (baseline: " +
                      summarize_findings(baseline->findings) +
                      "; candidate: " + summarize_findings(candidate->findings) +
                      "), but the changes between them were NOT analysed and must not be "
                      "treated as safe");
    }
  }
  return fail(ErrorCode::InternalInvariant, "unknown artifact kind");
}

}  // namespace packguard::sandbox
