// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <sys/stat.h>

#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <utility>

#include <packguard/analyzers/ast_analyzer.hpp>
#include <packguard/analyzers/container_analyzer.hpp>
#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/analyzers/fs_analyzer.hpp>
#include <packguard/core/file_io.hpp>
#include <packguard/diff/diff_engine.hpp>
#include <packguard/rules/scorer.hpp>
#include <packguard/rules/toml_rule_loader.hpp>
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

std::string summarize_findings(const std::vector<Finding>& findings) {
  if (findings.empty()) {
    return "no findings";
  }
  std::vector<const Finding*> sorted;
  sorted.reserve(findings.size());
  for (const Finding& f : findings) {
    sorted.push_back(&f);
  }
  std::stable_sort(sorted.begin(), sorted.end(),
                   [](const Finding* a, const Finding* b) { return a->severity > b->severity; });
  std::string out = std::to_string(findings.size()) + " finding(s): ";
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
      "install-time executable content could not be fully analysed by this build; the artifact "
      "was NOT fully verified and must be treated as unsafe. Not analysed: ";
  for (std::size_t i = 0; i < gaps.size() && i < kMaxGapsInMessage; ++i) {
    if (i != 0) {
      out += ", ";
    }
    out += gaps[i];
  }
  if (gaps.size() > kMaxGapsInMessage) {
    out += ", and " + std::to_string(gaps.size() - kMaxGapsInMessage) + " more";
  }
  out += ". Sandboxed container and script analysis completed with " +
         summarize_findings(findings) + ".";
  return out;
}

// Phase 4C: failures of one side of a diff keep their error code (and so
// their exit code) and name the package they concern.
Error side_error(std::string_view side, const fs::path& path, Error e) {
  e.message = std::string(side) + " '" + path.string().substr(0, 1024) + "': " + e.message;
  return e;
}

std::string list_gaps(const std::vector<std::string>& gaps) {
  std::string out;
  for (std::size_t i = 0; i < gaps.size() && i < kMaxGapsInMessage; ++i) {
    if (i != 0) {
      out += ", ";
    }
    out += gaps[i];
  }
  if (gaps.size() > kMaxGapsInMessage) {
    out += ", and " + std::to_string(gaps.size() - kMaxGapsInMessage) + " more";
  }
  return out;
}

std::string diff_gate_message(const std::vector<std::string>& baseline_gaps,
                              const std::vector<std::string>& candidate_gaps,
                              const std::vector<Finding>& baseline_findings,
                              const std::vector<Finding>& candidate_findings) {
  std::string out =
      "package diff analysis is not available: install-time executable content could not be "
      "fully analysed by this build, so the changes between the packages were NOT fully "
      "verified and the candidate must be treated as unsafe. Not analysed:";
  if (!candidate_gaps.empty()) {
    out += " candidate (new) package: " + list_gaps(candidate_gaps) + ";";
  }
  if (!baseline_gaps.empty()) {
    out += " baseline (old) package: " + list_gaps(baseline_gaps) + ";";
  }
  out += " Sandboxed container and script analysis of both packages completed (baseline: " +
         summarize_findings(baseline_findings) +
         "; candidate: " + summarize_findings(candidate_findings) + ").";
  return out;
}

diff::PackageSnapshot to_snapshot(ContainerRun&& run) {
  diff::PackageSnapshot s;
  s.manifest = std::move(run.manifest);
  s.findings = std::move(run.findings);
  s.script_coverage = std::move(run.script_coverage);
  s.elf_summaries = std::move(run.elf_summaries);
  return s;
}

std::string script_description(const ingestion::ManifestEntry& e) {
  switch (e.stream) {
    case ingestion::EntryStream::DebControl:
      return "maintainer script";
    case ingestion::EntryStream::ArchPackage:
      return "install scriptlet";
    case ingestion::EntryStream::BuildDirectory:
      return ingestion::normalize_member_path(e.path).path == "PKGBUILD" ? "PKGBUILD build script"
                                                                         : "install scriptlet";
    case ingestion::EntryStream::DebData:
      return "script";
  }
  return "script";
}

}  // namespace

std::vector<std::string> coverage_gaps(const ingestion::PackageManifest& manifest) {
  std::vector<std::string> gaps;
  for (const std::uint32_t index : manifest.script_entries) {
    const ingestion::ManifestEntry& e = manifest.entries[index];
    if (analyzers::script_kind_of(e).has_value()) {
      continue;  // regular script with a payload: covered by the AST analyzer
    }
    gaps.push_back(ingestion::display_path(e).substr(0, 512) + " (" + script_description(e) +
                   ": a " + std::string(ingestion::to_string(e.type)) +
                   ", not a regular file, cannot be analysed)");
  }
  return gaps;
}

std::vector<std::string> script_coverage_gaps(
    const ingestion::PackageManifest& manifest,
    const std::vector<analyzers::ScriptCoverage>& coverage) {
  std::vector<std::string> gaps;
  for (const analyzers::ScriptCoverage& c : coverage) {
    if (c.status == analyzers::CoverageStatus::Analyzed ||
        c.entry_index >= manifest.entries.size()) {
      continue;
    }
    const ingestion::ManifestEntry& e = manifest.entries[c.entry_index];
    if (!analyzers::script_kind_of(e).has_value()) {
      continue;  // already reported by coverage_gaps()
    }
    gaps.push_back(ingestion::display_path(e).substr(0, 512) + " (" + script_description(e) + ": " +
                   c.detail.substr(0, 512) + ")");
  }
  return gaps;
}

Result<void> validate_script_coverage(const ingestion::PackageManifest& manifest,
                                      const std::vector<analyzers::ScriptCoverage>& coverage) {
  if (coverage.size() != manifest.script_entries.size()) {
    return fail(ErrorCode::InternalProtocol,
                "static-analysis worker: IPC protocol violation: coverage does not list every "
                "install-time script exactly once");
  }
  for (std::size_t i = 0; i < coverage.size(); ++i) {
    const analyzers::ScriptCoverage& c = coverage[i];
    if (c.entry_index != manifest.script_entries[i] ||
        c.detail.size() > analyzers::kMaxCoverageDetailBytes ||
        (c.status == analyzers::CoverageStatus::Analyzed && !c.detail.empty()) ||
        (c.status != analyzers::CoverageStatus::Analyzed && c.detail.empty())) {
      return fail(ErrorCode::InternalProtocol,
                  "static-analysis worker: IPC protocol violation: malformed coverage record");
    }
    const ingestion::ManifestEntry& e = manifest.entries[c.entry_index];
    if (c.status == analyzers::CoverageStatus::Analyzed && !analyzers::script_kind_of(e).has_value()) {
      return fail(ErrorCode::InternalProtocol,
                  "static-analysis worker: IPC protocol violation: claims to have analysed a "
                  "script that is not a regular file");
    }
    // Phase 4B: no analyzer certifies an ELF member, and the Perl analyzer
    // only judges Debian maintainer scripts that start with a #! line.
    if (c.status == analyzers::CoverageStatus::Analyzed &&
        e.content == ingestion::ContentKind::Elf) {
      return fail(ErrorCode::InternalProtocol,
                  "static-analysis worker: IPC protocol violation: claims to have analysed an "
                  "ELF install-time script");
    }
    if (c.analyzer == analyzers::ScriptAnalyzer::Perl &&
        (e.stream != ingestion::EntryStream::DebControl ||
         e.content != ingestion::ContentKind::Script)) {
      return fail(ErrorCode::InternalProtocol,
                  "static-analysis worker: IPC protocol violation: Perl coverage for an entry "
                  "that is not a Debian maintainer script with a #! line");
    }
  }
  return ok();
}

Result<void> validate_elf_summaries(const ingestion::PackageManifest& manifest,
                                    const std::vector<analyzers::ElfSummaryRecord>& summaries) {
  if (summaries.size() != manifest.elf_candidates.size()) {
    return fail(ErrorCode::InternalProtocol,
                "static-analysis worker: IPC protocol violation: ELF summaries do not list every "
                "ELF candidate exactly once");
  }
  for (std::size_t i = 0; i < summaries.size(); ++i) {
    const analyzers::ElfSummaryRecord& r = summaries[i];
    if (r.entry_index != manifest.elf_candidates[i]) {
      return fail(ErrorCode::InternalProtocol,
                  "static-analysis worker: IPC protocol violation: ELF summaries out of order");
    }
    if (auto problem = analyzers::elf_summary_problem(r, manifest.entries[r.entry_index]);
        problem.has_value()) {
      return fail(ErrorCode::InternalProtocol,
                  "static-analysis worker: IPC protocol violation: inconsistent ELF summary for " +
                      ingestion::display_path(manifest.entries[r.entry_index]).substr(0, 256) +
                      ": " + *problem);
    }
  }
  return ok();
}

Result<void> validate_worker_findings(const std::vector<Finding>& findings,
                                      const ingestion::PackageManifest& manifest,
                                      const Sha256Digest& artifact) {
  if (findings.size() > ipc::kMaxWorkerFindings ||
      findings.size() > rules::kMaxFindingsPerArtifact) {
    return fail(ErrorCode::InternalProtocol, "analysis worker returned too many findings");
  }
  using Bindings = std::map<std::string, std::set<Sha256Digest>>;
  const auto path_of = [](const ingestion::ManifestEntry& e) {
    return ingestion::display_path(e).substr(0, kMaxArtifactPathLength);
  };
  std::set<Sha256Digest> member_digests;
  // Script findings must name the script entry whose digest they carry.
  Bindings script_digests;
  // ELF findings must name an elf_candidates entry and carry its digest.
  Bindings elf_digests;
  // Filesystem findings name an installed entry: a regular file's own digest,
  // the artifact digest for directories and links.
  Bindings fs_digests;
  // Supply-chain findings name a metadata file or the PKGBUILD: its digest
  // (SUP-SRC-001) or the artifact digest (SUP-META-001).
  Bindings supply_digests;
  for (const auto& e : manifest.entries) {
    if (e.sha256.has_value()) {
      member_digests.insert(*e.sha256);
    }
    if (analyzers::is_installed_payload(e)) {
      fs_digests[path_of(e)].insert(
          e.type == ingestion::EntryType::Regular && e.sha256.has_value() ? *e.sha256 : artifact);
    }
  }
  for (const std::uint32_t index : manifest.script_entries) {
    const ingestion::ManifestEntry& e = manifest.entries[index];
    if (analyzers::script_kind_of(e).has_value()) {
      script_digests[path_of(e)].insert(*e.sha256);
      supply_digests[path_of(e)].insert(*e.sha256);
      supply_digests[path_of(e)].insert(artifact);
    }
  }
  for (const std::uint32_t index : manifest.metadata_files) {
    const ingestion::ManifestEntry& e = manifest.entries[index];
    supply_digests[path_of(e)].insert(artifact);
    if (e.sha256.has_value()) {
      supply_digests[path_of(e)].insert(*e.sha256);
    }
  }
  for (const std::uint32_t index : manifest.elf_candidates) {
    const ingestion::ManifestEntry& e = manifest.entries[index];
    elf_digests[path_of(e)].insert(*e.sha256);
  }
  const auto bound = [](const Bindings& bindings, const Finding& f) {
    const auto it = bindings.find(f.artifact_path);
    return it != bindings.end() && it->second.count(f.artifact_sha256) != 0;
  };
  std::map<std::string_view, std::size_t> per_rule;
  std::size_t elf_total = 0;
  std::size_t fs_total = 0;
  for (const Finding& f : findings) {
    if (auto r = validate_finding(f); !r) {
      return r;
    }
    if (++per_rule[f.rule_id] > analyzers::kMaxFindingsPerRule) {
      return fail(ErrorCode::InternalProtocol,
                  "analysis worker exceeded the per-rule finding cap for " + f.rule_id);
    }
    switch (f.category) {
      case Category::Script:
        if (!bound(script_digests, f)) {
          return fail(ErrorCode::InternalProtocol,
                      "analysis worker bound a script finding to something other than the "
                      "digest of the script it names");
        }
        continue;
      case Category::Elf:
        if (++elf_total > analyzers::kMaxElfFindings) {
          return fail(ErrorCode::InternalProtocol, "analysis worker exceeded the ELF finding cap");
        }
        if (!bound(elf_digests, f)) {
          return fail(ErrorCode::InternalProtocol,
                      "analysis worker bound an ELF finding to something other than the digest "
                      "of the ELF member it names");
        }
        continue;
      case Category::Filesystem:
      case Category::SupplyChain:
        if (++fs_total > analyzers::kMaxFsFindings) {
          return fail(ErrorCode::InternalProtocol,
                      "analysis worker exceeded the filesystem/supply-chain finding cap");
        }
        // 1.0.4: also a file that an install script writes where the system
        // runs it; its code is in the script.
        if (f.rule_id == analyzers::kRuleFsSensitivePath && bound(script_digests, f)) {
          continue;
        }
        if (!bound(f.category == Category::Filesystem ? fs_digests : supply_digests, f)) {
          return fail(ErrorCode::InternalProtocol,
                      "analysis worker bound a " + std::string(to_string(f.category)) +
                          " finding to something other than the member or artifact it names");
        }
        continue;
      case Category::Container:
        if (f.artifact_sha256 != artifact) {
          return fail(ErrorCode::InternalProtocol,
                      "analysis worker bound a container finding to something other than the "
                      "artifact digest");
        }
        continue;
      case Category::Diff:
        // Phase 4C: diff findings are produced by the supervisor's diff
        // engine from two validated runs; a worker never produces them.
        return fail(ErrorCode::InternalProtocol,
                    "analysis worker reported a diff finding; only the supervisor compares "
                    "packages");
    }
    // Unreachable for valid categories (validate_finding range-checks them),
    // kept as a guard: a finding may only be bound to the analysed artifact
    // or one of its members.
    if (f.artifact_sha256 != artifact && member_digests.count(f.artifact_sha256) == 0) {
      return fail(ErrorCode::InternalProtocol,
                  "analysis worker bound a finding to a digest that is neither the artifact "
                  "nor one of its members");
    }
  }
  return ok();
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

Result<std::shared_ptr<const rules::RulePack>> SandboxedAnalysisBackend::rule_pack() {
  if (!config_.rules) {
    auto pack = rules::load_default_rule_pack();
    if (!pack) {
      return fail(std::move(pack).error());
    }
    config_.rules = std::make_shared<const rules::RulePack>(std::move(*pack));
  }
  return config_.rules;
}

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
  auto pack = rule_pack();
  if (!pack) {
    return fail(std::move(pack).error());
  }
  if (auto r = rules::validate_rule_pack(**pack); !r) {
    return fail(std::move(r).error());
  }
  const std::vector<std::byte> encoded_pack = ipc::encode(**pack);
  if (encoded_pack.size() > ipc::kMaxRulePackWireBytes) {
    return fail(ErrorCode::PolicyInvalidValue, "the script rule packs are too large to transfer");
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
  // Phase 5A: Worker A's stderr, for errors found after it has exited.
  std::string ingestion_stderr;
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
      worker->kill_and_reap();
      return fail(worker->annotate(std::move(warnings).error()));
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
          return fail(worker->annotate(std::move(response).error()));
        }
        if (response->error.has_value()) {
          static_cast<void>(worker->finish());
          return fail(worker->annotate(std::move(*response->error)));
        }
        if (!response->findings.empty() || !decoder.complete()) {
          worker->kill_and_reap();
          return fail(worker->annotate(
              Error{ErrorCode::InternalProtocol,
                    "ingestion worker: IPC protocol violation: incomplete manifest"}));
        }
        if (response->batched_findings != 0 || !response->script_coverage.empty() ||
            !response->elf_summaries.empty()) {
          worker->kill_and_reap();
          return fail(worker->annotate(
              Error{ErrorCode::InternalProtocol,
                    "ingestion worker: IPC protocol violation: analysis results from the "
                    "ingestion worker"}));
        }
        break;
      }
      if (frame->type != ipc::FrameType::ManifestHeader &&
          frame->type != ipc::FrameType::ManifestEntries) {
        worker->kill_and_reap();
        return fail(worker->annotate(Error{
            ErrorCode::InternalProtocol, "ingestion worker: IPC protocol violation: unexpected " +
                                             std::string(ipc::to_string(frame->type)) + " frame"}));
      }
      if (auto r = decoder.feed(*frame); !r) {
        worker->kill_and_reap();
        return fail(worker->annotate(std::move(r).error()));
      }
    }
    if (auto r = worker->finish(); !r) {
      return fail(std::move(r).error());
    }
    auto decoded = decoder.take();
    if (!decoded) {
      return fail(worker->annotate(std::move(decoded).error()));
    }
    manifest = std::move(*decoded);
    ingestion_stderr = describe_worker_stderr(role_name(spec.role), worker->stderr_capture());
  }
  const auto with_ingestion_stderr = [&ingestion_stderr](Error e) {
    if (!ingestion_stderr.empty()) {
      e.message += " [" + ingestion_stderr + "]";
    }
    return e;
  };
  if (auto r = ingestion::validate_manifest(manifest, limits.max_extracted_bytes); !r) {
    return fail(with_ingestion_stderr(std::move(r).error()));
  }
  if (manifest.format != format_for(kind) || manifest.artifact_sha256 != expected_sha256) {
    return fail(with_ingestion_stderr(
        Error{ErrorCode::InternalProtocol,
              "ingestion worker returned a manifest for a different artifact"}));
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
      worker->kill_and_reap();
      return fail(worker->annotate(std::move(warnings).error()));
    }
    run.warnings.insert(run.warnings.end(), warnings->begin(), warnings->end());
    ipc::WorkerRequest analysis_request = request;
    analysis_request.role = ipc::WorkerRole::StaticAnalysis;
    if (auto r = worker->send(ipc::FrameType::WorkerRequest, ipc::encode(analysis_request)); !r) {
      return fail(std::move(r).error());
    }
    if (auto r = worker->send(ipc::FrameType::RulePack, encoded_pack); !r) {
      return fail(std::move(r).error());
    }
    for (const ipc::Frame& frame : ipc::encode_manifest(manifest)) {
      if (auto r = worker->send(frame.type, frame.payload); !r) {
        return fail(std::move(r).error());
      }
    }
    std::vector<Finding> findings;
    std::uint32_t batched = 0;
    for (;;) {
      auto frame = worker->receive();
      if (!frame) {
        return fail(std::move(frame).error());
      }
      if (frame->type == ipc::FrameType::WorkerFindings) {
        auto batch =
            ipc::decode_findings_batch(frame->payload, ipc::kMaxWorkerFindings - findings.size());
        if (!batch) {
          worker->kill_and_reap();
          return fail(worker->annotate(std::move(batch).error()));
        }
        batched += static_cast<std::uint32_t>(batch->size());
        for (Finding& f : *batch) {
          findings.push_back(std::move(f));
        }
        continue;
      }
      if (frame->type != ipc::FrameType::WorkerResponse) {
        worker->kill_and_reap();
        return fail(
            worker->annotate(Error{ErrorCode::InternalProtocol,
                                   "static-analysis worker: IPC protocol violation: unexpected " +
                                       std::string(ipc::to_string(frame->type)) + " frame"}));
      }
      auto response = ipc::decode_worker_response(frame->payload);
      if (!response) {
        worker->kill_and_reap();
        return fail(worker->annotate(std::move(response).error()));
      }
      if (response->error.has_value()) {
        static_cast<void>(worker->finish());
        return fail(worker->annotate(std::move(*response->error)));
      }
      if (response->batched_findings != batched ||
          findings.size() + response->findings.size() > ipc::kMaxWorkerFindings) {
        worker->kill_and_reap();
        return fail(worker->annotate(
            Error{ErrorCode::InternalProtocol,
                  "static-analysis worker: IPC protocol violation: finding count mismatch"}));
      }
      for (Finding& f : response->findings) {
        findings.push_back(std::move(f));
      }
      run.script_coverage = std::move(response->script_coverage);
      run.elf_summaries = std::move(response->elf_summaries);
      break;
    }
    if (auto r = worker->finish(); !r) {
      return fail(std::move(r).error());
    }
    if (auto r = validate_worker_findings(findings, manifest, expected_sha256); !r) {
      return fail(worker->annotate(std::move(r).error()));
    }
    if (auto r = validate_script_coverage(manifest, run.script_coverage); !r) {
      return fail(worker->annotate(std::move(r).error()));
    }
    if (auto r = validate_elf_summaries(manifest, run.elf_summaries); !r) {
      return fail(worker->annotate(std::move(r).error()));
    }
    run.findings = std::move(findings);
  }

  if (auto r = workspace->remove(); !r) {
    run.warnings.push_back("could not remove the temporary workspace " +
                           workspace->root().string() + ": " + r.error().describe());
  }
  run.manifest = std::move(manifest);
  return run;
}

Result<orchestrator::AnalysisOutput> SandboxedAnalysisBackend::analyze_upgrade(
    const orchestrator::ArtifactDescriptor& artifact, const rules::Limits& limits) {
  // Phase 5A, package-manager hooks: the baseline (the installed version's
  // cached file) only narrows the verdict to what the candidate introduces.
  // If it cannot be used, the candidate is analysed exactly as by a scan.
  // Cancellation is never absorbed.
  std::optional<std::string> unusable;
  auto baseline = run_container_analysis(*artifact.package_kind, *artifact.baseline_path,
                                         *artifact.baseline_sha256, limits);
  if (!baseline) {
    if (baseline.error().code == ErrorCode::SandboxInterrupted || cancellation_requested()) {
      return fail(std::move(baseline).error());
    }
    unusable = "its analysis failed: " + baseline.error().describe().substr(0, 1024);
  } else {
    emit(baseline->warnings);
    std::vector<std::string> gaps = coverage_gaps(baseline->manifest);
    for (std::string& gap : script_coverage_gaps(baseline->manifest, baseline->script_coverage)) {
      gaps.push_back(std::move(gap));
    }
    if (!gaps.empty()) {
      unusable = "it has install-time content this build cannot verify: " + list_gaps(gaps);
    }
  }

  auto candidate =
      run_container_analysis(*artifact.package_kind, artifact.path, artifact.sha256, limits);
  if (!candidate) {
    return fail(std::move(candidate).error());
  }
  emit(candidate->warnings);
  std::vector<std::string> gaps = coverage_gaps(candidate->manifest);
  for (std::string& gap : script_coverage_gaps(candidate->manifest, candidate->script_coverage)) {
    gaps.push_back(std::move(gap));
  }
  if (!gaps.empty()) {
    return fail(ErrorCode::InternalAnalyzerUnavailable, gate_message(gaps, candidate->findings));
  }

  orchestrator::AnalysisOutput out;
  out.package_name = candidate->manifest.metadata.name;
  if (unusable.has_value()) {
    out.findings = std::move(candidate->findings);
    out.baseline_unusable = std::move(unusable);
    return out;
  }
  diff::SnapshotPair pair;
  pair.baseline = to_snapshot(std::move(*baseline));
  pair.candidate = to_snapshot(std::move(*candidate));
  out.diff = std::move(pair);
  return out;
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
      std::vector<std::string> gaps = coverage_gaps(run->manifest);
      for (std::string& gap : script_coverage_gaps(run->manifest, run->script_coverage)) {
        gaps.push_back(std::move(gap));
      }
      if (!gaps.empty()) {
        return fail(ErrorCode::InternalAnalyzerUnavailable, gate_message(gaps, run->findings));
      }
      orchestrator::AnalysisOutput out;
      out.findings = std::move(run->findings);
      out.package_name = run->manifest.metadata.name;
      return out;
    }
    case ArtifactKind::PackageDiff: {
      if (!artifact.baseline_path.has_value() || !artifact.baseline_sha256.has_value() ||
          !artifact.package_kind.has_value() ||
          (*artifact.package_kind != ArtifactKind::DebPackage &&
           *artifact.package_kind != ArtifactKind::ArchPackage)) {
        return fail(ErrorCode::InternalInvariant, "diff descriptor without a baseline");
      }
      const auto all_gaps = [](const ContainerRun& run) {
        std::vector<std::string> gaps = coverage_gaps(run.manifest);
        for (std::string& gap : script_coverage_gaps(run.manifest, run.script_coverage)) {
          gaps.push_back(std::move(gap));
        }
        return gaps;
      };
      if (artifact.baseline_optional) {
        return analyze_upgrade(artifact, limits);
      }
      // Both packages go through the complete sandboxed analysis, one after
      // the other, each with its own workspace and workers. Any failure of
      // either run fails the diff closed; the message names the side.
      auto baseline = run_container_analysis(*artifact.package_kind, *artifact.baseline_path,
                                             *artifact.baseline_sha256, limits);
      if (!baseline) {
        return fail(side_error("baseline (old) package", *artifact.baseline_path,
                               std::move(baseline).error()));
      }
      emit(baseline->warnings);
      auto candidate =
          run_container_analysis(*artifact.package_kind, artifact.path, artifact.sha256, limits);
      if (!candidate) {
        return fail(side_error("candidate (new) package", artifact.path,
                               std::move(candidate).error()));
      }
      emit(candidate->warnings);

      // The coverage gate applies to both packages.
      const std::vector<std::string> baseline_gaps = all_gaps(*baseline);
      const std::vector<std::string> candidate_gaps = all_gaps(*candidate);
      if (!baseline_gaps.empty() || !candidate_gaps.empty()) {
        return fail(ErrorCode::InternalAnalyzerUnavailable,
                    diff_gate_message(baseline_gaps, candidate_gaps, baseline->findings,
                                      candidate->findings));
      }

      // AnalysisOutput::findings stays empty for a diff: both runs travel
      // whole in AnalysisOutput::diff.
      orchestrator::AnalysisOutput out;
      out.package_name = candidate->manifest.metadata.name;
      diff::SnapshotPair pair;
      pair.baseline = to_snapshot(std::move(*baseline));
      pair.candidate = to_snapshot(std::move(*candidate));
      out.diff = std::move(pair);
      return out;
    }
  }
  return fail(ErrorCode::InternalInvariant, "unknown artifact kind");
}

}  // namespace packguard::sandbox
