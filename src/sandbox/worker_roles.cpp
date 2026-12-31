// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Bodies of the two worker roles. They run after apply_worker_sandbox():
// unprivileged, namespaced, Landlock-confined and under seccomp.

#include <string>
#include <utility>

#include <packguard/analyzers/ast_analyzer.hpp>
#include <packguard/analyzers/container_analyzer.hpp>
#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/analyzers/fs_analyzer.hpp>
#include <packguard/diff/diff_engine.hpp>
#include <packguard/ingestion/ingest.hpp>
#include <packguard/sandbox/backend.hpp>

namespace packguard::sandbox {

// The analyzers' shares of the worker's finding budget must fit the IPC cap,
// so a noisy package can never turn into a protocol error.
static_assert(analyzers::kContainerRuleCount * analyzers::kMaxFindingsPerRule +
                      analyzers::kMaxScriptFindings + analyzers::kMaxElfFindings +
                      analyzers::kMaxFsFindings <=
                  ipc::kMaxWorkerFindings,
              "analyzer finding caps exceed ipc::kMaxWorkerFindings");
// Phase 4C: the diff engine's share (supervisor side) keeps the documented
// total within the same budget, so diff findings could move into a worker
// without changing any cap.
static_assert(analyzers::kContainerRuleCount * analyzers::kMaxFindingsPerRule +
                      analyzers::kMaxScriptFindings + analyzers::kMaxElfFindings +
                      analyzers::kMaxFsFindings + diff::kMaxDiffFindings <=
                  ipc::kMaxWorkerFindings,
              "analyzer and diff finding caps exceed ipc::kMaxWorkerFindings");

namespace {

void send_error(int fd, Error error) {
  ipc::WorkerResponse response;
  response.error = std::move(error);
  static_cast<void>(ipc::send_frame(fd, ipc::FrameType::WorkerResponse, ipc::encode(response)));
}

Result<ipc::WorkerRequest> read_request(int fd, ipc::WorkerRole expected) {
  auto frame = ipc::recv_frame(fd);
  if (!frame) {
    return fail(std::move(frame).error());
  }
  if (frame->type != ipc::FrameType::WorkerRequest) {
    return fail(ErrorCode::InternalProtocol, "IPC protocol violation: expected a worker request");
  }
  auto request = ipc::decode_worker_request(frame->payload);
  if (!request) {
    return fail(std::move(request).error());
  }
  if (request->role != expected) {
    return fail(ErrorCode::InternalProtocol, "IPC protocol violation: request for another role");
  }
  return request;
}

}  // namespace

int ingestion_worker_main(WorkerContext& ctx) {
  auto request = read_request(ctx.ipc_fd, ipc::WorkerRole::Ingestion);
  if (!request) {
    send_error(ctx.ipc_fd, std::move(request).error());
    return kWorkerExitProtocol;
  }
  if (ctx.fds.size() != 2) {
    send_error(ctx.ipc_fd, Error{ErrorCode::InternalInvariant, "ingestion worker fd layout"});
    return kWorkerExitInternal;
  }
  ingestion::IngestOptions options;
  options.kind = request->artifact_kind;
  options.artifact_name = request->artifact_name;
  options.limits = request->limits;
  options.expected_sha256 = request->artifact_sha256;
  ingestion::DirectoryBlobSink sink(ctx.fds[1]);

  Result<ingestion::PackageManifest> manifest = [&]() -> Result<ingestion::PackageManifest> {
    if (options.kind == ArtifactKind::Pkgbuild) {
      return ingestion::ingest_pkgbuild(ctx.fds[0], request->artifact_is_directory, options, sink);
    }
    ingestion::FdByteSource source(ctx.fds[0]);
    return ingestion::ingest_package(source, options, sink);
  }();
  if (!manifest) {
    send_error(ctx.ipc_fd, std::move(manifest).error());
    return kWorkerExitOk;  // a reported analysis error is an orderly outcome
  }
  for (const ipc::Frame& frame : ipc::encode_manifest(*manifest)) {
    if (!ipc::send_frame(ctx.ipc_fd, frame.type, frame.payload)) {
      return kWorkerExitProtocol;
    }
  }
  if (!ipc::send_frame(ctx.ipc_fd, ipc::FrameType::WorkerResponse,
                       ipc::encode(ipc::WorkerResponse{}))) {
    return kWorkerExitProtocol;
  }
  return kWorkerExitOk;
}

int static_analysis_worker_main(WorkerContext& ctx) {
  auto request = read_request(ctx.ipc_fd, ipc::WorkerRole::StaticAnalysis);
  if (!request) {
    send_error(ctx.ipc_fd, std::move(request).error());
    return kWorkerExitProtocol;
  }
  if (ctx.fds.size() != 1) {
    send_error(ctx.ipc_fd, Error{ErrorCode::InternalInvariant, "analysis worker fd layout"});
    return kWorkerExitInternal;
  }
  // The supervisor loaded and validated the rule packs (this worker cannot
  // read any configuration directory); they arrive right after the request.
  auto pack_frame = ipc::recv_frame(ctx.ipc_fd);
  if (!pack_frame) {
    send_error(ctx.ipc_fd, std::move(pack_frame).error());
    return kWorkerExitProtocol;
  }
  if (pack_frame->type != ipc::FrameType::RulePack) {
    send_error(ctx.ipc_fd, Error{ErrorCode::InternalProtocol,
                                 "IPC protocol violation: expected the rule pack"});
    return kWorkerExitProtocol;
  }
  auto pack = ipc::decode_rule_pack(pack_frame->payload);
  if (!pack) {
    send_error(ctx.ipc_fd, std::move(pack).error());
    return kWorkerExitProtocol;
  }
  pack_frame->payload.clear();
  pack_frame->payload.shrink_to_fit();
  ipc::ManifestDecoder decoder;
  while (!decoder.complete()) {
    auto frame = ipc::recv_frame(ctx.ipc_fd);
    if (!frame) {
      send_error(ctx.ipc_fd, std::move(frame).error());
      return kWorkerExitProtocol;
    }
    if (auto r = decoder.feed(*frame); !r) {
      send_error(ctx.ipc_fd, std::move(r).error());
      return kWorkerExitProtocol;
    }
  }
  auto manifest = decoder.take();
  if (!manifest) {
    send_error(ctx.ipc_fd, std::move(manifest).error());
    return kWorkerExitProtocol;
  }
  if (auto r = ingestion::validate_manifest(*manifest, request->limits.max_extracted_bytes); !r) {
    send_error(ctx.ipc_fd, std::move(r).error());
    return kWorkerExitProtocol;
  }
  analyzers::DirectoryBlobSource blobs(ctx.fds[0]);
  analyzers::ContainerAnalysisOptions options;
  options.artifact_sha256 = request->artifact_sha256;
  options.build_root = request->build_root;
  auto findings = analyzers::analyze_container(*manifest, blobs, options);
  if (!findings) {
    send_error(ctx.ipc_fd, std::move(findings).error());
    return kWorkerExitOk;
  }

  // Script analysis: every install-time script, bound to its member digest.
  auto rules = analyzers::CompiledRulePack::compile(*pack);
  if (!rules) {
    Error e = std::move(rules).error();
    send_error(ctx.ipc_fd,
               Error{ErrorCode::InternalProtocol,
                     "IPC protocol violation: rule pack does not compile: " + e.message});
    return kWorkerExitProtocol;
  }
  analyzers::ScriptAnalysisOptions script_options;
  script_options.package_name = manifest->metadata.name;
  script_options.shipped_paths = analyzers::shipped_paths(*manifest);
  auto scripts = analyzers::analyze_scripts(*manifest, blobs, *rules, script_options);
  if (!scripts) {
    send_error(ctx.ipc_fd, std::move(scripts).error());
    return kWorkerExitOk;
  }
  for (Finding& f : scripts->findings) {
    findings->push_back(std::move(f));
  }
  scripts->findings.clear();
  scripts->findings.shrink_to_fit();

  // Phase 4A: ELF hardening (member digests), then file modes, ownership,
  // capabilities, sensitive paths and supply-chain metadata.
  analyzers::ElfOptions elf_options;
  elf_options.max_image_bytes = analyzers::elf_image_budget(request->limits.max_memory_mb);
  auto elfs = analyzers::analyze_elfs(*manifest, blobs, elf_options);
  if (!elfs) {
    send_error(ctx.ipc_fd, std::move(elfs).error());
    return kWorkerExitOk;
  }
  analyzers::FsAnalysisOptions fs_options;
  fs_options.elf_summaries = &elfs->summaries;
  fs_options.rules = &*rules;
  fs_options.parse_limits = script_options.parse_limits;
  fs_options.model_limits = script_options.model_limits;
  fs_options.perl_limits = script_options.perl_limits;
  auto filesystem = analyzers::analyze_filesystem(*manifest, blobs, fs_options);
  if (!filesystem) {
    send_error(ctx.ipc_fd, std::move(filesystem).error());
    return kWorkerExitOk;
  }
  for (Finding& f : elfs->findings) {
    findings->push_back(std::move(f));
  }
  for (Finding& f : filesystem->findings) {
    findings->push_back(std::move(f));
  }

  // Findings travel in bounded batches, then the response carries the count
  // and the per-script coverage.
  for (const ipc::Frame& frame : ipc::encode_findings(*findings)) {
    if (!ipc::send_frame(ctx.ipc_fd, frame.type, frame.payload)) {
      return kWorkerExitProtocol;
    }
  }
  ipc::WorkerResponse response;
  response.batched_findings = static_cast<std::uint32_t>(findings->size());
  response.script_coverage = std::move(scripts->coverage);
  // Phase 4C: the per-object ELF facts the diff engine compares across
  // versions (the map is keyed by entry index, i.e. in elf_candidates order).
  response.elf_summaries.reserve(elfs->summaries.size());
  for (const auto& [index, summary] : elfs->summaries) {
    response.elf_summaries.push_back(analyzers::to_record(index, summary));
  }
  if (!ipc::send_frame(ctx.ipc_fd, ipc::FrameType::WorkerResponse, ipc::encode(response))) {
    return kWorkerExitProtocol;
  }
  return kWorkerExitOk;
}

}  // namespace packguard::sandbox
