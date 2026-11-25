// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// libFuzzer harness for the ingestion worker's parsing path, run in-process
// (no sandbox) with memory-backed sources and sinks:
//
//   magic bytes -> libarchive (ar / tar / every in-process decompressor)
//   -> bomb guard -> manifest -> IPC encode/decode round trip
//   -> container integrity analyzer.
//
// The first input byte selects the artifact kind and file name suffix (so
// extension/magic contradictions are exercised); the rest is the artifact.
// Any manifest the ingestion layer accepts must validate, survive the IPC
// round trip unchanged, and be analysable without error.
//
//   CXX=clang++ cmake -S . -B build-fuzz -DPACKGUARD_BUILD_FUZZERS=ON \
//       -DPACKGUARD_ENABLE_SANITIZERS=ON -DCMAKE_BUILD_TYPE=Debug -DPACKGUARD_BUILD_TESTS=OFF
//   ./build-fuzz/fuzz/fuzz_archive_ingestion -max_total_time=600 seeds/
// (seeds: run packguard_corpus_gen to write the synthetic corpus)

#include <array>
#include <clocale>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>

#include <packguard/analyzers/container_analyzer.hpp>
#include <packguard/ingestion/ingest.hpp>
#include <packguard/sandbox/ipc.hpp>

namespace {

using namespace packguard;

constexpr std::array<const char*, 8> kNames = {
    "fuzz_1.0_amd64.deb",       "fuzz-1-1-x86_64.pkg.tar.zst", "fuzz-1-1-any.pkg.tar.xz",
    "fuzz-1-1-any.pkg.tar.gz",  "fuzz-1-1-any.pkg.tar",        "fuzz-1-1-any.pkg.tar.bz2",
    "fuzz-1-1-any.pkg.tar.lz4", "fuzz-1-1-any.pkg.tar.zst"};

[[noreturn]] void invariant_violated() {
  __builtin_trap();
}

}  // namespace

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/) {
  // Same locale as the ingestion worker (UTF-8 member names stay intact).
  if (std::setlocale(LC_CTYPE, "C.UTF-8") == nullptr) {
    static_cast<void>(std::setlocale(LC_CTYPE, "C.utf8"));
  }
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 1) {
    return 0;
  }
  const char* name = kNames[data[0] % kNames.size()];
  const auto artifact = std::as_bytes(std::span<const std::uint8_t>(data + 1, size - 1));

  ingestion::IngestOptions options;
  options.kind = std::string_view(name).ends_with(".deb") ? ArtifactKind::DebPackage
                                                          : ArtifactKind::ArchPackage;
  options.artifact_name = name;
  options.limits.max_extracted_bytes = rules::kMaxExtractedBytesBounds.min;  // 1 MiB
  options.limits.max_compression_ratio = 100;

  ingestion::MemoryByteSource source(artifact);
  ingestion::MemoryBlobSink sink;
  auto manifest = ingestion::ingest_package(source, options, sink);
  if (!manifest) {
    // Every rejection must be a fail-closed category (never operational).
    const auto category = manifest.error().category();
    if (category != ErrorCategory::Container && category != ErrorCategory::Internal &&
        category != ErrorCategory::Io) {
      invariant_violated();
    }
    return 0;
  }

  if (!ingestion::validate_manifest(*manifest, options.limits.max_extracted_bytes)) {
    invariant_violated();
  }
  if (manifest->compressed_bytes != artifact.size()) {
    invariant_violated();  // every input byte was hashed and counted
  }

  sandbox::ipc::ManifestDecoder decoder;
  for (const auto& frame : sandbox::ipc::encode_manifest(*manifest)) {
    if (!decoder.feed(frame)) {
      invariant_violated();
    }
  }
  auto decoded = decoder.take();
  if (!decoded || !(*decoded == *manifest)) {
    invariant_violated();
  }

  analyzers::MemoryBlobSource blobs(sink.blobs());
  analyzers::ContainerAnalysisOptions analysis;
  analysis.artifact_sha256 = manifest->artifact_sha256;
  auto findings = analyzers::analyze_container(*decoded, blobs, analysis);
  if (!findings) {
    invariant_violated();
  }
  for (const Finding& f : *findings) {
    if (!validate_finding(f)) {
      invariant_violated();
    }
  }
  sandbox::ipc::WorkerResponse response;
  response.findings = std::move(*findings);
  if (!sandbox::ipc::decode_worker_response(sandbox::ipc::encode(response))) {
    invariant_violated();
  }
  return 0;
}
