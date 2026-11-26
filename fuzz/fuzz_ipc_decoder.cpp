// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// libFuzzer harness for the supervisor's side of the IPC trust boundary:
// everything a (possibly compromised) worker can send. The first byte picks
// the decoder; the rest is fed to it as packets / payloads. Phase 3 adds
// WorkerFindings batches and, for the analysis worker's side, the RulePack
// frame.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

#include <packguard/core/finding.hpp>
#include <packguard/ingestion/manifest.hpp>
#include <packguard/rules/policy.hpp>
#include <packguard/rules/rule_pack.hpp>
#include <packguard/sandbox/ipc.hpp>

using namespace packguard;
using namespace packguard::sandbox::ipc;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 1) {
    return 0;
  }
  const auto payload = std::as_bytes(std::span<const std::uint8_t>(data + 1, size - 1));
  switch (data[0] % 7) {
    case 0: {
      // A sequence of packets; each is prefixed by a one-byte length.
      FrameAssembler assembler;
      std::size_t pos = 0;
      while (pos < payload.size()) {
        const std::size_t want = std::to_integer<std::size_t>(payload[pos]) + 1;
        ++pos;
        const std::size_t take = std::min(want, payload.size() - pos);
        auto r = assembler.feed(payload.subspan(pos, take));
        pos += take;
        if (!r) {
          break;
        }
      }
      break;
    }
    case 1:
      static_cast<void>(decode_worker_response(payload));
      break;
    case 2:
      static_cast<void>(decode_sandbox_report(payload));
      break;
    case 3:
      static_cast<void>(decode_worker_request(payload));
      break;
    case 4: {
      // Header frame, then one entries frame; the split point comes from the input.
      if (payload.empty()) {
        break;
      }
      const std::size_t split =
          std::min(payload.size() - 1, std::to_integer<std::size_t>(payload[0]) * 4);
      const auto rest = payload.subspan(1);
      const auto header_bytes = rest.first(std::min(split, rest.size()));
      const auto entry_bytes = rest.subspan(header_bytes.size());
      ManifestDecoder decoder;
      if (!decoder.feed(
              Frame{FrameType::ManifestHeader, {header_bytes.begin(), header_bytes.end()}})) {
        break;
      }
      if (!decoder.complete()) {
        static_cast<void>(decoder.feed(
            Frame{FrameType::ManifestEntries, {entry_bytes.begin(), entry_bytes.end()}}));
      }
      if (decoder.complete()) {
        if (auto m = decoder.take(); m) {
          static_cast<void>(ingestion::validate_manifest(*m, rules::kMaxExtractedBytesBounds.max));
        }
      }
      break;
    }
    case 5: {
      // WorkerFindings: never more findings than the receiver allows. Field
      // validation happens afterwards in validate_worker_findings(); run it
      // too, so a decoded finding can never crash the validator.
      const std::size_t max =
          std::to_integer<std::size_t>(payload.empty() ? std::byte{0} : payload[0]) + 1;
      if (auto batch = decode_findings_batch(payload, max); batch) {
        if (batch->empty() || batch->size() > max) {
          __builtin_trap();
        }
        for (const Finding& f : *batch) {
          static_cast<void>(validate_finding(f));
        }
      }
      break;
    }
    case 6:
      // RulePack: anything accepted is a valid pack.
      if (auto pack = decode_rule_pack(payload); pack) {
        if (!rules::validate_rule_pack(*pack).has_value()) {
          __builtin_trap();
        }
      }
      break;
    default:
      break;
  }
  return 0;
}
