// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Binary IPC between the supervisor (parent) and sandboxed workers.
//
// Transport: an AF_UNIX SOCK_SEQPACKET socketpair. SEQPACKET preserves
// message boundaries but the kernel caps a single message at the socket
// buffer size, so each frame is split into packets of at most
// kMaxPacketSize bytes. The first packet carries a 12-byte header:
//
//     u32 magic "PGW1" | u8 version | u8 frame type | u16 reserved (0) | u32 length
//
// followed by the first payload bytes; continuation packets carry payload
// only. Frames larger than kMaxFramePayload (16 MiB), oversized or truncated
// packets, ancillary data (SCM_RIGHTS), unknown frame types and trailing
// bytes are protocol errors. All I/O is EINTR-safe; the parent side uses
// deadlines, workers block (the parent enforces wall-clock time).
//
// Messages are encoded as little-endian fixed-width integers and
// length-prefixed byte strings with per-field bounds. Every decoder
// range-checks enumerations and rejects trailing bytes: whatever a worker
// sends is untrusted.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/analyzers/coverage.hpp>
#include <packguard/analyzers/elf_summary.hpp>
#include <packguard/core/artifact.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/core/result.hpp>
#include <packguard/core/sha256.hpp>
#include <packguard/core/unique_fd.hpp>
#include <packguard/ingestion/manifest.hpp>
#include <packguard/rules/policy.hpp>
#include <packguard/rules/rule_pack.hpp>

namespace packguard::sandbox::ipc {

using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;

inline constexpr std::size_t kMaxFramePayload = std::size_t{16} * 1024U * 1024U;
inline constexpr std::size_t kMaxPacketSize = std::size_t{32} * 1024U;
inline constexpr std::size_t kFrameHeaderSize = 12;
inline constexpr std::uint32_t kFrameMagic = 0x31574750U;  // bytes "PGW1"
inline constexpr std::uint8_t kProtocolVersion = 1;
// Manifest entries are batched into frames of at most this many bytes.
inline constexpr std::size_t kManifestBatchBytes = std::size_t{4} * 1024U * 1024U;
inline constexpr std::size_t kMaxErrorMessageBytes = 8192;
inline constexpr std::size_t kMaxDegradations = 32;
inline constexpr std::size_t kMaxDegradationBytes = 1024;
// 2: Phase 4A, entries carry an optional decoded file capability.
// 3: Phase 4C, the header carries the package relations.
inline constexpr std::uint32_t kManifestWireVersion = 3;
// Findings travel in WorkerFindings frames of at most this many bytes.
inline constexpr std::size_t kFindingsBatchBytes = std::size_t{4} * 1024U * 1024U;
// Upper bound on findings from one static-analysis worker. Every analyzer
// has a fixed share (checked by static_assert in worker_roles.cpp):
//   container  5 rules x analyzers::kMaxFindingsPerRule (256)   = 1280
//   scripts    analyzers::kMaxScriptFindings                     = 4096
//   ELF        analyzers::kMaxElfFindings                        = 1024
//   FS/supply  analyzers::kMaxFsFindings                         = 1024
//                                                          total = 7424
// Phase 4C: the diff engine runs in the supervisor and produces at most
// diff::kMaxDiffFindings (768) findings of its own; the shares including the
// diff share still add up to at most 8192 (checked in worker_roles.cpp).
inline constexpr std::size_t kMaxWorkerFindings = 8192;
inline constexpr std::uint32_t kRulePackWireVersion = 1;
inline constexpr std::size_t kMaxRulePackWireBytes = std::size_t{8} * 1024U * 1024U;

enum class FrameType : std::uint8_t {
  WorkerRequest = 1,    // parent -> worker
  ManifestHeader = 2,   // worker A -> parent, parent -> worker B
  ManifestEntries = 3,  // worker A -> parent, parent -> worker B
  SandboxReport = 4,    // worker -> parent (first frame, before untrusted input)
  WorkerResponse = 5,   // worker -> parent (last frame)
  WorkerFindings = 6,   // worker B -> parent: a batch of findings (before WorkerResponse)
  RulePack = 7,         // parent -> worker B: validated script rules (after WorkerRequest)
};

[[nodiscard]] std::string_view to_string(FrameType type) noexcept;

struct Frame {
  FrameType type{FrameType::WorkerResponse};
  std::vector<std::byte> payload;
};

// --- Transport -------------------------------------------------------------------

struct SocketPair {
  UniqueFd parent;
  UniqueFd child;
};

// socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC).
[[nodiscard]] Result<SocketPair> make_socket_pair();

// Splits a frame into wire packets (the first one carries the header).
[[nodiscard]] Result<std::vector<std::vector<std::byte>>> packetize(
    FrameType type, std::span<const std::byte> payload);

// Incremental reassembly of packets into frames.
class FrameAssembler {
 public:
  // Returns a frame when `packet` completes one, nullopt when more packets
  // are needed, or an InternalProtocol error.
  [[nodiscard]] Result<std::optional<Frame>> feed(std::span<const std::byte> packet);
  [[nodiscard]] bool idle() const noexcept { return !in_progress_; }

 private:
  bool in_progress_{false};
  FrameType type_{FrameType::WorkerResponse};
  std::size_t expected_{0};
  std::vector<std::byte> payload_;
};

// One packet. With a deadline the call polls and fails with TimeoutExpired;
// it fails with SandboxInterrupted when cancellation was requested.
[[nodiscard]] Result<void> send_packet(int fd, std::span<const std::byte> packet,
                                       std::optional<Deadline> deadline);
// nullopt: orderly end of stream (peer closed).
[[nodiscard]] Result<std::optional<std::vector<std::byte>>> recv_packet(
    int fd, std::optional<Deadline> deadline);

[[nodiscard]] Result<void> send_frame(int fd, FrameType type, std::span<const std::byte> payload,
                                      std::optional<Deadline> deadline = std::nullopt);
// End of stream before a complete frame is an InternalProtocol error.
[[nodiscard]] Result<Frame> recv_frame(int fd, std::optional<Deadline> deadline = std::nullopt);

// --- Messages ------------------------------------------------------------------------

enum class WorkerRole : std::uint8_t { Ingestion = 1, StaticAnalysis = 2 };

[[nodiscard]] std::string_view to_string(WorkerRole role) noexcept;

struct WorkerRequest {
  WorkerRole role{WorkerRole::Ingestion};
  ArtifactKind artifact_kind{ArtifactKind::DebPackage};  // never PackageDiff
  bool artifact_is_directory{false};                     // PKGBUILD build directory
  std::string artifact_name;
  std::string build_root;  // absolute build directory path (PKGBUILD directory scans)
  Sha256Digest artifact_sha256;
  rules::Limits limits;

  friend bool operator==(const WorkerRequest&, const WorkerRequest&) = default;
};

// Sent by every worker after its sandbox is in place and before it reads any
// untrusted input, so a later compromise cannot suppress it.
struct SandboxReport {
  bool privileges_dropped{false};
  std::uint32_t uid{0};
  std::uint32_t gid{0};
  bool namespaces_isolated{false};
  std::uint32_t landlock_abi{0};  // 0: Landlock not enforced
  bool seccomp_enforced{false};
  bool address_space_limited{false};
  std::vector<std::string> degradations;  // explicit warnings (balanced/permissive)

  friend bool operator==(const SandboxReport&, const SandboxReport&) = default;
};

struct WorkerResponse {
  std::optional<Error> error;
  std::vector<Finding> findings;  // inline findings (tests, small responses)
  // Static-analysis worker: findings already sent in WorkerFindings frames
  // (the supervisor checks the count), and one coverage record per
  // manifest.script_entries item.
  std::uint32_t batched_findings{0};
  std::vector<analyzers::ScriptCoverage> script_coverage;
  // Phase 4C: one record per manifest.elf_candidates entry, in order
  // (validated by sandbox::validate_elf_summaries).
  std::vector<analyzers::ElfSummaryRecord> elf_summaries{};
};

[[nodiscard]] std::vector<std::byte> encode(const WorkerRequest& message);
[[nodiscard]] std::vector<std::byte> encode(const SandboxReport& message);
[[nodiscard]] std::vector<std::byte> encode(const WorkerResponse& message);
[[nodiscard]] std::vector<std::byte> encode(const rules::RulePack& pack);

[[nodiscard]] Result<WorkerRequest> decode_worker_request(std::span<const std::byte> payload);
[[nodiscard]] Result<SandboxReport> decode_sandbox_report(std::span<const std::byte> payload);
[[nodiscard]] Result<WorkerResponse> decode_worker_response(std::span<const std::byte> payload);
// Decodes and validates (rules::validate_rule_pack) a rule pack. Any
// violation is an InternalProtocol error.
[[nodiscard]] Result<rules::RulePack> decode_rule_pack(std::span<const std::byte> payload);

// Findings are split into WorkerFindings frames of at most
// kFindingsBatchBytes each (a single finding always fits).
[[nodiscard]] std::vector<Frame> encode_findings(const std::vector<Finding>& findings);
// One WorkerFindings frame; at most `max_findings` findings are accepted.
[[nodiscard]] Result<std::vector<Finding>> decode_findings_batch(std::span<const std::byte> payload,
                                                                 std::size_t max_findings);

// A manifest travels as one ManifestHeader frame followed by as many
// ManifestEntries frames as needed (each at most kManifestBatchBytes).
[[nodiscard]] std::vector<Frame> encode_manifest(const ingestion::PackageManifest& manifest);

class ManifestDecoder {
 public:
  [[nodiscard]] Result<void> feed(const Frame& frame);
  [[nodiscard]] bool complete() const noexcept { return have_header_ && remaining_ == 0; }
  // Valid once complete(); the decoder is then spent.
  [[nodiscard]] Result<ingestion::PackageManifest> take();

 private:
  bool have_header_{false};
  std::size_t remaining_{0};
  ingestion::PackageManifest manifest_;
};

// Helpers for errors that cross the boundary.
[[nodiscard]] std::optional<ErrorCode> error_code_from_wire(std::uint8_t value) noexcept;

}  // namespace packguard::sandbox::ipc
