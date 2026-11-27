// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Internal building blocks shared by the deb, Arch and PKGBUILD readers.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/result.hpp>
#include <packguard/core/sha256.hpp>
#include <packguard/ingestion/archive_reader.hpp>
#include <packguard/ingestion/ingest.hpp>
#include <packguard/ingestion/magic_bytes.hpp>
#include <packguard/ingestion/manifest.hpp>

struct archive_entry;

namespace packguard::ingestion::detail {

enum class BudgetMode : std::uint8_t {
  Archive,    // compressed input: size AND ratio limits, violations are bombs
  Directory,  // plain files: size limit only, violations are limit errors
};

// Tracks everything that a hostile container could inflate.
class ExtractionBudget {
 public:
  ExtractionBudget(const rules::Limits& limits, BudgetMode mode) noexcept
      : limits_(limits), mode_(mode) {}

  void add_compressed(std::uint64_t bytes) noexcept;

  // Records the decompressed position of the stream being read and enforces
  // the limits in real time.
  [[nodiscard]] Result<void> update_stream(std::uint64_t position, std::string_view where);
  // Folds the current stream into the running total (next stream starts at 0).
  void close_stream() noexcept;

  // Directory mode: bytes copied count as both read and produced.
  [[nodiscard]] Result<void> add_plain(std::uint64_t bytes, std::string_view where);

  // Declared payload size of a regular file (sparse files included).
  [[nodiscard]] Result<void> reserve_payload(std::uint64_t declared, std::string_view where);

  [[nodiscard]] Result<void> count_entry();

  [[nodiscard]] std::uint64_t compressed() const noexcept { return compressed_; }
  [[nodiscard]] std::uint64_t uncompressed() const noexcept;

 private:
  [[nodiscard]] Result<void> check(std::string_view where);

  rules::Limits limits_;
  BudgetMode mode_;
  std::uint64_t compressed_{0};
  std::uint64_t finished_streams_{0};
  std::uint64_t current_stream_{0};
  std::uint64_t payload_{0};
  std::size_t entries_{0};
};

// The outermost input: reads the artifact, hashes every byte, counts
// compressed bytes and (optionally) polices the archive it feeds.
class SourceInput final : public ArchiveInput {
 public:
  SourceInput(ByteSource& source, ExtractionBudget& budget, Sha256Hasher& hasher) noexcept
      : source_(source), budget_(budget), hasher_(hasher) {}

  // Reads (and retains) up to `n` leading bytes without consuming them.
  [[nodiscard]] Result<std::span<const std::byte>> peek(std::size_t n);

  // When set, the archive reading from this input is a decompressing stream
  // whose position is checked against the budget on every refill.
  void set_track_stream(bool track, std::string label) noexcept {
    track_stream_ = track;
    label_ = std::move(label);
  }

  [[nodiscard]] Result<std::span<const std::byte>> next_chunk(struct archive* reader) override;

  // Consumes (hashes and counts) the rest of the input.
  [[nodiscard]] Result<void> drain();

 private:
  [[nodiscard]] Result<std::size_t> pull(std::span<std::byte> dst);

  ByteSource& source_;
  ExtractionBudget& budget_;
  Sha256Hasher& hasher_;
  std::vector<std::byte> head_;
  std::size_t head_served_{0};
  bool head_replay_done_{false};
  bool track_stream_{false};
  std::string label_;
  std::array<std::byte, kSourceChunkBytes> buffer_{};
};

// Feeds a nested archive (a .deb member) from the outer archive's data.
class MemberInput final : public ArchiveInput {
 public:
  MemberInput(ArchiveReader& outer, ExtractionBudget& budget, std::string label) noexcept
      : outer_(outer), budget_(budget), label_(std::move(label)) {}

  [[nodiscard]] Result<std::span<const std::byte>> next_chunk(struct archive* reader) override;

 private:
  ArchiveReader& outer_;
  ExtractionBudget& budget_;
  std::string label_;
  std::array<std::byte, kSourceChunkBytes> buffer_{};
};

// Hashes, classifies and stores one regular file's payload.
class PayloadRecorder {
 public:
  PayloadRecorder(BlobWriter& writer, std::uint64_t declared_size,
                  std::size_t capture_limit) noexcept;

  // Offsets must be non-decreasing; gaps are holes (zeros).
  [[nodiscard]] Result<void> write(std::uint64_t offset, std::span<const std::byte> data,
                                   std::string_view where);

  struct Outcome {
    Sha256Digest sha256;
    ContentKind content{ContentKind::Empty};
    std::optional<std::string> captured;  // full content when capture was requested
  };
  [[nodiscard]] Result<Outcome> finish(std::string_view where);

  [[nodiscard]] Result<void> init();

 private:
  [[nodiscard]] Result<void> absorb(std::span<const std::byte> data);
  [[nodiscard]] Result<void> absorb_zeros(std::uint64_t count);

  BlobWriter& writer_;
  std::uint64_t declared_;
  std::size_t capture_limit_;
  std::uint64_t position_{0};
  std::optional<Sha256Hasher> hasher_;
  std::vector<std::byte> head_;
  std::string captured_;
  bool capture_overflow_{false};
};

enum class EntryRole : std::uint8_t { Payload, Metadata, Script, MetadataAndScript };

[[nodiscard]] EntryRole classify_role(EntryStream stream, const NormalizedPath& path) noexcept;

// Shared mutable state of one ingestion run.
struct IngestState {
  IngestState(PackageManifest& m, BlobSink& s, ExtractionBudget& b) noexcept
      : manifest(m), sink(s), budget(b) {}

  PackageManifest& manifest;
  BlobSink& sink;
  ExtractionBudget& budget;
  // Content of the last regular metadata file with a given normalised path.
  std::vector<std::pair<std::string, std::string>> captured;

  [[nodiscard]] std::optional<std::string_view> captured_file(std::string_view path) const;
  void add_role(std::uint32_t index, EntryRole role);
};

// Upper bound on extended attributes per tar member (pax records).
inline constexpr std::size_t kMaxXattrsPerMember = 1024;

// Decodes a security.capability xattr of a libarchive header into `e`.
[[nodiscard]] Result<void> record_capability(struct archive_entry* entry, ManifestEntry& e,
                                             std::string_view where);

// Builds the manifest entry for a libarchive header (no payload yet).
[[nodiscard]] Result<ManifestEntry> describe_entry(struct archive_entry* entry, EntryStream stream,
                                                   std::string_view label);

// Reads every member of a tar stream into the manifest.
// `capture_paths` lists normalised paths whose content must be captured.
[[nodiscard]] Result<void> ingest_tar_entries(ArchiveReader& reader, EntryStream stream,
                                              std::string_view label, IngestState& state,
                                              std::span<const std::string_view> capture_paths);

// Stores a payload that is already in memory (PKGBUILD).
[[nodiscard]] Result<PayloadRecorder::Outcome> store_buffer(BlobSink& sink, std::uint32_t index,
                                                            std::string_view content,
                                                            std::string_view where);

// Shared tail: drains the source, verifies the digest, fills counters and
// derived lists.
[[nodiscard]] Result<void> finalize_manifest(IngestState& state, SourceInput* source,
                                             Sha256Hasher* hasher, const IngestOptions& options);

[[nodiscard]] std::uint32_t next_index(const PackageManifest& manifest) noexcept;

[[nodiscard]] Unexpected<Error> malformed(std::string_view where, std::string_view what);

// Format-specific readers (deb_reader.cpp / arch_reader.cpp).
[[nodiscard]] Result<void> read_deb(SourceInput& input, const IngestOptions& options,
                                    IngestState& state);
[[nodiscard]] Result<void> read_arch(SourceInput& input, const IngestOptions& options,
                                     IngestState& state, Compression compression);

}  // namespace packguard::ingestion::detail
