// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Safe ingestion of hostile packages. Runs exclusively inside the isolated
// ingestion worker (Worker A); the fuzzers call it in-process with
// memory-backed sources and sinks.
//
//   * The artifact type is decided by magic bytes, never by file name.
//   * Only the ar and tar formats and in-process decompressors are enabled.
//   * Decompression bombs are stopped in real time: decompressed bytes and the
//     decompressed:compressed ratio are checked inside libarchive's read
//     callback and after every data block (CONT-BOMB-001, exit code 2).
//   * Member names never reach the filesystem: regular-file payloads are
//     written to flat blobs named by entry index; links and special files are
//     only recorded.
//   * Every regular file is hashed (SHA-256) and classified by magic bytes.
//   * The SHA-256 of all ingested bytes is compared with the digest the parent
//     computed, so findings are bound to exactly the bytes that were analysed.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>

#include <packguard/core/artifact.hpp>
#include <packguard/core/result.hpp>
#include <packguard/core/sha256.hpp>
#include <packguard/core/unique_fd.hpp>
#include <packguard/ingestion/manifest.hpp>
#include <packguard/rules/policy.hpp>

namespace packguard::ingestion {

// The ratio guard only applies once this many bytes have been decompressed,
// so that tiny, highly compressible files do not trip it.
inline constexpr std::uint64_t kRatioEnforcementFloorBytes = 1ULL * 1024ULL * 1024ULL;
inline constexpr std::size_t kMaxMetadataFileBytes = std::size_t{1} * 1024U * 1024U;
inline constexpr std::size_t kMaxPkgbuildBytes = std::size_t{16} * 1024U * 1024U;
inline constexpr std::size_t kMaxBuildDirectoryDepth = 32;
inline constexpr std::size_t kSourceChunkBytes = std::size_t{16} * 1024U;

// --- Byte sources -------------------------------------------------------------

class ByteSource {
 public:
  ByteSource() = default;
  ByteSource(const ByteSource&) = delete;
  ByteSource& operator=(const ByteSource&) = delete;
  ByteSource(ByteSource&&) = delete;
  ByteSource& operator=(ByteSource&&) = delete;
  virtual ~ByteSource() = default;

  // Reads up to dst.size() bytes. Returns 0 at end of input.
  [[nodiscard]] virtual Result<std::size_t> read(std::span<std::byte> dst) = 0;
};

// Reads sequentially from a descriptor (EINTR-safe). Does not own the fd.
class FdByteSource final : public ByteSource {
 public:
  explicit FdByteSource(int fd) noexcept : fd_(fd) {}
  [[nodiscard]] Result<std::size_t> read(std::span<std::byte> dst) override;

 private:
  int fd_;
};

class MemoryByteSource final : public ByteSource {
 public:
  explicit MemoryByteSource(std::span<const std::byte> data) noexcept : data_(data) {}
  [[nodiscard]] Result<std::size_t> read(std::span<std::byte> dst) override;

 private:
  std::span<const std::byte> data_;
  std::size_t offset_{0};
};

// --- Blob sinks ---------------------------------------------------------------

class BlobWriter {
 public:
  BlobWriter() = default;
  BlobWriter(const BlobWriter&) = delete;
  BlobWriter& operator=(const BlobWriter&) = delete;
  BlobWriter(BlobWriter&&) = delete;
  BlobWriter& operator=(BlobWriter&&) = delete;
  virtual ~BlobWriter() = default;

  [[nodiscard]] virtual Result<void> write_at(std::uint64_t offset,
                                              std::span<const std::byte> data) = 0;
  // Completes the blob; `logical_size` includes trailing holes.
  [[nodiscard]] virtual Result<void> finish(std::uint64_t logical_size) = 0;
};

class BlobSink {
 public:
  BlobSink() = default;
  BlobSink(const BlobSink&) = delete;
  BlobSink& operator=(const BlobSink&) = delete;
  BlobSink(BlobSink&&) = delete;
  BlobSink& operator=(BlobSink&&) = delete;
  virtual ~BlobSink() = default;

  [[nodiscard]] virtual Result<std::unique_ptr<BlobWriter>> create(std::uint32_t index) = 0;
};

// Creates blob_name(index) inside `dir_fd` with O_CREAT|O_EXCL|O_NOFOLLOW,
// mode 0600. Does not own the directory descriptor.
class DirectoryBlobSink final : public BlobSink {
 public:
  explicit DirectoryBlobSink(int dir_fd) noexcept : dir_fd_(dir_fd) {}
  [[nodiscard]] Result<std::unique_ptr<BlobWriter>> create(std::uint32_t index) override;

 private:
  int dir_fd_;
};

// Keeps blobs in memory (tests and fuzzers).
class MemoryBlobSink final : public BlobSink {
 public:
  [[nodiscard]] Result<std::unique_ptr<BlobWriter>> create(std::uint32_t index) override;
  [[nodiscard]] const std::map<std::uint32_t, std::string>& blobs() const noexcept {
    return blobs_;
  }

 private:
  std::map<std::uint32_t, std::string> blobs_;
};

// --- Ingestion ---------------------------------------------------------------

struct IngestOptions {
  ArtifactKind kind{ArtifactKind::DebPackage};  // DebPackage, ArchPackage or Pkgbuild
  std::string artifact_name;                    // file name used for extension checks
  rules::Limits limits;
  // When set, the SHA-256 of the ingested bytes must match (TOCTOU guard).
  std::optional<Sha256Digest> expected_sha256;
};

// .deb / .pkg.tar.* from a sequential byte source.
[[nodiscard]] Result<PackageManifest> ingest_package(ByteSource& source,
                                                     const IngestOptions& options, BlobSink& sink);

// A PKGBUILD build directory (target_is_directory) or a lone PKGBUILD file.
[[nodiscard]] Result<PackageManifest> ingest_pkgbuild(int target_fd, bool target_is_directory,
                                                      const IngestOptions& options, BlobSink& sink);

// Metadata parsers (exposed for unit tests). Each returns ContainerMalformed
// for structurally invalid input.
[[nodiscard]] Result<PackageMetadata> parse_deb_control(std::string_view text);
[[nodiscard]] Result<PackageMetadata> parse_pkginfo(std::string_view text);
// Best effort: only a single, simple top-level `pkgname=` assignment is
// recognised; anything that needs shell evaluation yields no name.
[[nodiscard]] PackageMetadata parse_pkgbuild_metadata(std::string_view text);

}  // namespace packguard::ingestion
