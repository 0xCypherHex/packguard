// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Container integrity analyzer. Runs inside the static-analysis worker
// (Worker B) over the PackageManifest produced by Worker A, reading payload
// blobs read-only where content matters.
//
//   CONT-ZIPSLIP-001  critical  absolute member names, ".." traversal,
//                               symlinks escaping the extraction root, and
//                               members extracted *through* an earlier symlink
//   CONT-SHADOW-001   critical  duplicate normalised paths in one tar stream
//   CONT-DEV-001      critical  device nodes, FIFOs, sockets, escaping hardlinks
//   CONT-POLYGLOT-001 high      executables hidden in data-only trees, data
//                               files that embed an ELF image
//   CONT-MAGIC-001    high      file name extension contradicts magic bytes
//
// CONT-BOMB-001 (decompression bomb) is not a finding: the ingestion worker
// aborts and the scan fails closed with exit code 2.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/finding.hpp>
#include <packguard/core/result.hpp>
#include <packguard/core/sha256.hpp>
#include <packguard/ingestion/manifest.hpp>

namespace packguard::analyzers {

inline constexpr std::string_view kRuleZipSlip = "CONT-ZIPSLIP-001";
inline constexpr std::string_view kRuleShadow = "CONT-SHADOW-001";
inline constexpr std::string_view kRuleDevice = "CONT-DEV-001";
inline constexpr std::string_view kRulePolyglot = "CONT-POLYGLOT-001";
inline constexpr std::string_view kRuleMagic = "CONT-MAGIC-001";
inline constexpr std::string_view kRuleBomb = "CONT-BOMB-001";

// Reports stay readable and bounded: beyond this many findings for one rule
// the remainder is summarised in the last finding's evidence.
inline constexpr std::size_t kMaxFindingsPerRule = 256;
// Rules that produce findings (CONT-BOMB-001 aborts the scan instead), for
// the static-analysis worker's finding budget.
inline constexpr std::size_t kContainerRuleCount = 5;
// How far into a data file (PNG, PDF, ...) to look for an embedded ELF image.
inline constexpr std::size_t kPolyglotScanBytes = std::size_t{4} * 1024U * 1024U;

// Read-only access to the payload blobs of a manifest.
class BlobSource {
 public:
  BlobSource() = default;
  BlobSource(const BlobSource&) = delete;
  BlobSource& operator=(const BlobSource&) = delete;
  BlobSource(BlobSource&&) = delete;
  BlobSource& operator=(BlobSource&&) = delete;
  virtual ~BlobSource() = default;

  [[nodiscard]] virtual Result<std::uint64_t> size(std::uint32_t index) = 0;
  [[nodiscard]] virtual Result<std::string> read(std::uint32_t index, std::uint64_t offset,
                                                 std::size_t max_bytes) = 0;
};

// Blobs stored in a workspace directory (opened O_RDONLY|O_NOFOLLOW).
class DirectoryBlobSource final : public BlobSource {
 public:
  explicit DirectoryBlobSource(int dir_fd) noexcept : dir_fd_(dir_fd) {}
  [[nodiscard]] Result<std::uint64_t> size(std::uint32_t index) override;
  [[nodiscard]] Result<std::string> read(std::uint32_t index, std::uint64_t offset,
                                         std::size_t max_bytes) override;

 private:
  int dir_fd_;
};

class MemoryBlobSource final : public BlobSource {
 public:
  explicit MemoryBlobSource(const std::map<std::uint32_t, std::string>& blobs) noexcept
      : blobs_(blobs) {}
  [[nodiscard]] Result<std::uint64_t> size(std::uint32_t index) override;
  [[nodiscard]] Result<std::string> read(std::uint32_t index, std::uint64_t offset,
                                         std::size_t max_bytes) override;

 private:
  const std::map<std::uint32_t, std::string>& blobs_;
};

struct ContainerAnalysisOptions {
  Sha256Digest artifact_sha256;  // every container finding is bound to the artifact
  // PKGBUILD directory scans: absolute path of the build directory, used to
  // decide whether absolute symlink targets stay inside it.
  std::string build_root;
};

// Fails (InternalProtocol) if the blobs do not match the manifest.
[[nodiscard]] Result<std::vector<Finding>> analyze_container(
    const ingestion::PackageManifest& manifest, BlobSource& blobs,
    const ContainerAnalysisOptions& options);

}  // namespace packguard::analyzers
