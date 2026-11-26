// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// RAII wrappers over libarchive's read API, restricted to what PackGuard
// needs: the ar and tar formats and the in-process decompressors only. Filters
// that libarchive would implement by spawning an external program (lrzip,
// lzop, grzip, ...) are never registered.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include <packguard/core/result.hpp>
#include <packguard/ingestion/manifest.hpp>

struct archive;
struct archive_entry;

namespace packguard::ingestion {

// Supplies compressed input to libarchive. Implementations must not throw
// through libarchive: errors are stored and surface as ARCHIVE_FATAL.
class ArchiveInput {
 public:
  ArchiveInput() = default;
  ArchiveInput(const ArchiveInput&) = delete;
  ArchiveInput& operator=(const ArchiveInput&) = delete;
  ArchiveInput(ArchiveInput&&) = delete;
  ArchiveInput& operator=(ArchiveInput&&) = delete;
  virtual ~ArchiveInput() = default;

  // Returns the next chunk (empty at end of input). `reader` is the archive
  // that requested the data; implementations may inspect its counters.
  [[nodiscard]] virtual Result<std::span<const std::byte>> next_chunk(struct archive* reader) = 0;

  // Error recorded by the read callback, if any (taken once).
  [[nodiscard]] std::optional<Error> take_error() noexcept;
  void record_error(Error error) noexcept;
  [[nodiscard]] bool has_error() const noexcept { return error_.has_value(); }

 private:
  std::optional<Error> error_;
};

enum class ArchiveFormat : std::uint8_t { Ar, Tar };

class ArchiveReader {
 public:
  // Registers exactly one format and at most one decompression filter.
  [[nodiscard]] static Result<ArchiveReader> create(ArchiveFormat format, Compression compression);

  ArchiveReader(ArchiveReader&&) noexcept = default;
  ArchiveReader& operator=(ArchiveReader&&) noexcept = default;
  ArchiveReader(const ArchiveReader&) = delete;
  ArchiveReader& operator=(const ArchiveReader&) = delete;
  ~ArchiveReader() = default;

  // Opens the archive over `input`, which must outlive the reader. Verifies
  // that the filter chain libarchive selected is exactly the requested one.
  [[nodiscard]] Result<void> open(ArchiveInput& input, std::string_view what);

  // ARCHIVE_EOF -> nullptr. Warnings and failures are ContainerMalformed
  // (or the error recorded by the input, e.g. a decompression bomb).
  [[nodiscard]] Result<struct archive_entry*> next_header(std::string_view what);

  struct Block {
    std::span<const std::byte> data;
    std::uint64_t offset{0};
    bool eof{false};
  };
  [[nodiscard]] Result<Block> read_block(std::string_view what);

  // Plain sequential read of the current entry's data (0 at end of entry).
  [[nodiscard]] Result<std::size_t> read_data(std::span<std::byte> dst, std::string_view what);

  [[nodiscard]] Result<void> skip_data(std::string_view what);

  // Decompressed bytes consumed so far by the format reader.
  [[nodiscard]] std::uint64_t uncompressed_position() const noexcept;

  [[nodiscard]] struct archive* get() const noexcept { return handle_.get(); }

 private:
  struct Deleter {
    void operator()(struct archive* a) const noexcept;
  };
  using Handle = std::unique_ptr<struct archive, Deleter>;

  ArchiveReader(Handle handle, Compression compression) noexcept
      : handle_(std::move(handle)), compression_(compression) {}

  [[nodiscard]] Error failure(int rc, std::string_view what);

  Handle handle_;
  Compression compression_;
  ArchiveInput* input_{nullptr};
};

}  // namespace packguard::ingestion
