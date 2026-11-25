// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <archive.h>
#include <archive_entry.h>

#include <cerrno>
#include <string>
#include <utility>

#include <packguard/ingestion/archive_reader.hpp>

namespace packguard::ingestion {

namespace {

constexpr std::size_t kMaxLibarchiveMessage = 256;

la_ssize_t read_trampoline(struct archive* a, void* client, const void** buffer) noexcept {
  auto* input = static_cast<ArchiveInput*>(client);
  try {
    auto chunk = input->next_chunk(a);
    if (!chunk) {
      input->record_error(std::move(chunk).error());
      archive_set_error(a, EIO, "%s", "input aborted by PackGuard");
      return ARCHIVE_FATAL;
    }
    *buffer = chunk->data();
    return static_cast<la_ssize_t>(chunk->size());
  } catch (...) {
    input->record_error(
        Error{ErrorCode::InternalInvariant, "exception while reading archive input"});
    archive_set_error(a, EIO, "%s", "input aborted by PackGuard");
    return ARCHIVE_FATAL;
  }
}

std::string bounded(const char* text) {
  if (text == nullptr) {
    return "unknown libarchive error";
  }
  std::string s{text};
  if (s.size() > kMaxLibarchiveMessage) {
    s.resize(kMaxLibarchiveMessage);
    s += "...";
  }
  return s;
}

int expected_filter_code(Compression c) noexcept {
  switch (c) {
    case Compression::None:
      return ARCHIVE_FILTER_NONE;
    case Compression::Gzip:
      return ARCHIVE_FILTER_GZIP;
    case Compression::Bzip2:
      return ARCHIVE_FILTER_BZIP2;
    case Compression::Xz:
      return ARCHIVE_FILTER_XZ;
    case Compression::Lzma:
      return ARCHIVE_FILTER_LZMA;
    case Compression::Zstd:
      return ARCHIVE_FILTER_ZSTD;
    case Compression::Lz4:
      return ARCHIVE_FILTER_LZ4;
    case Compression::Lzip:
      return ARCHIVE_FILTER_LZIP;
    case Compression::Compress:
      return ARCHIVE_FILTER_COMPRESS;
  }
  return -1;
}

int register_filter(struct archive* a, Compression c) noexcept {
  switch (c) {
    case Compression::None:
      return ARCHIVE_OK;
    case Compression::Gzip:
      return archive_read_support_filter_gzip(a);
    case Compression::Bzip2:
      return archive_read_support_filter_bzip2(a);
    case Compression::Xz:
      return archive_read_support_filter_xz(a);
    case Compression::Lzma:
      return archive_read_support_filter_lzma(a);
    case Compression::Zstd:
      return archive_read_support_filter_zstd(a);
    case Compression::Lz4:
      return archive_read_support_filter_lz4(a);
    case Compression::Lzip:
      return archive_read_support_filter_lzip(a);
    case Compression::Compress:
      return archive_read_support_filter_compress(a);
  }
  return ARCHIVE_FATAL;
}

}  // namespace

std::optional<Error> ArchiveInput::take_error() noexcept {
  std::optional<Error> out = std::move(error_);
  error_.reset();
  return out;
}

void ArchiveInput::record_error(Error error) noexcept {
  if (!error_.has_value()) {
    error_ = std::move(error);
  }
}

void ArchiveReader::Deleter::operator()(struct archive* a) const noexcept {
  if (a != nullptr) {
    static_cast<void>(archive_read_free(a));
  }
}

Result<ArchiveReader> ArchiveReader::create(ArchiveFormat format, Compression compression) {
  Handle handle{archive_read_new()};
  if (!handle) {
    return fail(ErrorCode::InternalInvariant, "archive_read_new failed (out of memory)");
  }
  const int frc = format == ArchiveFormat::Ar ? archive_read_support_format_ar(handle.get())
                                              : archive_read_support_format_tar(handle.get());
  if (frc != ARCHIVE_OK) {
    return fail(ErrorCode::InternalInvariant, "libarchive lacks ar/tar format support");
  }
  // ARCHIVE_WARN here means libarchive would run an external program.
  if (register_filter(handle.get(), compression) != ARCHIVE_OK) {
    return fail(ErrorCode::ContainerUnsupported,
                std::string(to_string(compression)) +
                    " decompression is not available in-process in this libarchive build");
  }
  return ArchiveReader{std::move(handle), compression};
}

Error ArchiveReader::failure(int /*rc*/, std::string_view what) {
  if (input_ != nullptr) {
    if (auto recorded = input_->take_error(); recorded.has_value()) {
      return std::move(*recorded);
    }
  }
  return Error{ErrorCode::ContainerMalformed,
               std::string(what) + ": " + bounded(archive_error_string(handle_.get()))};
}

Result<void> ArchiveReader::open(ArchiveInput& input, std::string_view what) {
  input_ = &input;
  const int rc = archive_read_open(handle_.get(), &input, nullptr, read_trampoline, nullptr);
  if (rc != ARCHIVE_OK) {
    return fail(failure(rc, what));
  }
  const int expected = expected_filter_code(compression_);
  if (archive_filter_code(handle_.get(), 0) != expected) {
    return fail(ErrorCode::ContainerMalformed,
                std::string(what) + ": content is not " + std::string(to_string(compression_)) +
                    (compression_ == Compression::None ? " (uncompressed)" : "-compressed") +
                    " as its name or header requires");
  }
  return ok();
}

Result<struct archive_entry*> ArchiveReader::next_header(std::string_view what) {
  struct archive_entry* entry = nullptr;
  const int rc = archive_read_next_header(handle_.get(), &entry);
  if (rc == ARCHIVE_EOF) {
    if (input_ != nullptr && input_->has_error()) {
      return fail(failure(rc, what));
    }
    return static_cast<struct archive_entry*>(nullptr);
  }
  if (rc != ARCHIVE_OK || entry == nullptr) {
    return fail(failure(rc, what));
  }
  return entry;
}

Result<ArchiveReader::Block> ArchiveReader::read_block(std::string_view what) {
  const void* buffer = nullptr;
  std::size_t size = 0;
  la_int64_t offset = 0;
  const int rc = archive_read_data_block(handle_.get(), &buffer, &size, &offset);
  if (rc == ARCHIVE_EOF) {
    Block b;
    b.eof = true;
    b.offset = offset < 0 ? 0U : static_cast<std::uint64_t>(offset);
    return b;
  }
  if (rc != ARCHIVE_OK) {
    return fail(failure(rc, what));
  }
  if (offset < 0 || (size > 0 && buffer == nullptr)) {
    return fail(ErrorCode::ContainerMalformed, std::string(what) + ": invalid data block");
  }
  Block b;
  b.data = std::span<const std::byte>(static_cast<const std::byte*>(buffer), size);
  b.offset = static_cast<std::uint64_t>(offset);
  return b;
}

Result<std::size_t> ArchiveReader::read_data(std::span<std::byte> dst, std::string_view what) {
  const la_ssize_t n = archive_read_data(handle_.get(), dst.data(), dst.size());
  if (n < 0) {
    return fail(failure(static_cast<int>(n), what));
  }
  if (input_ != nullptr && input_->has_error()) {
    return fail(failure(ARCHIVE_FATAL, what));
  }
  return static_cast<std::size_t>(n);
}

Result<void> ArchiveReader::skip_data(std::string_view what) {
  const int rc = archive_read_data_skip(handle_.get());
  if (rc != ARCHIVE_OK) {
    return fail(failure(rc, what));
  }
  return ok();
}

std::uint64_t ArchiveReader::uncompressed_position() const noexcept {
  const la_int64_t n = archive_filter_bytes(handle_.get(), 0);
  return n < 0 ? 0U : static_cast<std::uint64_t>(n);
}

}  // namespace packguard::ingestion
