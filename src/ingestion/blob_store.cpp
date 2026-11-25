// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <limits>
#include <memory>
#include <string>

#include <packguard/ingestion/ingest.hpp>

namespace packguard::ingestion {

namespace {

class FdBlobWriter final : public BlobWriter {
 public:
  FdBlobWriter(UniqueFd fd, std::string name) noexcept
      : fd_(std::move(fd)), name_(std::move(name)) {}

  Result<void> write_at(std::uint64_t offset, std::span<const std::byte> data) override {
    while (!data.empty()) {
      if (offset > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max())) {
        return fail(ErrorCode::ContainerLimitExceeded, "blob offset out of range");
      }
      const ssize_t n = ::pwrite(fd_.get(), data.data(), data.size(), static_cast<off_t>(offset));
      if (n < 0) {
        if (errno == EINTR) {
          continue;
        }
        return fail(
            Error::from_errno(ErrorCode::IoWriteFailed, "write workspace blob " + name_, errno));
      }
      const auto written = static_cast<std::size_t>(n);
      data = data.subspan(written);
      offset += written;
      if (offset > end_) {
        end_ = offset;
      }
    }
    return ok();
  }

  Result<void> finish(std::uint64_t logical_size) override {
    if (logical_size > end_) {
      // Materialise a trailing hole so the blob has its logical size.
      const std::byte zero{0};
      if (auto r = write_at(logical_size - 1, std::span<const std::byte>(&zero, 1)); !r) {
        return r;
      }
    }
    if (const int err = fd_.close(); err != 0) {
      return fail(
          Error::from_errno(ErrorCode::IoWriteFailed, "close workspace blob " + name_, err));
    }
    return ok();
  }

 private:
  UniqueFd fd_;
  std::string name_;
  std::uint64_t end_{0};
};

class StringBlobWriter final : public BlobWriter {
 public:
  explicit StringBlobWriter(std::string& target) noexcept : target_(target) {}

  Result<void> write_at(std::uint64_t offset, std::span<const std::byte> data) override {
    if (offset > target_.max_size() || data.size() > target_.max_size() - offset) {
      return fail(ErrorCode::ContainerLimitExceeded, "in-memory blob too large");
    }
    const auto end = static_cast<std::size_t>(offset) + data.size();
    if (target_.size() < end) {
      target_.resize(end, '\0');
    }
    std::copy(data.begin(), data.end(),
              reinterpret_cast<std::byte*>(target_.data()) + static_cast<std::ptrdiff_t>(offset));
    return ok();
  }

  Result<void> finish(std::uint64_t logical_size) override {
    if (logical_size > target_.max_size()) {
      return fail(ErrorCode::ContainerLimitExceeded, "in-memory blob too large");
    }
    if (target_.size() < logical_size) {
      target_.resize(static_cast<std::size_t>(logical_size), '\0');
    }
    return ok();
  }

 private:
  std::string& target_;
};

}  // namespace

Result<std::unique_ptr<BlobWriter>> DirectoryBlobSink::create(std::uint32_t index) {
  std::string name = blob_name(index);
  UniqueFd fd{::openat(dir_fd_, name.c_str(),
                       O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY, 0600)};
  if (!fd) {
    const int err = errno;
    if (err == EEXIST) {
      return fail(ErrorCode::InternalInvariant, "workspace blob " + name + " already exists");
    }
    return fail(Error::from_errno(ErrorCode::IoWriteFailed, "create workspace blob " + name, err));
  }
  return std::unique_ptr<BlobWriter>(
      std::make_unique<FdBlobWriter>(std::move(fd), std::move(name)));
}

Result<std::unique_ptr<BlobWriter>> MemoryBlobSink::create(std::uint32_t index) {
  auto [it, inserted] = blobs_.try_emplace(index);
  if (!inserted) {
    return fail(ErrorCode::InternalInvariant, "blob " + std::to_string(index) + " already exists");
  }
  return std::unique_ptr<BlobWriter>(std::make_unique<StringBlobWriter>(it->second));
}

}  // namespace packguard::ingestion
