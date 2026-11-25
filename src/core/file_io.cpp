// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdlib>
#include <string>
#include <utility>

#include <packguard/core/file_io.hpp>

namespace packguard {
namespace fs = std::filesystem;

namespace {

constexpr std::size_t kReadChunk = std::size_t{64} * 1024U;

// Removes a temporary file on scope exit unless disarmed.
class TempFileGuard {
 public:
  explicit TempFileGuard(std::string path) : path_(std::move(path)) {}
  TempFileGuard(const TempFileGuard&) = delete;
  TempFileGuard& operator=(const TempFileGuard&) = delete;
  ~TempFileGuard() {
    if (armed_) {
      static_cast<void>(::unlink(path_.c_str()));
    }
  }
  void disarm() noexcept { armed_ = false; }

 private:
  std::string path_;
  bool armed_{true};
};

Result<void> require_regular_and_block(int fd, const fs::path& display_path) {
  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    return fail(
        Error::from_errno(ErrorCode::IoReadFailed, "fstat " + display_path.string(), errno));
  }
  if (!S_ISREG(st.st_mode)) {
    return fail(ErrorCode::IoNotRegularFile, display_path.string() + ": not a regular file");
  }
  // O_NONBLOCK was only needed so that open(2) could not hang on a FIFO.
  const int flags = ::fcntl(fd, F_GETFL);
  if (flags < 0 || ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) != 0) {
    return fail(
        Error::from_errno(ErrorCode::IoOpenFailed, "fcntl " + display_path.string(), errno));
  }
  return ok();
}

int open_flags(SymlinkPolicy symlinks) noexcept {
  int flags = O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK;
  if (symlinks == SymlinkPolicy::Refuse) {
    flags |= O_NOFOLLOW;
  }
  return flags;
}

}  // namespace

Error open_error(int err, const fs::path& path) {
  switch (err) {
    case ENOENT:
    case ENOTDIR:
      return Error{ErrorCode::IoNotFound, path.string() + ": no such file or directory"};
    case EACCES:
    case EPERM:
      return Error{ErrorCode::IoPermissionDenied, path.string() + ": permission denied"};
    case ELOOP:
      return Error{ErrorCode::IoNotRegularFile,
                   path.string() + ": refusing to follow a symbolic link"};
    case EISDIR:
      return Error{ErrorCode::IoNotRegularFile, path.string() + ": is a directory"};
    default:
      return Error::from_errno(ErrorCode::IoOpenFailed, "open " + path.string(), err);
  }
}

Result<UniqueFd> open_regular_file(const fs::path& path, SymlinkPolicy symlinks) {
  UniqueFd fd{::open(path.c_str(), open_flags(symlinks))};
  if (!fd) {
    return fail(open_error(errno, path));
  }
  if (auto r = require_regular_and_block(fd.get(), path); !r) {
    return fail(std::move(r).error());
  }
  return fd;
}

Result<UniqueFd> open_regular_file_at(int dir_fd, const std::string& name,
                                      const fs::path& display_path, SymlinkPolicy symlinks) {
  if (name.empty() || name.find('/') != std::string::npos || name == "." || name == "..") {
    return fail(ErrorCode::InternalInvariant, "open_regular_file_at: invalid entry name");
  }
  UniqueFd fd{::openat(dir_fd, name.c_str(), open_flags(symlinks))};
  if (!fd) {
    return fail(open_error(errno, display_path));
  }
  if (auto r = require_regular_and_block(fd.get(), display_path); !r) {
    return fail(std::move(r).error());
  }
  return fd;
}

Result<UniqueFd> open_directory(const fs::path& path) {
  UniqueFd fd{::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOCTTY)};
  if (!fd) {
    if (errno == ENOTDIR) {
      return fail(ErrorCode::IoNotRegularFile, path.string() + ": not a directory");
    }
    return fail(open_error(errno, path));
  }
  return fd;
}

Result<FileInfo> stat_fd(int fd, const fs::path& display_path) {
  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    return fail(
        Error::from_errno(ErrorCode::IoReadFailed, "fstat " + display_path.string(), errno));
  }
  if (st.st_size < 0) {
    return fail(ErrorCode::IoReadFailed, display_path.string() + ": negative file size");
  }
  return FileInfo{static_cast<std::uint64_t>(st.st_size), st.st_uid, st.st_mode};
}

Result<std::string> read_fd_bounded(int fd, std::size_t max_bytes, std::string_view display_name) {
  std::string out;
  std::array<char, kReadChunk> buf{};
  for (;;) {
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return fail(
          Error::from_errno(ErrorCode::IoReadFailed, "read " + std::string(display_name), errno));
    }
    if (n == 0) {
      break;
    }
    const auto got = static_cast<std::size_t>(n);
    if (got > max_bytes - out.size()) {
      return fail(ErrorCode::IoTooLarge, std::string(display_name) + ": exceeds the limit of " +
                                             std::to_string(max_bytes) + " bytes");
    }
    out.append(buf.data(), got);
  }
  return out;
}

Result<std::string> read_regular_file(const fs::path& path, std::size_t max_bytes) {
  auto fd = open_regular_file(path);
  if (!fd) {
    return fail(std::move(fd).error());
  }
  auto info = stat_fd(fd->get(), path);
  if (!info) {
    return fail(std::move(info).error());
  }
  if (info->size > max_bytes) {
    return fail(ErrorCode::IoTooLarge,
                path.string() + ": exceeds the limit of " + std::to_string(max_bytes) + " bytes");
  }
  return read_fd_bounded(fd->get(), max_bytes, path.string());
}

Result<void> write_all(int fd, std::string_view content, std::string_view display_name) {
  while (!content.empty()) {
    const ssize_t n = ::write(fd, content.data(), content.size());
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return fail(
          Error::from_errno(ErrorCode::IoWriteFailed, "write " + std::string(display_name), errno));
    }
    content.remove_prefix(static_cast<std::size_t>(n));
  }
  return ok();
}

Result<void> write_file_atomic(const fs::path& path, std::string_view content) {
  const std::string base = path.filename().string();
  if (base.empty() || base == "." || base == "..") {
    return fail(ErrorCode::CliInvalidArgument, path.string() + ": not a valid output file path");
  }
  const fs::path dir = path.has_parent_path() ? path.parent_path() : fs::path(".");

  std::string tmpl = (dir / ("." + base + ".pgtmp.XXXXXX")).string();
  UniqueFd fd{::mkostemp(tmpl.data(), O_CLOEXEC)};
  if (!fd) {
    return fail(Error::from_errno(ErrorCode::IoWriteFailed,
                                  "create temporary file in " + dir.string(), errno));
  }
  TempFileGuard guard{tmpl};

  if (auto r = write_all(fd.get(), content, path.string()); !r) {
    return r;
  }

  // Determine the umask without changing it observably (single-threaded CLI).
  const mode_t mask = ::umask(077);
  static_cast<void>(::umask(mask));
  const auto mode = static_cast<mode_t>(0644U & ~static_cast<unsigned>(mask));
  if (::fchmod(fd.get(), mode) != 0) {
    return fail(Error::from_errno(ErrorCode::IoWriteFailed, "fchmod " + tmpl, errno));
  }
  if (::fsync(fd.get()) != 0) {
    return fail(Error::from_errno(ErrorCode::IoWriteFailed, "fsync " + tmpl, errno));
  }
  if (const int err = fd.close(); err != 0) {
    return fail(Error::from_errno(ErrorCode::IoWriteFailed, "close " + tmpl, err));
  }
  if (::rename(tmpl.c_str(), path.c_str()) != 0) {
    return fail(Error::from_errno(ErrorCode::IoWriteFailed, "rename to " + path.string(), errno));
  }
  guard.disarm();

  auto dir_fd = open_directory(dir);
  if (!dir_fd) {
    return fail(std::move(dir_fd).error());
  }
  if (::fsync(dir_fd->get()) != 0) {
    return fail(Error::from_errno(ErrorCode::IoWriteFailed, "fsync " + dir.string(), errno));
  }
  return ok();
}

}  // namespace packguard
