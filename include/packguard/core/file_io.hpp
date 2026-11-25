// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Bounded, descriptor-based file helpers. Every helper refuses to block on
// FIFOs or devices and maps errno values onto PackGuard error codes.
#pragma once

#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

#include <packguard/core/result.hpp>
#include <packguard/core/unique_fd.hpp>

namespace packguard {

enum class SymlinkPolicy : std::uint8_t { Follow, Refuse };

struct FileInfo {
  std::uint64_t size{0};
  uid_t owner{0};
  mode_t mode{0};
};

// Maps an errno from open(2)/openat(2) on `path` to an Error.
[[nodiscard]] Error open_error(int err, const std::filesystem::path& path);

// Opens `path` read-only, verifies it is a regular file and returns the fd.
[[nodiscard]] Result<UniqueFd> open_regular_file(const std::filesystem::path& path,
                                                 SymlinkPolicy symlinks = SymlinkPolicy::Follow);

// Same as above, relative to an open directory descriptor.
[[nodiscard]] Result<UniqueFd> open_regular_file_at(int dir_fd, const std::string& name,
                                                    const std::filesystem::path& display_path,
                                                    SymlinkPolicy symlinks);

// Opens a directory read-only (O_DIRECTORY).
[[nodiscard]] Result<UniqueFd> open_directory(const std::filesystem::path& path);

[[nodiscard]] Result<FileInfo> stat_fd(int fd, const std::filesystem::path& display_path);

// Reads from the current offset until EOF. Fails with IoTooLarge if the data
// exceeds `max_bytes`.
[[nodiscard]] Result<std::string> read_fd_bounded(int fd, std::size_t max_bytes,
                                                  std::string_view display_name);

// Reads an entire regular file of at most `max_bytes`.
[[nodiscard]] Result<std::string> read_regular_file(const std::filesystem::path& path,
                                                    std::size_t max_bytes);

// Writes `content` to `path` atomically (temporary file in the same directory,
// fsync, rename, directory fsync). The temporary file never survives a failure.
// The final mode is 0644 masked by the process umask.
[[nodiscard]] Result<void> write_file_atomic(const std::filesystem::path& path,
                                             std::string_view content);

// Writes all bytes to `fd`, retrying on EINTR and short writes.
[[nodiscard]] Result<void> write_all(int fd, std::string_view content,
                                     std::string_view display_name);

}  // namespace packguard
