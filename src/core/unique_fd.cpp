// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <unistd.h>

#include <cerrno>

#include <packguard/core/unique_fd.hpp>

namespace packguard {

void UniqueFd::reset(int fd) noexcept {
  if (fd_ >= 0 && fd_ != fd) {
    // Linux always releases the descriptor, even on EINTR; never retry.
    static_cast<void>(::close(fd_));
  }
  fd_ = fd;
}

int UniqueFd::close() noexcept {
  if (fd_ < 0) {
    return 0;
  }
  const int fd = release();
  if (::close(fd) != 0) {
    return errno;
  }
  return 0;
}

}  // namespace packguard
