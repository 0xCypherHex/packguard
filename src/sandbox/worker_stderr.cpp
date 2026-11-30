// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <string>

#include <packguard/sandbox/worker_stderr.hpp>

namespace packguard::sandbox {

void StderrCapture::append(std::string_view bytes) {
  total_ += bytes.size();
  if (head_.size() < kWorkerStderrHeadBytes) {
    const std::size_t take = std::min(bytes.size(), kWorkerStderrHeadBytes - head_.size());
    head_.append(bytes.substr(0, take));
    bytes.remove_prefix(take);
  }
  if (bytes.empty()) {
    return;
  }
  if (bytes.size() >= kWorkerStderrTailBytes) {
    tail_.assign(bytes.substr(bytes.size() - kWorkerStderrTailBytes));
    return;
  }
  tail_.append(bytes);
  if (tail_.size() > kWorkerStderrTailBytes) {
    tail_.erase(0, tail_.size() - kWorkerStderrTailBytes);
  }
}

std::uint64_t StderrCapture::omitted_bytes() const noexcept {
  const std::uint64_t kept = head_.size() + tail_.size();
  return total_ > kept ? total_ - kept : 0;
}

namespace {

void render_into(std::string& out, std::string_view bytes) {
  for (const char c : bytes) {
    const auto u = static_cast<unsigned char>(c);
    if (c == '\n') {
      // Collapse runs of line breaks into one separator.
      if (!out.empty() && !out.ends_with(" | ")) {
        out += " | ";
      }
    } else if (c == '\r') {
      continue;
    } else if (c == '\t') {
      out += ' ';
    } else if (u >= 0x20U && u < 0x7FU) {
      out += c;
    } else {
      out += '?';
    }
  }
}

void trim_trailing(std::string& out) {
  for (;;) {
    if (out.ends_with(" | ")) {
      out.erase(out.size() - 3);
    } else if (!out.empty() && out.back() == ' ') {
      out.pop_back();
    } else {
      return;
    }
  }
}

}  // namespace

std::string StderrCapture::render() const {
  std::string out;
  out.reserve(head_.size() + tail_.size() + 64);
  render_into(out, head_);
  if (const std::uint64_t omitted = omitted_bytes(); omitted != 0) {
    trim_trailing(out);
    out += " [... " + std::to_string(omitted) + " bytes omitted ...] ";
  }
  render_into(out, tail_);
  trim_trailing(out);
  return out;
}

DrainResult drain_stderr_fd(int fd, StderrCapture& capture, std::size_t budget,
                            int forward_fd) noexcept {
  if (fd < 0) {
    return DrainResult::EndOfFile;
  }
  std::array<char, 4096> buffer{};
  std::size_t consumed = 0;
  try {
    while (consumed < budget) {
      const std::size_t want = std::min(buffer.size(), budget - consumed);
      const ssize_t n = ::read(fd, buffer.data(), want);
      if (n > 0) {
        const auto got = static_cast<std::size_t>(n);
        consumed += got;
        capture.append(std::string_view(buffer.data(), got));
        if (forward_fd >= 0) {
          std::size_t off = 0;
          while (off < got) {
            const ssize_t w = ::write(forward_fd, buffer.data() + off, got - off);
            if (w < 0 && errno == EINTR) {
              continue;
            }
            if (w <= 0) {
              break;  // forwarding is best effort
            }
            off += static_cast<std::size_t>(w);
          }
        }
        continue;
      }
      if (n == 0) {
        return DrainResult::EndOfFile;
      }
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return DrainResult::WouldBlock;
      }
      return DrainResult::Error;
    }
  } catch (...) {
    // Out of memory while keeping at most a few KiB: stop capturing.
    return DrainResult::Error;
  }
  return DrainResult::Budget;
}

std::string describe_worker_stderr(std::string_view who, const StderrCapture& capture) {
  if (capture.empty()) {
    return {};
  }
  return std::string(who) + " stderr (" + std::to_string(capture.total_bytes()) +
         " bytes): " + capture.render();
}

}  // namespace packguard::sandbox
