// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Bounded capture of a worker's standard error (Phase 5A).
//
// Descriptor 2 of every worker is the write end of a pipe whose two ends are
// both O_NONBLOCK. A worker therefore never blocks on stderr: once the pipe
// is full (64 KiB on Linux) further writes fail with EAGAIN and are lost, so
// a worker cannot deadlock against a supervisor that is waiting on the IPC
// socket or in waitpid(). The supervisor drains the read end without
// blocking after every IPC packet, and to end of file once the worker has
// been reaped (all writers are gone then, so the remaining bytes are bounded
// by the pipe capacity).
//
// Worker output is untrusted. StderrCapture keeps the first
// kWorkerStderrHeadBytes and the last kWorkerStderrTailBytes bytes and only
// counts what lies between; render() turns them into a single line of
// printable ASCII (no escape sequences, no line breaks), short enough to be
// appended to an error message.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace packguard::sandbox {

inline constexpr std::size_t kWorkerStderrHeadBytes = 1024;
inline constexpr std::size_t kWorkerStderrTailBytes = 1024;
// Most bytes read from a live worker's pipe per drain, so that a worker that
// writes continuously cannot keep the supervisor in the drain loop.
inline constexpr std::size_t kWorkerStderrDrainBudget = 256 * 1024;

class StderrCapture {
 public:
  void append(std::string_view bytes);

  [[nodiscard]] bool empty() const noexcept { return total_ == 0; }
  [[nodiscard]] std::uint64_t total_bytes() const noexcept { return total_; }
  // Bytes received but neither in the head nor in the tail.
  [[nodiscard]] std::uint64_t omitted_bytes() const noexcept;

  // Printable ASCII only: line breaks become " | ", tabs a space, carriage
  // returns are dropped and every other byte (controls, DEL, non-ASCII)
  // becomes '?'. Omitted bytes are noted between head and tail. Trailing
  // separators and blanks are trimmed. Empty when nothing was written.
  [[nodiscard]] std::string render() const;

 private:
  std::string head_;
  std::string tail_;
  std::uint64_t total_{0};
};

enum class DrainResult : std::uint8_t {
  WouldBlock,  // everything currently available was read
  EndOfFile,   // every writer has closed the pipe
  Budget,      // stopped after `budget` bytes; more may be available
  Error,       // read failed (other than EINTR/EAGAIN); treat as end of file
};

// Reads what is available from the non-blocking descriptor `fd` into
// `capture`, at most `budget` bytes. When `forward_fd` is not negative every
// byte read is also written to it (sanitizer builds forward worker reports
// to the supervisor's own stderr). Never blocks on a non-blocking `fd`.
[[nodiscard]] DrainResult drain_stderr_fd(int fd, StderrCapture& capture, std::size_t budget,
                                          int forward_fd = -1) noexcept;

// "<who> stderr (<n> bytes): <render>", or an empty string when the capture
// is empty.
[[nodiscard]] std::string describe_worker_stderr(std::string_view who,
                                                 const StderrCapture& capture);

}  // namespace packguard::sandbox
