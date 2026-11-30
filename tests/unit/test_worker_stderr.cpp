// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5A: bounded, sanitised capture of worker stderr (head + tail),
// and the non-blocking drain of a pipe.

#include <fcntl.h>
#include <unistd.h>

#include <array>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/core/unique_fd.hpp>
#include <packguard/sandbox/worker_stderr.hpp>

using namespace packguard;
using namespace packguard::sandbox;

namespace {

struct Pipe {
  UniqueFd read;
  UniqueFd write;
  Pipe() {
    std::array<int, 2> fds{-1, -1};
    REQUIRE(::pipe2(fds.data(), O_CLOEXEC | O_NONBLOCK) == 0);
    read = UniqueFd{fds[0]};
    write = UniqueFd{fds[1]};
  }
};

void put(int fd, std::string_view text) {
  REQUIRE(::write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()));
}

}  // namespace

TEST_CASE("Worker stderr capture keeps a bounded head and tail", "[stderr]") {
  StderrCapture c;
  CHECK(c.empty());
  CHECK(c.render().empty());
  CHECK(describe_worker_stderr("ingestion worker", c).empty());

  c.append("short message\n");
  CHECK(c.total_bytes() == 14);
  CHECK(c.omitted_bytes() == 0);
  CHECK(c.render() == "short message");
  CHECK(describe_worker_stderr("ingestion worker", c) ==
        "ingestion worker stderr (14 bytes): short message");

  StderrCapture big;
  big.append(std::string(kWorkerStderrHeadBytes, 'H'));
  for (int i = 0; i < 100; ++i) {
    big.append(std::string(1000, 'M'));
  }
  big.append(std::string(kWorkerStderrTailBytes - 4, 'T') + "LAST");
  CHECK(big.total_bytes() == kWorkerStderrHeadBytes + 100'000 + kWorkerStderrTailBytes);
  CHECK(big.omitted_bytes() == 100'000);
  const std::string r = big.render();
  CHECK(r.starts_with(std::string(kWorkerStderrHeadBytes, 'H')));
  CHECK(r.find(" [... 100000 bytes omitted ...] ") != std::string::npos);
  CHECK(r.ends_with("LAST"));
  CHECK(r.find('M') == std::string::npos);
  CHECK(r.size() < kWorkerStderrHeadBytes + kWorkerStderrTailBytes + 64);

  // A single huge append keeps the head and the last bytes.
  StderrCapture one;
  one.append(std::string(kWorkerStderrHeadBytes, 'a') + std::string(50'000, 'b') + "END");
  CHECK(one.render().ends_with("bbbEND"));
  CHECK(one.omitted_bytes() == 50'003 - kWorkerStderrTailBytes);
}

TEST_CASE("Worker stderr is rendered as one line of printable ASCII", "[stderr]") {
  StderrCapture c;
  c.append(std::string("line1\n\n\nline2\r\n\tind\x1b[2J\x07\x7f\xc3\xa9 end \n\n", 34));
  const std::string r = c.render();
  CHECK(r == "line1 | line2 |  ind?[2J???? end");
  for (const char ch : r) {
    const auto u = static_cast<unsigned char>(ch);
    CHECK(u >= 0x20U);
    CHECK(u < 0x7FU);
  }
  // Only separators and blanks: nothing printable remains.
  StderrCapture blank;
  blank.append("\n\n \n");
  CHECK(blank.render().empty());
  CHECK_FALSE(blank.empty());
}

TEST_CASE("Draining a non-blocking pipe never blocks and stops at end of file", "[stderr]") {
  Pipe p;
  StderrCapture c;
  CHECK(drain_stderr_fd(p.read.get(), c, kWorkerStderrDrainBudget) == DrainResult::WouldBlock);
  CHECK(c.empty());

  put(p.write.get(), "first\n");
  CHECK(drain_stderr_fd(p.read.get(), c, kWorkerStderrDrainBudget) == DrainResult::WouldBlock);
  CHECK(c.render() == "first");

  put(p.write.get(), "second\n");
  p.write.reset();
  CHECK(drain_stderr_fd(p.read.get(), c, kWorkerStderrDrainBudget) == DrainResult::EndOfFile);
  CHECK(c.render() == "first | second");
  CHECK(drain_stderr_fd(-1, c, 10) == DrainResult::EndOfFile);
}

TEST_CASE("Draining respects its budget and can forward what it reads", "[stderr]") {
  Pipe p;
  put(p.write.get(), std::string(10'000, 'x'));
  StderrCapture c;
  CHECK(drain_stderr_fd(p.read.get(), c, 4096) == DrainResult::Budget);
  CHECK(c.total_bytes() == 4096);

  Pipe sink;
  CHECK(drain_stderr_fd(p.read.get(), c, kWorkerStderrDrainBudget, sink.write.get()) ==
        DrainResult::WouldBlock);
  CHECK(c.total_bytes() == 10'000);
  std::array<char, 8192> buf{};
  const ssize_t n = ::read(sink.read.get(), buf.data(), buf.size());
  CHECK(n == 10'000 - 4096);
}
