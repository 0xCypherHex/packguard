// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <signal.h>
#include <unistd.h>

#include <atomic>
#include <initializer_list>

#include <packguard/sandbox/cancellation.hpp>

namespace packguard::sandbox {

namespace {

std::atomic<int> g_cancelled{0};
static_assert(std::atomic<int>::is_always_lock_free, "cancellation flag must be signal-safe");

extern "C" void on_termination_signal(int /*signo*/) {
  // A second signal while the first is still being handled forces an
  // immediate fail-closed exit (workers die with PR_SET_PDEATHSIG).
  if (g_cancelled.exchange(1, std::memory_order_relaxed) != 0) {
    ::_exit(2);
  }
}

}  // namespace

void request_cancellation() noexcept {
  g_cancelled.store(1, std::memory_order_relaxed);
}

bool cancellation_requested() noexcept {
  return g_cancelled.load(std::memory_order_relaxed) != 0;
}

void reset_cancellation() noexcept {
  g_cancelled.store(0, std::memory_order_relaxed);
}

void install_cancellation_handlers() noexcept {
  struct sigaction sa {};
  sa.sa_handler = on_termination_signal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;  // no SA_RESTART: blocking poll() must return EINTR
  for (const int signo : {SIGINT, SIGTERM, SIGHUP}) {
    static_cast<void>(::sigaction(signo, &sa, nullptr));
  }
  struct sigaction ignore {};
  ignore.sa_handler = SIG_IGN;
  sigemptyset(&ignore.sa_mask);
  static_cast<void>(::sigaction(SIGPIPE, &ignore, nullptr));
}

}  // namespace packguard::sandbox
