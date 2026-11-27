// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Shared main() for the Catch2 test executables (unit and integration).
//
// CTest maps exit code 4 to "skipped" (SKIP_RETURN_CODE 4), which is what
// Catch2 returns when every selected test SKIPs (root-only tests run
// unprivileged, a kernel without Landlock). But Catch2 3.3/3.4 return the
// number of FAILED ASSERTIONS as the exit code, so a test case with exactly
// four failing assertions was reported as skipped instead of failed. This
// main normalises the exit code: any failure is 1, never 4.

#include <cstdint>

#include <catch2/catch_session.hpp>
#include <catch2/interfaces/catch_interfaces_reporter.hpp>
#include <catch2/reporters/catch_reporter_event_listener.hpp>
#include <catch2/reporters/catch_reporter_registrars.hpp>

namespace {

std::uint64_t g_failures = 0;

class FailureCounter final : public Catch::EventListenerBase {
 public:
  using Catch::EventListenerBase::EventListenerBase;

  void testRunEnded(const Catch::TestRunStats& stats) override {
    g_failures = stats.totals.assertions.failed + stats.totals.testCases.failed;
  }
};

}  // namespace

CATCH_REGISTER_LISTENER(FailureCounter)

int main(int argc, char* argv[]) {
  const int rc = Catch::Session().run(argc, argv);
  if (g_failures > 0) {
    return 1;
  }
  return rc;
}
