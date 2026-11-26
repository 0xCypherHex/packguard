// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <packguard/core/exit_codes.hpp>

namespace packguard {

std::string_view to_string(ExitCode code) noexcept {
  switch (code) {
    case ExitCode::Clean:
      return "clean";
    case ExitCode::OperationalError:
      return "operational_error";
    case ExitCode::SecurityAbort:
      return "security_abort";
    case ExitCode::Medium:
      return "medium";
    case ExitCode::High:
      return "high";
    case ExitCode::Critical:
      return "critical";
  }
  return "security_abort";
}

}  // namespace packguard
