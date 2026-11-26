// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Deterministic process exit codes. These values are a stable interface that
// package-manager hooks and CI pipelines depend on; never renumber them.
#pragma once

#include <optional>
#include <string_view>

#include <packguard/core/finding.hpp>
#include <packguard/core/result.hpp>

namespace packguard {

enum class ExitCode : int {
  Clean = 0,             // no findings above LOW
  OperationalError = 1,  // CLI, I/O or policy error
  SecurityAbort = 2,     // fail-closed abort (corrupt archive, bomb, crash, timeout, sandbox)
  Medium = 10,           // at least one MEDIUM finding
  High = 20,             // at least one HIGH finding
  Critical = 30,         // at least one CRITICAL finding
};

[[nodiscard]] constexpr int to_int(ExitCode code) noexcept {
  return static_cast<int>(code);
}

[[nodiscard]] std::string_view to_string(ExitCode code) noexcept;

// Maps the most severe *unsuppressed* finding to an exit code. No findings,
// or INFO/LOW only, is Clean.
[[nodiscard]] constexpr ExitCode exit_code_for(std::optional<Severity> max_severity) noexcept {
  if (!max_severity.has_value()) {
    return ExitCode::Clean;
  }
  switch (*max_severity) {
    case Severity::Info:
    case Severity::Low:
      return ExitCode::Clean;
    case Severity::Medium:
      return ExitCode::Medium;
    case Severity::High:
      return ExitCode::High;
    case Severity::Critical:
      return ExitCode::Critical;
  }
  return ExitCode::SecurityAbort;  // out-of-range severity: fail closed
}

// CLI/IO/Policy errors are operational (1). Everything that indicates hostile
// input or a broken isolation boundary is a security abort (2).
[[nodiscard]] constexpr ExitCode exit_code_for(ErrorCategory category) noexcept {
  switch (category) {
    case ErrorCategory::Cli:
    case ErrorCategory::Io:
    case ErrorCategory::Policy:
      return ExitCode::OperationalError;
    case ErrorCategory::Sandbox:
    case ErrorCategory::Container:
    case ErrorCategory::Timeout:
    case ErrorCategory::Internal:
      return ExitCode::SecurityAbort;
  }
  return ExitCode::SecurityAbort;
}

[[nodiscard]] inline ExitCode exit_code_for(const Error& error) noexcept {
  return exit_code_for(error.category());
}

// Aggregation order used when several targets are scanned in one run:
// Clean < Medium < High < Critical < OperationalError < SecurityAbort.
// Errors outrank findings because an artifact that could not be analysed
// must never be hidden behind another artifact's result.
[[nodiscard]] constexpr int exit_code_rank(ExitCode code) noexcept {
  switch (code) {
    case ExitCode::Clean:
      return 0;
    case ExitCode::Medium:
      return 1;
    case ExitCode::High:
      return 2;
    case ExitCode::Critical:
      return 3;
    case ExitCode::OperationalError:
      return 4;
    case ExitCode::SecurityAbort:
      return 5;
  }
  return 5;
}

[[nodiscard]] constexpr ExitCode worst_exit_code(ExitCode a, ExitCode b) noexcept {
  return exit_code_rank(a) >= exit_code_rank(b) ? a : b;
}

}  // namespace packguard
