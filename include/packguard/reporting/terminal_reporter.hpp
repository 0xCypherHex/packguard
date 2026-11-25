// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Human-readable terminal report with optional ANSI colour.
#pragma once

#include <cstddef>
#include <ostream>

#include <packguard/reporting/report.hpp>

namespace packguard::reporting {

struct TerminalOptions {
  bool color{false};
  std::size_t max_evidence_bytes{240};
};

// Colour is used only when `fd` is a TTY, NO_COLOR is unset or empty
// (https://no-color.org) and TERM is not "dumb". Pure function for testing.
[[nodiscard]] bool should_use_color(bool fd_is_tty, const char* no_color_env,
                                    const char* term_env) noexcept;

// Convenience overload reading isatty(fd), $NO_COLOR and $TERM.
[[nodiscard]] bool should_use_color(int fd) noexcept;

void render_terminal(std::ostream& os, const ScanReport& report, const TerminalOptions& options);
void render_terminal_error(std::ostream& os, const ErrorReport& report,
                           const TerminalOptions& options);

}  // namespace packguard::reporting
