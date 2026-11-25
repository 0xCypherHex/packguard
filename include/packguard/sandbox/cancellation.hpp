// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Process-wide, async-signal-safe cancellation flag. The CLI's SIGINT/SIGTERM/
// SIGHUP handlers set it; the worker supervisor polls it, kills the running
// worker, cleans up the workspace and fails closed (SandboxInterrupted).
#pragma once

namespace packguard::sandbox {

// Safe to call from a signal handler.
void request_cancellation() noexcept;
[[nodiscard]] bool cancellation_requested() noexcept;
void reset_cancellation() noexcept;

// Installs SIGINT/SIGTERM/SIGHUP handlers (without SA_RESTART) that call
// request_cancellation(), and ignores SIGPIPE so that writes to a closed pipe
// fail with EPIPE instead of killing the process.
void install_cancellation_handlers() noexcept;

}  // namespace packguard::sandbox
