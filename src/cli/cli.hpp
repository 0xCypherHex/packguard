// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
#pragma once

namespace packguard::cli {

// Parses the command line, runs the selected subcommand and returns the
// process exit code (see packguard/core/exit_codes.hpp).
[[nodiscard]] int run(int argc, const char* const* argv);

}  // namespace packguard::cli
