// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <exception>
#include <iostream>
#include <new>

#include <packguard/core/exit_codes.hpp>

#include "cli/cli.hpp"

int main(int argc, char** argv) {
  try {
    return packguard::cli::run(argc, argv);
  } catch (const std::bad_alloc&) {
    std::cerr << "packguard: fatal: out of memory\n";
  } catch (const std::exception& e) {
    std::cerr << "packguard: fatal internal error: " << e.what() << '\n';
  } catch (...) {
    std::cerr << "packguard: fatal internal error: unknown exception\n";
  }
  // Anything unexpected is a fail-closed abort: never report success.
  return packguard::to_int(packguard::ExitCode::SecurityAbort);
}
