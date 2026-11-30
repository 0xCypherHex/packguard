// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// `packguard scan-hook --apt|--pacman` (Phase 5A): the package-manager hook.
//
//   1. Validates every configuration file (policy, allowlist, rule packs)
//      before reading the transaction and before any worker exists.
//   2. Reads the transaction from stdin (hook_input.hpp).
//   3. Resolves each package to the file(s) being installed and, for an
//      upgrade, to the trusted cached copy of the installed version
//      (package_cache.hpp).
//   4. Analyses each file with sandboxed workers (Pipeline::scan_upgrade):
//      a diff against the installed version when one is available, a full
//      scan otherwise; checks that the file contains the expected package.
//   5. Decides from the policy verdicts (hook_decision.hpp): aborts at the
//      first blocked or unverifiable package, asks once on /dev/tty for
//      packages whose verdict is "prompt", and returns 0 only when the whole
//      transaction may proceed.
#pragma once

#include <string>
#include <vector>

#include <CLI/CLI.hpp>

#include "cli/cli_support.hpp"

namespace packguard::cli {

struct HookOptions {
  bool apt{false};
  bool pacman{false};
  bool only_third_party{false};
  bool non_interactive{false};
  bool no_baseline{false};
  std::vector<std::string> cache_dirs;
  std::string dbpath;
};

void add_hook_options(CLI::App* cmd, HookOptions& opts);

[[nodiscard]] int cmd_scan_hook(const PolicyOptions& popts, const HookOptions& hopts);

}  // namespace packguard::cli
