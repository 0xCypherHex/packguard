// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include "cli/scan_hook.hpp"

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <packguard/core/exit_codes.hpp>
#include <packguard/core/file_io.hpp>
#include <packguard/orchestrator/hook_decision.hpp>
#include <packguard/orchestrator/hook_input.hpp>
#include <packguard/orchestrator/package_cache.hpp>
#include <packguard/orchestrator/pipeline.hpp>
#include <packguard/reporting/sanitize.hpp>
#include <packguard/reporting/terminal_reporter.hpp>
#include <packguard/sandbox/cancellation.hpp>
#include <packguard/version.hpp>

namespace packguard::cli {
namespace fs = std::filesystem;

namespace {

using orchestrator::HookAction;
using orchestrator::HookTarget;
using orchestrator::TargetOutcome;
using orchestrator::UpgradePlan;

std::string clean(std::string_view text, std::size_t max = 1024) {
  return reporting::sanitize_for_terminal(text, max);
}

// "2 medium, 1 low" over the counted (for a diff: introduced) findings.
std::string findings_summary(const reporting::ScanReport& report) {
  const rules::Assessment& a = report.assessment;
  std::string out;
  for (const Severity sev : {Severity::Critical, Severity::High, Severity::Medium, Severity::Low}) {
    if (const std::uint32_t n = a.counts.of(sev); n != 0) {
      out += (out.empty() ? "" : ", ") + std::to_string(n) + " " + std::string(to_string(sev));
    }
  }
  if (report.diff.has_value()) {
    out = out.empty() ? "no introduced findings" : out + " introduced";
    if (const std::uint32_t pre = report.diff->counts.unchanged; pre != 0) {
      out += ", " + std::to_string(pre) + " pre-existing (not counted)";
    }
  } else if (out.empty()) {
    out = "no findings above INFO";
  }
  if (a.counts.suppressed != 0) {
    out += ", " + std::to_string(a.counts.suppressed) + " suppressed by the allowlist";
  }
  return out;
}

std::string verdict_label(rules::Verdict verdict) {
  std::string v(rules::to_string(verdict));
  for (char& c : v) {
    c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  }
  return v;
}

std::string mode_of(const UpgradePlan& plan, const orchestrator::UpgradeResult& result,
                    const reporting::ScanReport& report) {
  if (report.diff.has_value() && plan.baseline.has_value()) {
    return "compared with the installed version " + plan.baseline->version;
  }
  if (result.baseline_fallback.has_value()) {
    return "full scan (" + *result.baseline_fallback + ")";
  }
  return plan.baseline_note.empty() ? std::string("full scan")
                                    : "full scan (" + plan.baseline_note + ")";
}

struct HookRun {
  orchestrator::Pipeline& pipeline;
  orchestrator::ScanOptions scan_options;
  reporting::TerminalOptions terminal;
  orchestrator::HookTransactionDecision decision;
};

// Analyses one plan and records its outcome. Returns false when the
// transaction must be aborted now.
bool analyse(HookRun& run, const UpgradePlan& plan) {
  if (sandbox::cancellation_requested()) {
    reporting::ErrorReport e{Error{ErrorCode::SandboxInterrupted, "scan cancelled by signal"},
                             std::nullopt, run.pipeline.policy().source};
    reporting::render_terminal_error(std::cerr, e, run.terminal);
    return run.decision.record(TargetOutcome{plan.label, std::nullopt, e.exit_code()});
  }
  orchestrator::UpgradeResult result =
      run.pipeline.scan_upgrade(plan.candidate, plan.baseline, run.scan_options);
  if (!result.result.has_value()) {
    const reporting::ErrorReport& error = result.result.error();
    reporting::render_terminal_error(std::cerr, error, run.terminal);
    std::cerr << "packguard: ERROR  " << clean(plan.label) << ": could not be verified (exit "
              << to_int(error.exit_code()) << ")\n";
    return run.decision.record(TargetOutcome{plan.label, std::nullopt, error.exit_code()});
  }
  const reporting::ScanReport& report = *result.result;

  // The file must contain the package the package manager is installing.
  if (plan.expected_package.has_value() && report.target.package_name != plan.expected_package) {
    const Error e{ErrorCode::ContainerMalformed,
                  plan.candidate.string() + " contains package '" +
                      report.target.package_name.value_or("(unnamed)") + "', not '" +
                      *plan.expected_package +
                      "' as the package manager states; refusing to vouch for it"};
    reporting::ErrorReport er{e, report.target, run.pipeline.policy().source};
    reporting::render_terminal_error(std::cerr, er, run.terminal);
    return run.decision.record(TargetOutcome{plan.label, std::nullopt, er.exit_code()});
  }

  const rules::Verdict verdict = report.assessment.verdict;
  if (verdict != rules::Verdict::Allow) {
    reporting::render_terminal(std::cerr, report, run.terminal);
  }
  std::cerr << "packguard: " << verdict_label(verdict) << "  " << clean(plan.label) << ": "
            << clean(mode_of(plan, result, report), 2048) << ": " << findings_summary(report)
            << '\n';
  return run.decision.record(TargetOutcome{plan.label, verdict, report.assessment.exit_code});
}

std::vector<fs::path> paths_of(const std::vector<std::string>& dirs) {
  std::vector<fs::path> out;
  out.reserve(dirs.size());
  for (const std::string& d : dirs) {
    out.emplace_back(d);
  }
  return out;
}

}  // namespace

void add_hook_options(CLI::App* cmd, HookOptions& opts) {
  auto* apt_flag = cmd->add_flag("--apt", opts.apt,
                                 "Input follows APT's DPkg::Pre-Install-Pkgs protocol (1, 2 or 3)");
  auto* pacman_flag =
      cmd->add_flag("--pacman", opts.pacman, "Input follows pacman's NeedsTargets hook protocol");
  apt_flag->excludes(pacman_flag);
  cmd->add_flag("--only-third-party", opts.only_third_party,
                "Skip targets known to come from the distribution's own repositories");
  cmd->add_flag("--non-interactive", opts.non_interactive,
                "Never ask on /dev/tty: a 'prompt' verdict blocks the transaction (also implied "
                "by DEBIAN_FRONTEND=noninteractive)");
  cmd->add_flag("--no-baseline", opts.no_baseline,
                "Never compare an upgrade with the installed version: scan every package in full");
  cmd->add_option("--cache-dir", opts.cache_dirs,
                  "Package cache to search; may be repeated (default: APT's Dir::Cache::Archives "
                  "or " +
                      std::string(kDefaultAptCacheDir) +
                      "; pacman: " + std::string(kDefaultPacmanCacheDir) + ")");
  cmd->add_option("--dbpath", opts.dbpath,
                  "pacman database directory (default: " + std::string(kDefaultPacmanDbPath) + ")");
  cmd->footer(
      "Decision: every package is analysed by sandboxed workers; an upgrade is compared with\n"
      "the trusted cached copy of the installed version when one exists (only what the new\n"
      "version introduces counts), otherwise scanned in full. Verdict allow/warn: proceed;\n"
      "prompt: ask on /dev/tty (block without a terminal); block or analysis error: abort.\n"
      "Exit 0: proceed. 1/2: a package could not be verified. 10/20/30: a package was refused.");
}

int cmd_scan_hook(const PolicyOptions& popts, const HookOptions& hopts) {
  if (hopts.apt == hopts.pacman) {
    print_error(Error{ErrorCode::CliUsage, "scan-hook requires exactly one of --apt or --pacman"});
    return to_int(ExitCode::OperationalError);
  }
  if (::isatty(STDIN_FILENO) == 1) {
    print_error(Error{ErrorCode::CliUsage,
                      "scan-hook reads its target list from standard input as written by the "
                      "package manager; refusing to read from a terminal"});
    return to_int(ExitCode::OperationalError);
  }
  sandbox::install_cancellation_handlers();

  // 1. Configuration: policy, administrator allowlist and rule packs are
  //    validated (ownership and permissions as root) before anything else.
  auto policy = resolve_policy(popts);
  if (!policy) {
    print_error(policy.error());
    return to_int(exit_code_for(policy.error()));
  }
  auto rule_pack = resolve_rules(popts);
  if (!rule_pack) {
    print_error(rule_pack.error());
    return to_int(exit_code_for(rule_pack.error()));
  }

  // 2. The transaction.
  auto input = read_fd_bounded(STDIN_FILENO, orchestrator::kMaxHookInputBytes, "standard input");
  if (!input) {
    print_error(input.error());
    return to_int(exit_code_for(input.error()));
  }
  const auto flavor = hopts.apt ? orchestrator::HookFlavor::Apt : orchestrator::HookFlavor::Pacman;
  auto tx = orchestrator::parse_hook_transaction(*input, flavor);
  if (!tx) {
    print_error(tx.error());
    return to_int(exit_code_for(tx.error()));
  }
  // 1.0.2: APT runs its DPkg::Pre-Install-Pkgs commands in order with the same
  // package files; PackGuard's must be the first one, or unaudited packages
  // have already been handled as root (fail closed).
  if (hopts.apt) {
    if (auto order = orchestrator::check_apt_hook_order(*tx); !order) {
      print_error(order.error());
      return to_int(exit_code_for(order.error()));
    }
  }
  if (hopts.only_third_party) {
    std::cerr << "packguard: note: the hook protocol does not carry repository origin; every "
                 "target is treated as third-party\n";
  }
  if (tx->unstructured_records != 0) {
    print_warning(std::to_string(tx->unstructured_records) +
                  " APT record(s) in an unrecognised layout are scanned in full");
  }

  // 3. Interactivity: a terminal the user can answer on, unless disabled.
  const char* frontend = std::getenv("DEBIAN_FRONTEND");
  const bool unattended = hopts.non_interactive ||
                          (frontend != nullptr && std::string_view(frontend) == "noninteractive");
  orchestrator::TtyPrompt prompt;
  const bool may_prompt = !unattended && prompt.available();

  orchestrator::Pipeline pipeline = make_pipeline(std::move(*policy), std::move(*rule_pack));
  HookRun run{pipeline, {}, {}, {}};
  run.scan_options.interactive = may_prompt;  // prompt -> block when nobody can answer
  run.terminal.color = reporting::should_use_color(STDERR_FILENO);

  const std::size_t total = tx->targets.size();
  std::cerr << "packguard: scan-hook (" << (hopts.apt ? "apt" : "pacman");
  if (hopts.apt) {
    std::cerr << ", protocol " << tx->apt_protocol;
  }
  std::cerr << "): " << total << " package(s) to install";
  if (hopts.apt) {
    std::cerr << ", " << tx->configure_actions << " to configure, " << tx->remove_actions
              << " to remove";
  }
  std::cerr << '\n';

  // 4. Resolve and analyse, stopping at the first package that aborts.
  orchestrator::AptPlanOptions apt_options;
  orchestrator::PacmanPlanOptions pacman_options;
  if (hopts.apt) {
    apt_options.use_baseline = !hopts.no_baseline;
    if (!hopts.cache_dirs.empty()) {
      apt_options.cache_dirs = paths_of(hopts.cache_dirs);
    } else if (tx->apt_archive_dir.has_value()) {
      apt_options.cache_dirs = {*tx->apt_archive_dir};
    } else {
      apt_options.cache_dirs = {fs::path(std::string(kDefaultAptCacheDir))};
    }
  } else {
    pacman_options.use_baseline = !hopts.no_baseline;
    pacman_options.cache_dirs =
        hopts.cache_dirs.empty()
            ? std::vector<fs::path>{fs::path(std::string(kDefaultPacmanCacheDir))}
            : paths_of(hopts.cache_dirs);
    pacman_options.dbpath =
        fs::path(hopts.dbpath.empty() ? std::string(kDefaultPacmanDbPath) : hopts.dbpath);
    const bool names = std::any_of(tx->targets.begin(), tx->targets.end(),
                                   [](const HookTarget& t) { return t.package_name.has_value(); });
    if (names) {
      pacman_options.parent_files = orchestrator::parent_pacman_package_files(::getppid());
    }
  }

  std::size_t skipped = 0;
  std::size_t handled = 0;
  bool go_on = true;
  for (const HookTarget& target : tx->targets) {
    if (!go_on) {
      break;
    }
    ++handled;
    if (!orchestrator::should_scan_target(target, hopts.only_third_party)) {
      ++skipped;
      continue;
    }
    std::vector<UpgradePlan> plans;
    if (hopts.apt) {
      plans.push_back(orchestrator::plan_apt_target(target, *tx, apt_options));
    } else {
      auto resolved = orchestrator::plan_pacman_target(target, pacman_options);
      if (!resolved) {
        print_error(resolved.error());
        go_on = run.decision.record(
            TargetOutcome{target.raw, std::nullopt, exit_code_for(resolved.error())});
        continue;
      }
      plans = std::move(*resolved);
    }
    for (const UpgradePlan& plan : plans) {
      if (!analyse(run, plan)) {
        go_on = false;
        break;
      }
    }
  }

  // 5. Decide.
  const orchestrator::HookDecision decision = run.decision.decide(may_prompt ? &prompt : nullptr);
  const std::size_t not_analysed = total - handled;
  std::cerr << "packguard: scan-hook: " << run.decision.analysed() << " package file(s) analysed ("
            << run.decision.count(HookAction::Proceed) << " allowed, "
            << run.decision.count(HookAction::Confirm) << " requiring confirmation, "
            << run.decision.count(HookAction::Abort) << " refused or unverifiable), " << skipped
            << " skipped";
  if (not_analysed != 0) {
    std::cerr << ", " << not_analysed << " not analysed after the abort";
  }
  std::cerr << "; decision: " << (decision.proceed ? "PROCEED" : "ABORT") << ": "
            << clean(decision.reason) << " (exit " << to_int(decision.exit_code) << ")\n";
  return to_int(decision.exit_code);
}

}  // namespace packguard::cli
