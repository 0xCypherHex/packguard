// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include "cli/cli.hpp"

#include <unistd.h>

#include <filesystem>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <utility>

#include <CLI/CLI.hpp>

#include <packguard/core/exit_codes.hpp>
#include <packguard/core/file_io.hpp>
#include <packguard/orchestrator/hook_input.hpp>
#include <packguard/orchestrator/pipeline.hpp>
#include <packguard/reporting/json_reporter.hpp>
#include <packguard/reporting/sanitize.hpp>
#include <packguard/reporting/sarif_reporter.hpp>
#include <packguard/reporting/terminal_reporter.hpp>
#include <packguard/rules/policy_loader.hpp>
#include <packguard/rules/toml_rule_loader.hpp>
#include <packguard/sandbox/backend.hpp>
#include <packguard/sandbox/cancellation.hpp>
#include <packguard/sandbox/privdrop.hpp>
#include <packguard/version.hpp>

namespace packguard::cli {
namespace fs = std::filesystem;

namespace {

using orchestrator::Pipeline;
using orchestrator::ScanResult;

constexpr std::string_view kExitCodeFooter =
    "Exit codes:\n"
    "  0   clean (no findings above LOW)\n"
    "  10  MEDIUM risk finding(s)\n"
    "  20  HIGH risk finding(s)\n"
    "  30  CRITICAL risk finding(s)\n"
    "  1   operational, CLI or policy error\n"
    "  2   security fail-closed abort (malformed archive, decompression bomb,\n"
    "      worker crash, timeout, sandbox failure, analysis unavailable)";

struct PolicyOptions {
  std::string policy_path;
  std::string profile;
  std::string rules_dir;
};

struct OutputOptions {
  std::string format{"terminal"};
  std::string output_path;
  bool non_interactive{false};
};

void add_policy_options(CLI::App* cmd, PolicyOptions& opts) {
  cmd->add_option("--policy", opts.policy_path,
                  "Policy file (default: " + std::string(kDefaultPolicyPath) + ")");
  cmd->add_option("--profile", opts.profile, "Override the policy profile")
      ->check(CLI::IsMember({"permissive", "balanced", "strict"}));
  cmd->add_option("--rules-dir", opts.rules_dir,
                  "Directory of additional TOML script rule packs (default: " +
                      std::string(kDefaultRulesDir) + ")");
}

void add_output_options(CLI::App* cmd, OutputOptions& opts) {
  cmd->add_option("--format", opts.format, "Report format")
      ->check(CLI::IsMember({"terminal", "json", "sarif"}))
      ->capture_default_str();
  cmd->add_option("-o,--output", opts.output_path,
                  "Write the report to this file (atomically) instead of stdout");
  cmd->add_flag("--non-interactive", opts.non_interactive,
                "Never prompt; a 'prompt' verdict becomes 'block'");
}

void print_error(const Error& error) {
  std::cerr << "packguard: " << reporting::sanitize_for_terminal(error.describe(), 4096) << '\n';
}

Result<rules::Policy> resolve_policy(const PolicyOptions& opts) {
  std::optional<fs::path> explicit_path;
  if (!opts.policy_path.empty()) {
    explicit_path = fs::path(opts.policy_path);
  }
  auto policy =
      rules::load_effective_policy(explicit_path, fs::path(std::string(kDefaultPolicyPath)));
  if (!policy) {
    return policy;
  }
  if (!opts.profile.empty()) {
    const auto profile = rules::parse_profile(opts.profile);
    if (!profile) {
      return fail(ErrorCode::CliInvalidArgument, "invalid profile '" + opts.profile + "'");
    }
    policy->profile = *profile;
  }
  return policy;
}

// Default rule pack plus the administrator rules directory (--rules-dir, or
// the default directory when it exists). Loaded and validated here, in the
// supervisor, because the analysis worker cannot read configuration.
Result<std::shared_ptr<const rules::RulePack>> resolve_rules(const PolicyOptions& opts) {
  std::optional<fs::path> explicit_dir;
  if (!opts.rules_dir.empty()) {
    explicit_dir = fs::path(opts.rules_dir);
  }
  auto pack =
      rules::load_effective_rule_pack(explicit_dir, fs::path(std::string(kDefaultRulesDir)));
  if (!pack) {
    return fail(std::move(pack).error());
  }
  return std::make_shared<const rules::RulePack>(std::move(*pack));
}

Result<void> write_output(const OutputOptions& opts, std::string_view content) {
  if (!opts.output_path.empty()) {
    return write_file_atomic(fs::path(opts.output_path), content);
  }
  std::cout << content;
  std::cout.flush();
  if (!std::cout) {
    return fail(ErrorCode::IoWriteFailed, "failed to write the report to standard output");
  }
  return ok();
}

int emit(const OutputOptions& opts, const ScanResult& result) {
  const bool to_file = !opts.output_path.empty();

  if (result.has_value()) {
    const reporting::ScanReport& report = *result;
    std::string rendered;
    if (opts.format == "json") {
      rendered = reporting::render_json(report);
    } else if (opts.format == "sarif") {
      rendered = reporting::render_sarif(report);
    } else {
      std::ostringstream os;
      reporting::TerminalOptions topts;
      topts.color = !to_file && reporting::should_use_color(STDOUT_FILENO);
      reporting::render_terminal(os, report, topts);
      rendered = std::move(os).str();
    }
    const ExitCode code = report.assessment.exit_code;
    if (auto w = write_output(opts, rendered); !w) {
      print_error(w.error());
      return to_int(worst_exit_code(code, ExitCode::OperationalError));
    }
    return to_int(code);
  }

  const reporting::ErrorReport& error = result.error();
  const ExitCode code = error.exit_code();
  if (opts.format == "terminal") {
    reporting::TerminalOptions topts;
    topts.color = reporting::should_use_color(STDERR_FILENO);
    reporting::render_terminal_error(std::cerr, error, topts);
    return to_int(code);
  }
  print_error(error.error);
  const std::string rendered =
      opts.format == "json" ? reporting::render_json(error) : reporting::render_sarif(error);
  if (auto w = write_output(opts, rendered); !w) {
    print_error(w.error());
  }
  return to_int(code);
}

// Emits an error that occurred before a pipeline could run (e.g. policy).
int emit_setup_error(const OutputOptions& opts, Error error, std::string policy_source) {
  reporting::ErrorReport report{std::move(error), std::nullopt, std::move(policy_source)};
  return emit(opts, ScanResult(Unexpected<reporting::ErrorReport>(std::move(report))));
}

bool interactive_session(bool non_interactive) {
  return !non_interactive && ::isatty(STDIN_FILENO) == 1 && ::isatty(STDERR_FILENO) == 1;
}

// Every artifact is analysed by unprivileged, sandboxed workers (see
// packguard/sandbox/backend.hpp). Sandbox degradations that the profile
// tolerates are reported as explicit warnings on stderr.
Pipeline make_pipeline(rules::Policy policy, std::shared_ptr<const rules::RulePack> rule_pack) {
  sandbox::BackendConfig config;
  config.profile = policy.profile;
  config.sandbox = policy.sandbox;
  config.rules = std::move(rule_pack);
  auto backend = std::make_unique<sandbox::SandboxedAnalysisBackend>(
      std::move(config), [](std::string_view warning) {
        std::cerr << "packguard: warning: sandbox degraded: "
                  << reporting::sanitize_for_terminal(warning, 2048) << '\n';
      });
  return Pipeline{std::move(policy), std::move(backend)};
}

// --- verify-policy ----------------------------------------------------------

int cmd_verify_policy(const std::string& path) {
  auto policy = rules::load_policy_file(fs::path(path));
  if (!policy) {
    print_error(policy.error());
    return to_int(exit_code_for(policy.error()));
  }
  const rules::Policy& p = *policy;
  std::ostringstream os;
  os << "packguard: policy OK: " << reporting::sanitize_for_terminal(p.source, 1024) << '\n'
     << "  schema_version   " << rules::kPolicySchemaVersion << '\n'
     << "  profile          " << rules::to_string(p.profile) << '\n'
     << "  limits           max_extracted_bytes=" << p.limits.max_extracted_bytes
     << " max_compression_ratio=" << p.limits.max_compression_ratio
     << " worker_timeout_sec=" << p.limits.worker_timeout_sec
     << " max_memory_mb=" << p.limits.max_memory_mb << '\n'
     << "  sandbox          worker_user=" << p.sandbox.worker_user
     << " allow_nobody_fallback=" << (p.sandbox.allow_nobody_fallback ? "true" : "false") << '\n'
     << "  allowlist        " << p.allowlist.size()
     << (p.allowlist.size() == 1 ? " entry" : " entries") << '\n';
  for (std::size_t i = 0; i < p.allowlist.size(); ++i) {
    const rules::AllowlistEntry& e = p.allowlist[i];
    os << "    [" << i << "] " << e.rule_id << "  sha256=" << e.sha256.to_hex();
    if (e.package_name.has_value()) {
      os << "  package=" << *e.package_name;
    }
    os << "\n        reason: " << reporting::sanitize_for_terminal(e.reason, 1024) << '\n';
  }
  std::cout << os.str();
  std::cout.flush();
  if (!std::cout) {
    print_error(Error{ErrorCode::IoWriteFailed, "failed to write to standard output"});
    return to_int(ExitCode::OperationalError);
  }

  if (auto user = sandbox::resolve_user(p.sandbox.worker_user); !user) {
    std::cerr << "packguard: note: worker user '" << p.sandbox.worker_user
              << "' does not exist on this host"
              << (p.sandbox.allow_nobody_fallback
                      ? "; workers would fall back to nobody/nogroup\n"
                      : "; scans started as root will fail closed until it is created\n");
  }
  return to_int(ExitCode::Clean);
}

// --- verify-rules -----------------------------------------------------------

int cmd_verify_rules(const std::string& rules_dir) {
  PolicyOptions opts;
  opts.rules_dir = rules_dir;
  auto pack = resolve_rules(opts);
  if (!pack) {
    print_error(pack.error());
    return to_int(exit_code_for(pack.error()));
  }
  const rules::RulePack& p = **pack;
  std::ostringstream os;
  os << "packguard: rules OK: " << p.rules.size() << " declarative rule(s) from "
     << p.sources.size() << " pack(s)\n"
     << "  schema_version   " << rules::kRuleSchemaVersion << '\n';
  for (const std::string& source : p.sources) {
    os << "  pack             " << reporting::sanitize_for_terminal(source, 1024) << '\n';
  }
  os << "  built-in rules  ";
  for (const std::string_view id : rules::builtin_script_rule_ids()) {
    os << ' ' << id;
  }
  os << '\n';
  os << "  analyzer rules  ";
  for (const std::string_view id : rules::builtin_analyzer_rule_ids()) {
    os << ' ' << id;
  }
  os << '\n';
  os << "  diff rules      ";
  for (const std::string_view id : rules::builtin_diff_rule_ids()) {
    os << ' ' << id;
  }
  os << '\n';
  for (const rules::ScriptRule& rule : p.rules) {
    os << "    " << rule.id << "  " << to_string(rule.severity) << "/" << to_string(rule.confidence)
       << "  " << rules::to_string(rule.on);
    if (!rule.title.empty()) {
      os << "  " << reporting::sanitize_for_terminal(rule.title, 160);
    }
    os << '\n';
  }
  std::cout << os.str();
  std::cout.flush();
  if (!std::cout) {
    print_error(Error{ErrorCode::IoWriteFailed, "failed to write to standard output"});
    return to_int(ExitCode::OperationalError);
  }
  return to_int(ExitCode::Clean);
}

// --- scan / scan-pkgbuild / diff -------------------------------------------

template <typename ScanFn>
int run_scan(const PolicyOptions& popts, const OutputOptions& oopts, ScanFn&& scan) {
  sandbox::install_cancellation_handlers();
  auto policy = resolve_policy(popts);
  if (!policy) {
    return emit_setup_error(
        oopts, std::move(policy).error(),
        popts.policy_path.empty() ? std::string(kDefaultPolicyPath) : popts.policy_path);
  }
  auto rule_pack = resolve_rules(popts);
  if (!rule_pack) {
    return emit_setup_error(oopts, std::move(rule_pack).error(), policy->source);
  }
  Pipeline pipeline = make_pipeline(std::move(*policy), std::move(*rule_pack));
  orchestrator::ScanOptions sopts;
  sopts.interactive = interactive_session(oopts.non_interactive);
  return emit(oopts, scan(pipeline, sopts));
}

// --- scan-hook --------------------------------------------------------------

struct HookOptions {
  bool apt{false};
  bool pacman{false};
  bool only_third_party{false};
};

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

  auto input = read_fd_bounded(STDIN_FILENO, orchestrator::kMaxHookInputBytes, "standard input");
  if (!input) {
    print_error(input.error());
    return to_int(exit_code_for(input.error()));
  }
  const auto flavor = hopts.apt ? orchestrator::HookFlavor::Apt : orchestrator::HookFlavor::Pacman;
  auto targets = orchestrator::parse_hook_input(*input, flavor);
  if (!targets) {
    print_error(targets.error());
    return to_int(exit_code_for(targets.error()));
  }

  if (hopts.only_third_party) {
    std::cerr << "packguard: note: the hook protocol does not carry repository origin; every "
                 "target is treated as third-party\n";
  }

  Pipeline pipeline = make_pipeline(std::move(*policy), std::move(*rule_pack));
  orchestrator::ScanOptions sopts;
  sopts.interactive = false;  // hooks never prompt: 'prompt' resolves to 'block'

  reporting::TerminalOptions topts;
  topts.color = reporting::should_use_color(STDERR_FILENO);

  ExitCode worst = ExitCode::Clean;
  std::size_t scanned = 0;
  std::size_t skipped = 0;
  for (const orchestrator::HookTarget& target : *targets) {
    if (!orchestrator::should_scan_target(target, hopts.only_third_party)) {
      ++skipped;
      continue;
    }
    ++scanned;
    ScanResult result = [&]() -> ScanResult {
      if (!target.package_path.has_value()) {
        return Unexpected<reporting::ErrorReport>(reporting::ErrorReport{
            Error{ErrorCode::CliUnsupportedArtifact,
                  "pacman target '" + target.raw +
                      "' is a package name; this build cannot map package names to cached "
                      "package files, so the target cannot be verified"},
            std::nullopt, pipeline.policy().source});
      }
      return pipeline.scan_package(*target.package_path, sopts);
    }();

    if (result.has_value()) {
      reporting::render_terminal(std::cerr, *result, topts);
      worst = worst_exit_code(worst, result->assessment.exit_code);
    } else {
      reporting::render_terminal_error(std::cerr, result.error(), topts);
      worst = worst_exit_code(worst, result.error().exit_code());
    }
    std::cerr << '\n';
  }

  std::cerr << "packguard: scan-hook: " << scanned << " target(s) scanned, " << skipped
            << " skipped; result: " << to_string(worst) << " (exit " << to_int(worst) << ")\n";
  return to_int(worst);
}

}  // namespace

int run(int argc, const char* const* argv) {
  CLI::App app{"PackGuard - pre-installation package security auditor for Debian and Arch Linux",
               std::string(kToolName)};
  app.set_version_flag("--version", std::string(kToolName) + " " + std::string(kVersion));
  app.require_subcommand(1, 1);
  app.footer(std::string(kExitCodeFooter));

  // scan
  std::string scan_path;
  PolicyOptions scan_popts;
  OutputOptions scan_oopts;
  CLI::App* scan = app.add_subcommand("scan", "Audit a .deb or .pkg.tar.* package file");
  scan->add_option("path", scan_path, "Package file to audit")->required();
  add_policy_options(scan, scan_popts);
  add_output_options(scan, scan_oopts);

  // scan-pkgbuild
  std::string pkgbuild_dir;
  PolicyOptions pkgbuild_popts;
  OutputOptions pkgbuild_oopts;
  CLI::App* scan_pkgbuild = app.add_subcommand(
      "scan-pkgbuild", "Audit an Arch build directory containing a PKGBUILD (or a PKGBUILD file)");
  scan_pkgbuild->add_option("dir", pkgbuild_dir, "Directory containing PKGBUILD, or the PKGBUILD")
      ->required();
  add_policy_options(scan_pkgbuild, pkgbuild_popts);
  add_output_options(scan_pkgbuild, pkgbuild_oopts);

  // diff
  std::string diff_old;
  std::string diff_new;
  PolicyOptions diff_popts;
  OutputOptions diff_oopts;
  CLI::App* diff = app.add_subcommand("diff", "Audit what changed between two package versions");
  diff->add_option("old_path", diff_old, "Previously trusted package")->required();
  diff->add_option("new_path", diff_new, "Candidate package")->required();
  add_policy_options(diff, diff_popts);
  add_output_options(diff, diff_oopts);

  // scan-hook
  PolicyOptions hook_popts;
  HookOptions hook_opts;
  CLI::App* scan_hook = app.add_subcommand(
      "scan-hook", "Package-manager hook mode: read targets from stdin and audit each one");
  auto* apt_flag = scan_hook->add_flag("--apt", hook_opts.apt,
                                       "Input follows APT's DPkg::Pre-Install-Pkgs protocol");
  auto* pacman_flag = scan_hook->add_flag("--pacman", hook_opts.pacman,
                                          "Input follows pacman's NeedsTargets hook protocol");
  apt_flag->excludes(pacman_flag);
  scan_hook->add_flag("--only-third-party", hook_opts.only_third_party,
                      "Skip targets known to come from the distribution's own repositories");
  add_policy_options(scan_hook, hook_popts);

  // verify-policy
  std::string verify_path;
  CLI::App* verify = app.add_subcommand("verify-policy",
                                        "Validate a policy file and print its effective settings");
  verify->add_option("file", verify_path, "Policy file to validate")->required();

  // verify-rules
  std::string verify_rules_dir;
  CLI::App* verify_rules = app.add_subcommand(
      "verify-rules", "Validate the default and administrator script rule packs");
  verify_rules->add_option(
      "--rules-dir", verify_rules_dir,
      "Directory of TOML rule packs (default: " + std::string(kDefaultRulesDir) + ")");

  try {
    app.parse(argc, argv);
  } catch (const CLI::ParseError& e) {
    const int rc = app.exit(e);
    return rc == 0 ? to_int(ExitCode::Clean) : to_int(ExitCode::OperationalError);
  }

  if (*verify) {
    return cmd_verify_policy(verify_path);
  }
  if (*verify_rules) {
    return cmd_verify_rules(verify_rules_dir);
  }
  if (*scan) {
    return run_scan(scan_popts, scan_oopts, [&](Pipeline& p, const orchestrator::ScanOptions& o) {
      return p.scan_package(fs::path(scan_path), o);
    });
  }
  if (*scan_pkgbuild) {
    return run_scan(pkgbuild_popts, pkgbuild_oopts,
                    [&](Pipeline& p, const orchestrator::ScanOptions& o) {
                      return p.scan_pkgbuild(fs::path(pkgbuild_dir), o);
                    });
  }
  if (*diff) {
    return run_scan(diff_popts, diff_oopts, [&](Pipeline& p, const orchestrator::ScanOptions& o) {
      return p.diff(fs::path(diff_old), fs::path(diff_new), o);
    });
  }
  if (*scan_hook) {
    return cmd_scan_hook(hook_popts, hook_opts);
  }
  print_error(Error{ErrorCode::CliUsage, "no subcommand given; see --help"});
  return to_int(ExitCode::OperationalError);
}

}  // namespace packguard::cli
