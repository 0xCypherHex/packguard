// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>

#include <packguard/reporting/sanitize.hpp>
#include <packguard/reporting/terminal_reporter.hpp>
#include <packguard/version.hpp>

namespace packguard::reporting {

namespace {

using rules::Verdict;

// SGR sequences are emitted only from these constants — never from data.
class Palette {
 public:
  explicit Palette(bool enabled) noexcept : enabled_(enabled) {}

  [[nodiscard]] std::string_view reset() const noexcept { return pick("\x1b[0m"); }
  [[nodiscard]] std::string_view bold() const noexcept { return pick("\x1b[1m"); }
  [[nodiscard]] std::string_view dim() const noexcept { return pick("\x1b[2m"); }

  [[nodiscard]] std::string_view severity(Severity s) const noexcept {
    switch (s) {
      case Severity::Critical:
        return pick("\x1b[1;35m");  // bold magenta
      case Severity::High:
        return pick("\x1b[1;31m");  // bold red
      case Severity::Medium:
        return pick("\x1b[33m");  // yellow
      case Severity::Low:
        return pick("\x1b[36m");  // cyan
      case Severity::Info:
        return pick("\x1b[2m");  // dim
    }
    return pick("\x1b[1;35m");
  }

  [[nodiscard]] std::string_view verdict(Verdict v) const noexcept {
    switch (v) {
      case Verdict::Allow:
        return pick("\x1b[1;30;42m");  // black on green
      case Verdict::Warn:
        return pick("\x1b[1;30;43m");  // black on yellow
      case Verdict::Prompt:
        return pick("\x1b[1;97;45m");  // white on magenta
      case Verdict::Block:
        return pick("\x1b[1;97;41m");  // white on red
    }
    return pick("\x1b[1;97;41m");
  }

  [[nodiscard]] std::string_view error() const noexcept { return pick("\x1b[1;97;41m"); }

 private:
  [[nodiscard]] std::string_view pick(std::string_view seq) const noexcept {
    return enabled_ ? seq : std::string_view{};
  }
  bool enabled_;
};

std::string upper(std::string_view s) {
  std::string out{s};
  for (char& c : out) {
    if (c >= 'a' && c <= 'z') {
      c = static_cast<char>(c - 'a' + 'A');
    }
  }
  return out;
}

std::string_view exit_code_meaning(ExitCode code) noexcept {
  switch (code) {
    case ExitCode::Clean:
      return "clean";
    case ExitCode::Medium:
      return "medium-risk findings";
    case ExitCode::High:
      return "high-risk findings";
    case ExitCode::Critical:
      return "critical-risk findings";
    case ExitCode::OperationalError:
      return "operational error";
    case ExitCode::SecurityAbort:
      return "security fail-closed abort";
  }
  return "security fail-closed abort";
}

std::string_view verdict_explanation(Verdict v) noexcept {
  switch (v) {
    case Verdict::Allow:
      return "installation may proceed";
    case Verdict::Warn:
      return "installation may proceed; review the findings";
    case Verdict::Prompt:
      return "explicit operator confirmation required";
    case Verdict::Block:
      return "installation must not proceed";
  }
  return "installation must not proceed";
}

void render_target(std::ostream& os, const TargetInfo& t, const Palette& p) {
  os << "  " << p.dim() << "Target  " << p.reset() << "  " << sanitize_for_terminal(t.path, 1024)
     << '\n';
  if (t.baseline_path.has_value()) {
    os << "  " << p.dim() << "Baseline" << p.reset() << "  "
       << sanitize_for_terminal(*t.baseline_path, 1024) << '\n';
  }
  os << "  " << p.dim() << "Kind    " << p.reset() << "  " << to_string(t.kind) << '\n';
  if (t.sha256.has_value()) {
    os << "  " << p.dim() << "SHA-256 " << p.reset() << "  " << t.sha256->to_hex() << '\n';
  }
  if (t.baseline_sha256.has_value()) {
    os << "  " << p.dim() << "Base SHA" << p.reset() << "  " << t.baseline_sha256->to_hex() << '\n';
  }
  if (t.package_name.has_value()) {
    os << "  " << p.dim() << "Package " << p.reset() << "  "
       << sanitize_for_terminal(*t.package_name, 256) << '\n';
  }
}

void render_finding(std::ostream& os, const rules::ScoredFinding& sf, const Palette& p,
                    const TerminalOptions& options) {
  const Finding& f = sf.finding;
  const std::string sev = upper(to_string(f.severity));

  if (const auto& s = sf.suppression; s.has_value()) {
    os << "  " << p.dim() << "[SUPPRESSED " << sev << "] " << f.rule_id << "  (allowlist #"
       << s->allowlist_index << ": " << sanitize_for_terminal(s->reason, 512) << ")" << p.reset()
       << '\n';
  } else {
    os << "  " << p.severity(f.severity) << '[' << sev << ']' << p.reset() << ' ' << p.bold()
       << f.rule_id << p.reset() << "  " << to_string(f.category)
       << "  confidence=" << to_string(f.confidence) << "  score=+" << sf.score_contribution
       << '\n';
  }

  os << "      at        " << sanitize_for_terminal(f.artifact_path, 1024);
  if (f.location.has_value()) {
    os << ':' << f.location->line;
    if (f.location->column != 0) {
      os << ':' << f.location->column;
    }
  }
  os << '\n';
  if (!f.evidence.empty()) {
    os << "      evidence  " << sanitize_for_terminal(f.evidence, options.max_evidence_bytes)
       << '\n';
  }
  os << "      why       " << sanitize_for_terminal(f.rationale, 1024) << '\n';
  if (!f.remediation.empty()) {
    os << "      fix       " << sanitize_for_terminal(f.remediation, 1024) << '\n';
  }
  os << "      sha256    " << f.artifact_sha256.to_hex() << '\n';
}

}  // namespace

bool should_use_color(bool fd_is_tty, const char* no_color_env, const char* term_env) noexcept {
  if (!fd_is_tty) {
    return false;
  }
  if (no_color_env != nullptr && no_color_env[0] != '\0') {
    return false;
  }
  if (term_env != nullptr && std::strcmp(term_env, "dumb") == 0) {
    return false;
  }
  return true;
}

bool should_use_color(int fd) noexcept {
  return should_use_color(::isatty(fd) == 1, std::getenv("NO_COLOR"), std::getenv("TERM"));
}

void render_terminal(std::ostream& os, const ScanReport& report, const TerminalOptions& options) {
  const Palette p{options.color};
  const rules::Assessment& a = report.assessment;

  os << p.bold() << "PackGuard " << kVersion << " scan report" << p.reset() << '\n';
  render_target(os, report.target, p);
  os << "  " << p.dim() << "Policy  " << p.reset() << "  "
     << sanitize_for_terminal(report.policy_source, 1024) << "  (profile: " << to_string(a.profile)
     << ")\n\n";

  os << "  " << p.verdict(a.verdict) << " VERDICT: " << upper(to_string(a.verdict)) << ' '
     << p.reset() << "  " << verdict_explanation(a.verdict) << '\n';
  if (a.prompt_escalated) {
    os << "  " << p.dim() << "(prompt escalated to block: non-interactive run)" << p.reset()
       << '\n';
  }
  os << "  Risk score " << a.risk_score << "   Max severity "
     << (a.max_severity.has_value() ? to_string(*a.max_severity) : std::string_view{"none"})
     << "   Exit code " << to_int(a.exit_code) << " (" << exit_code_meaning(a.exit_code) << ")\n";

  os << "  Findings   ";
  bool first = true;
  for (const Severity s :
       {Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info}) {
    if (!first) {
      os << ", ";
    }
    first = false;
    const std::uint32_t n = a.counts.of(s);
    if (n > 0) {
      os << p.severity(s);
    }
    os << n << ' ' << to_string(s);
    if (n > 0) {
      os << p.reset();
    }
  }
  if (a.counts.suppressed > 0) {
    os << "  (" << a.counts.suppressed << " suppressed by allowlist)";
  }
  os << "\n\n";

  if (a.findings.empty()) {
    os << "  No findings.\n";
    return;
  }
  for (const rules::ScoredFinding& sf : a.findings) {
    render_finding(os, sf, p, options);
  }
}

void render_terminal_error(std::ostream& os, const ErrorReport& report,
                           const TerminalOptions& options) {
  const Palette p{options.color};
  const ExitCode code = report.exit_code();
  os << p.error() << " ERROR " << p.reset() << ' ' << p.bold()
     << "packguard: " << to_string(report.error.code) << p.reset() << '\n';
  os << "  " << sanitize_for_terminal(report.error.message, 2048) << '\n';
  if (report.target.has_value()) {
    render_target(os, *report.target, p);
  }
  os << "  Exit code " << to_int(code) << " (" << exit_code_meaning(code) << ")";
  if (code == ExitCode::SecurityAbort) {
    os << " - the artifact was NOT verified and must be treated as unsafe";
  }
  os << '\n';
}

}  // namespace packguard::reporting
