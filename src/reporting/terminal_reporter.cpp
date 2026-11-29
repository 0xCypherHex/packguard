// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <unistd.h>

#include <algorithm>
#include <cstdint>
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
  // Phase 4C: diff findings carry their delta class.
  std::string tag;
  if (sf.delta.has_value()) {
    tag = "  [" + upper(rules::to_string(sf.delta->kind)) + "]";
  }

  if (const auto& s = sf.suppression; s.has_value()) {
    os << "  " << p.dim() << "[SUPPRESSED " << sev << "] " << f.rule_id << "  (allowlist #"
       << s->allowlist_index << ": " << sanitize_for_terminal(s->reason, 512) << ")" << tag
       << p.reset() << '\n';
  } else {
    os << "  " << p.severity(f.severity) << '[' << sev << ']' << p.reset() << ' ' << p.bold()
       << f.rule_id << p.reset() << "  " << to_string(f.category)
       << "  confidence=" << to_string(f.confidence) << "  score=+" << sf.score_contribution
       << tag << '\n';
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
  if (sf.delta.has_value() && sf.delta->baseline_severity.has_value()) {
    os << "      baseline  " << to_string(*sf.delta->baseline_severity);
    if (sf.delta->baseline_location.has_value()) {
      os << " at line " << sf.delta->baseline_location->line;
    }
    if (sf.delta->baseline_sha256.has_value() && *sf.delta->baseline_sha256 != f.artifact_sha256) {
      os << ", sha256 " << sf.delta->baseline_sha256->to_hex();
    }
    os << '\n';
  }
}

// --- Phase 4C: diff reports ----------------------------------------------------------

std::string short_digest(const std::optional<Sha256Digest>& d) {
  return d.has_value() ? d->to_hex().substr(0, 12) : std::string("-");
}

std::string mode_text(std::uint32_t mode) {
  std::string out(4, '0');
  for (int i = 3; i >= 0; --i) {
    out[static_cast<std::size_t>(i)] = static_cast<char>('0' + (mode & 07U));
    mode >>= 3U;
  }
  return out;
}

// "mode 0755 -> 4755", or "new, mode 4755" for an entry the baseline lacks.
std::string mode_change(const std::optional<std::uint32_t>& before, std::uint32_t after) {
  return before.has_value() ? "mode " + mode_text(*before) + " -> " + mode_text(after)
                            : "new, mode " + mode_text(after);
}

std::string side_text(const std::optional<std::string>& name, const std::optional<std::string>& version,
                      const std::optional<std::string>& arch) {
  std::string out = sanitize_for_terminal(name.value_or("?"), 256) + " " +
                    sanitize_for_terminal(version.value_or("?"), 256);
  if (arch.has_value()) {
    out += " (" + sanitize_for_terminal(*arch, 64) + ")";
  }
  return out;
}

std::string_view order_text(diff::VersionOrder order) noexcept {
  switch (order) {
    case diff::VersionOrder::Newer:
      return "upgrade";
    case diff::VersionOrder::Same:
      return "same version";
    case diff::VersionOrder::Older:
      return "DOWNGRADE";
    case diff::VersionOrder::Unknown:
      return "versions not comparable";
  }
  return "versions not comparable";
}

char change_mark(diff::ChangeKind c) noexcept {
  switch (c) {
    case diff::ChangeKind::Added:
      return '+';
    case diff::ChangeKind::Removed:
      return '-';
    case diff::ChangeKind::Modified:
      return '~';
  }
  return '~';
}

void surface_line(std::ostream& os, char mark, std::string_view label, std::string_view text,
                  std::string_view color = {}, std::string_view reset = {}) {
  std::string padded{label};
  if (padded.size() < 16) {
    padded.resize(16, ' ');
  }
  os << "    " << color << mark << reset << ' ' << padded << ' ' << text << '\n';
}

template <typename T>
void omitted_line(std::ostream& os, const diff::BoundedList<T>& list, std::string_view what) {
  if (list.omitted > 0) {
    os << "      ... and " << list.omitted << " more " << what << '\n';
  }
}

void render_surface(std::ostream& os, const DiffReport& d, const Palette& p) {
  const diff::AttackSurfaceDelta& a = d.surface;
  os << "  " << p.bold() << "Attack surface" << p.reset() << " (baseline -> candidate)\n";
  os << "    entries            " << a.entries.baseline << " -> " << a.entries.candidate << ": "
     << a.entries.added << " added, " << a.entries.removed << " removed, " << a.entries.modified
     << " modified\n";
  bool any = false;
  for (const diff::ScriptChange& c : a.scripts.items) {
    any = true;
    std::string text = sanitize_for_terminal(c.path, 512);
    if (c.change == diff::ChangeKind::Added) {
      text += " (" + std::string(analyzers::to_string(c.candidate_analyzer.value_or(
                         analyzers::ScriptAnalyzer::Shell))) +
              ", sha256 " + short_digest(c.candidate_sha256) + ")";
    } else if (c.change == diff::ChangeKind::Removed) {
      text += " (sha256 " + short_digest(c.baseline_sha256) + ")";
    } else {
      text += " (";
      if (c.baseline_analyzer != c.candidate_analyzer) {
        text += std::string(analyzers::to_string(
                    c.baseline_analyzer.value_or(analyzers::ScriptAnalyzer::Shell))) +
                " -> " +
                std::string(analyzers::to_string(
                    c.candidate_analyzer.value_or(analyzers::ScriptAnalyzer::Shell))) +
                ", ";
      }
      text += "sha256 " + short_digest(c.baseline_sha256) + " -> " +
              short_digest(c.candidate_sha256) + ")";
    }
    surface_line(os, change_mark(c.change), "install script", text);
  }
  omitted_line(os, a.scripts, "script changes");
  for (const diff::PrivilegeChange& c : a.privileged.items) {
    any = true;
    std::string text = sanitize_for_terminal(c.path, 512) + ": " +
                       sanitize_for_terminal(c.privilege, 256) + " (" +
                       mode_change(c.baseline_mode, c.candidate_mode) + ", uid " +
                       std::to_string(c.uid) + ", gid " + std::to_string(c.gid) + ")";
    if (c.baseline_privilege.has_value()) {
      text += "; was " + sanitize_for_terminal(*c.baseline_privilege, 256);
    }
    surface_line(os, '+', "privileged", text);
  }
  omitted_line(os, a.privileged, "privilege changes");
  for (const diff::WritableChange& c : a.world_writable.items) {
    any = true;
    surface_line(os, '+', "world-writable",
                 sanitize_for_terminal(c.path, 512) + " (" +
                     std::string(ingestion::to_string(c.type)) + ", " +
                     mode_change(c.baseline_mode, c.candidate_mode) + ")");
  }
  omitted_line(os, a.world_writable, "world-writable entries");
  for (const diff::PersistenceChange& c : a.persistence.items) {
    any = true;
    std::string text = sanitize_for_terminal(c.path, 512) + " (" + c.mechanism;
    if (!c.link_target.empty()) {
      text += ", -> " + sanitize_for_terminal(c.link_target, 256);
    }
    text += ")";
    surface_line(os, change_mark(c.change), "persistence", text);
  }
  omitted_line(os, a.persistence, "persistence changes");
  for (const diff::ElfRegression& r : a.elf_regressions.items) {
    any = true;
    std::string text = sanitize_for_terminal(r.path, 512) + " lost ";
    for (std::size_t i = 0; i < r.lost.size(); ++i) {
      text += (i == 0 ? "" : ", ") + r.lost[i];
    }
    if (r.privileged) {
      text += " [privileged]";
    }
    surface_line(os, '!', "ELF regression", text, p.severity(r.severity), p.reset());
  }
  omitted_line(os, a.elf_regressions, "ELF regressions");
  for (const diff::ElfChange& c : a.elf_objects.items) {
    any = true;
    std::string text = sanitize_for_terminal(c.path, 512) + " (" +
                       std::string(analyzers::to_string(c.kind));
    if (c.change == diff::ChangeKind::Modified) {
      text += ", sha256 " + short_digest(c.baseline_sha256) + " -> " +
              short_digest(c.candidate_sha256);
    }
    text += ")";
    surface_line(os, change_mark(c.change), "ELF object", text);
  }
  omitted_line(os, a.elf_objects, "ELF object changes");
  for (const diff::RelationDelta& r : d.metadata.relations) {
    any = true;
    std::string text;
    for (const std::string& x : r.added) {
      text += (text.empty() ? "+" : "  +") + sanitize_for_terminal(x, 256);
    }
    for (const std::string& x : r.removed) {
      text += (text.empty() ? "-" : "  -") + sanitize_for_terminal(x, 256);
    }
    surface_line(os, '~', ingestion::to_string(r.field), sanitize_for_terminal(text, 2048));
  }
  if (d.metadata.relations_truncated) {
    os << "      (package relations were truncated in at least one package)\n";
  }
  if (!any) {
    os << "    no install-script, privilege, persistence, ELF or relation changes\n";
  }
}

void render_group(std::ostream& os, const rules::Assessment& a, const Palette& p,
                  const TerminalOptions& options, std::string_view title,
                  bool (*member)(const rules::ScoredFinding&)) {
  bool header = false;
  for (const rules::ScoredFinding& sf : a.findings) {
    if (!member(sf)) {
      continue;
    }
    if (!header) {
      os << '\n' << "  " << p.bold() << title << p.reset() << '\n';
      header = true;
    }
    render_finding(os, sf, p, options);
  }
}

bool is_counted(const rules::ScoredFinding& sf) {
  return sf.counted();
}
bool is_unchanged(const rules::ScoredFinding& sf) {
  return !sf.suppressed() && sf.delta.has_value() &&
         sf.delta->kind == rules::DeltaKind::Unchanged;
}
bool is_resolved(const rules::ScoredFinding& sf) {
  return !sf.suppressed() && sf.delta.has_value() && sf.delta->kind == rules::DeltaKind::Resolved;
}
bool is_suppressed(const rules::ScoredFinding& sf) {
  return sf.suppressed();
}

void render_diff(std::ostream& os, const ScanReport& report, const TerminalOptions& options) {
  const Palette p{options.color};
  const rules::Assessment& a = report.assessment;
  const DiffReport& d = *report.diff;

  os << p.bold() << "PackGuard " << kVersion << " diff report" << p.reset() << '\n';
  render_target(os, report.target, p);
  os << "  " << p.dim() << "Policy  " << p.reset() << "  "
     << sanitize_for_terminal(report.policy_source, 1024) << "  (profile: " << to_string(a.profile)
     << ")\n";
  const diff::MetadataDelta& md = d.metadata;
  os << "  " << p.dim() << "Versions" << p.reset() << "  "
     << side_text(md.baseline_name, md.baseline_version, md.baseline_architecture) << " -> "
     << side_text(md.candidate_name, md.candidate_version, md.candidate_architecture) << "  ["
     << order_text(md.order) << "]\n";
  if (d.identical) {
    os << "  " << p.dim() << "(both files are identical: nothing changed)" << p.reset() << '\n';
  }
  os << '\n';

  os << "  " << p.verdict(a.verdict) << " VERDICT: " << upper(to_string(a.verdict)) << ' '
     << p.reset() << "  " << verdict_explanation(a.verdict) << '\n';
  if (a.prompt_escalated) {
    os << "  " << p.dim() << "(prompt escalated to block: non-interactive run)" << p.reset()
       << '\n';
  }
  os << "  Introduced risk score " << a.risk_score << "   Max severity "
     << (a.max_severity.has_value() ? to_string(*a.max_severity) : std::string_view{"none"})
     << "   Exit code " << to_int(a.exit_code) << " (" << exit_code_meaning(a.exit_code) << ")\n";
  os << "  Introduced ";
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
  os << "\n  Delta      " << d.counts.added << " added, " << d.counts.escalated << " escalated, "
     << d.counts.unchanged << " unchanged (pre-existing, not counted), " << d.counts.resolved
     << " resolved";
  if (a.counts.suppressed > 0) {
    os << "  (" << a.counts.suppressed << " suppressed by allowlist)";
  }
  os << "\n";
  if (d.diff_findings_omitted > 0) {
    os << "  " << d.diff_findings_omitted << " diff finding(s) beyond the diff budget omitted\n";
  }
  os << '\n';

  render_surface(os, d, p);

  if (a.findings.empty()) {
    os << "\n  No findings in either package.\n";
    return;
  }
  render_group(os, a, p, options, "Introduced findings (added or escalated; these decide the verdict)",
               is_counted);
  render_group(os, a, p, options, "Pre-existing findings (unchanged; not counted)", is_unchanged);
  render_group(os, a, p, options, "Resolved findings (only in the baseline package)", is_resolved);
  render_group(os, a, p, options, "Suppressed findings (allowlist)", is_suppressed);
  if (std::none_of(a.findings.begin(), a.findings.end(), is_counted)) {
    os << "\n  The candidate introduces no findings.\n";
  }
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
  if (report.diff.has_value()) {
    render_diff(os, report, options);
    return;
  }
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
