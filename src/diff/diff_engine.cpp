// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include <packguard/analyzers/autorun.hpp>
#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/analyzers/finding_budget.hpp>
#include <packguard/diff/diff_engine.hpp>
#include <packguard/diff/version_compare.hpp>

namespace packguard::diff {

using analyzers::ElfObjectKind;
using analyzers::ElfSummaryRecord;
using analyzers::ElfWeakness;
using ingestion::EntryStream;
using ingestion::EntryType;
using ingestion::ManifestEntry;
using ingestion::PackageFormat;
using ingestion::PackageManifest;

namespace {

constexpr std::size_t kMaxDiffEvidenceBytes = 2048;
constexpr std::string_view kPackagePlaceholder = "<package>";

// --- Rule texts --------------------------------------------------------------------------

constexpr std::string_view kElfRationale =
    "An executable or library that the previously trusted package shipped hardened has lost a "
    "hardening property in the new version (non-executable stack/segments, position "
    "independence, read-only relocations, a safe library search path) or can no longer be "
    "checked as a Linux userland object. Between two versions of the same program this rarely "
    "happens by accident: it is how a tampered build toolchain, a swapped binary or a "
    "deliberately weakened build looks, and it makes memory-corruption bugs in the binary "
    "easier to exploit.";
constexpr std::string_view kElfRemediation =
    "Compare the build logs and compiler/linker flags of both versions (readelf -lW, "
    "hardening-check) and obtain an explanation from the publisher before installing. Pin the "
    "new member's SHA-256 in the allowlist only after the change is understood.";

constexpr std::string_view kPersistRationale =
    "The new version installs a file into a location that runs code automatically or changes "
    "how the system authenticates, loads libraries or installs software (services, timers, "
    "cron, init scripts, linker preload, sudoers, PAM, SSH, polkit, package-manager hooks, "
    "repository keys, shell startup, udev, kernel modules). The previous version did not. "
    "Persistence added by an upgrade survives the upgrade and is a common way to plant a "
    "backdoor in an otherwise familiar package.";
constexpr std::string_view kPersistRemediation =
    "Inspect the new file and confirm with the release notes that the package is meant to "
    "start shipping it. Pin the finding to the new member's digest once reviewed.";

constexpr std::string_view kChangedRationale =
    "The new version changes a file that the system runs by itself: a service, a timer, a udev "
    "or cron job, a boot, kernel, network or login hook. The file and the scripts it calls were "
    "read, and anything dangerous in them is reported on its own; this notice only says that "
    "what runs unattended after the upgrade is not what ran before it. A few percent of the "
    "updates of a distribution contain such a change.";
constexpr std::string_view kChangedRemediation =
    "Nothing to do for an update from your distribution. For any other source, compare the file "
    "in both packages (dpkg-deb --extract or bsdtar -x into two directories, then diff).";

constexpr std::string_view kScriptRationale =
    "The new version adds an install-time script, or runs an existing one with a different "
    "interpreter. Install-time scripts run as root during installation; the script itself was "
    "fully analysed and its own findings are reported separately, but a new or re-implemented "
    "script is a change to review.";
constexpr std::string_view kScriptRemediation =
    "Read the script and confirm that the package needs it. Pin the finding to the script's "
    "SHA-256 once reviewed.";

constexpr std::string_view kIdentityRationale =
    "The two packages do not describe the same software: their package name or architecture "
    "differs, so this is not an upgrade of the previously trusted package. Findings that look "
    "unchanged may belong to a different program, and a renamed package can take over files "
    "of the old one.";
constexpr std::string_view kIdentityRemediation =
    "Verify that the candidate is the intended replacement (a renamed or transitional "
    "package) and review it as a new package with `packguard scan`.";

constexpr std::string_view kVersionRationale =
    "The candidate is not newer than the previously trusted package. A downgrade can "
    "reintroduce fixed vulnerabilities (a rollback attack); the same version with different "
    "content means two builds disagree about what that version contains, which is how a "
    "tampered mirror or a rebuilt package looks.";
constexpr std::string_view kVersionRemediation =
    "Install downgrades only on purpose, from the official archive. For the same version "
    "with other content, compare the packages' checksums with the distribution's signed "
    "metadata before installing.";

// --- Small helpers -------------------------------------------------------------------------

std::string clip(std::string s, std::size_t max = kMaxDiffEvidenceBytes) {
  if (s.size() > max) {
    s.resize(max - 3);
    s += "...";
  }
  return s;
}

std::string octal_mode(std::uint32_t mode) {
  std::string out;
  for (int shift = 9; shift >= 0; shift -= 3) {
    out.push_back(static_cast<char>('0' + ((mode >> static_cast<unsigned>(shift)) & 07U)));
  }
  return out;
}

using EntryKey = std::pair<std::uint8_t, std::string>;

EntryKey key_of(const ManifestEntry& e) {
  return {static_cast<std::uint8_t>(e.stream), ingestion::normalize_member_path(e.path).path};
}

std::string install_path(const ManifestEntry& e) {
  return ingestion::normalize_member_path(e.path).path;
}

bool is_digit(char c) noexcept {
  return c >= '0' && c <= '9';
}
bool is_word(char c) noexcept {
  return is_digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

std::string replace_all(std::string s, std::string_view from, std::string_view to) {
  if (from.empty()) {
    return s;
  }
  std::string out;
  std::size_t pos = 0;
  for (;;) {
    const std::size_t hit = s.find(from, pos);
    if (hit == std::string::npos) {
      out.append(s, pos, std::string::npos);
      return out;
    }
    out.append(s, pos, hit - pos);
    out += to;
    pos = hit + from.size();
  }
}

// The omission notes the analyzers append to the last kept finding of a
// capped rule: " [+N more RULE occurrences omitted]" (script and container
// collectors) and " [N more occurrence(s) of RULE omitted]" (FindingBudget).
bool is_omitted_note(std::string_view tail, std::string_view rule) {
  const auto digits_then = [](std::string_view s, std::string_view rest) {
    std::size_t n = 0;
    while (n < s.size() && is_digit(s[n])) {
      ++n;
    }
    return n > 0 && s.substr(n) == rest;
  };
  if (tail.starts_with(" [+")) {
    return digits_then(tail.substr(3), " more " + std::string(rule) + " occurrences omitted]");
  }
  if (tail.starts_with(" [")) {
    return digits_then(tail.substr(2),
                       " more occurrence(s) of " + std::string(rule) + " omitted]");
  }
  return false;
}

std::string strip_omitted_note(std::string evidence, std::string_view rule) {
  if (!evidence.ends_with("omitted]")) {
    return evidence;
  }
  const std::size_t p = evidence.rfind(" [");
  if (p != std::string::npos && is_omitted_note(std::string_view(evidence).substr(p), rule)) {
    evidence.resize(p);
  }
  return evidence;
}

// "<word> <digits>" -> "<word> #" for whole words (source lines and columns).
std::string mask_number_after(std::string_view s, std::string_view word) {
  std::string out;
  std::size_t i = 0;
  while (i < s.size()) {
    const bool boundary = i == 0 || !is_word(s[i - 1]);
    if (boundary && s.substr(i).starts_with(word) && i + word.size() + 1 < s.size() &&
        s[i + word.size()] == ' ' && is_digit(s[i + word.size() + 1])) {
      out += word;
      out += " #";
      i += word.size() + 1;
      while (i < s.size() && is_digit(s[i])) {
        ++i;
      }
      continue;
    }
    out.push_back(s[i]);
    ++i;
  }
  return out;
}

// "<digits> bytes" -> "# bytes".
std::string mask_byte_counts(std::string_view s) {
  std::string out;
  std::size_t i = 0;
  while (i < s.size()) {
    if (is_digit(s[i]) && (i == 0 || !is_word(s[i - 1]))) {
      std::size_t j = i;
      while (j < s.size() && is_digit(s[j])) {
        ++j;
      }
      if (s.substr(j).starts_with(" bytes") || s.substr(j).starts_with(" byte")) {
        out += '#';
        i = j;
        continue;
      }
      out.append(s.substr(i, j - i));
      i = j;
      continue;
    }
    out.push_back(s[i]);
    ++i;
  }
  return out;
}

// --- Persistence locations -----------------------------------------------------------------

enum class Match : std::uint8_t { Exact, Under };

struct PersistenceRule {
  Match match;
  std::string_view path;
  std::string_view label;
  Severity severity;
};

constexpr Severity kMed = Severity::Medium;
constexpr Severity kLow = Severity::Low;

// Ordered: the first matching rule wins (more specific paths first). Every
// other file the system runs by itself is found by autorun::classify().
constexpr std::array<PersistenceRule, 75> kPersistenceRules{{
    // Code injected into every dynamically linked program.
    {Match::Exact, "etc/ld.so.preload", "dynamic linker preload", kMed},
    {Match::Exact, "etc/ld.so.conf", "dynamic linker search path", kMed},
    {Match::Under, "etc/ld.so.conf.d", "dynamic linker search path", kMed},
    // Privilege and authentication.
    {Match::Exact, "etc/sudoers", "sudo policy", kMed},
    {Match::Under, "etc/sudoers.d", "sudo policy", kMed},
    // PAM: a configuration changes how users authenticate; a module file
    // alone does nothing until a configuration loads it (and the PAM
    // packages add modules in ordinary updates), so new modules are low.
    {Match::Exact, "etc/pam.conf", "PAM configuration", kMed},
    {Match::Under, "etc/pam.d", "PAM configuration", kMed},
    {Match::Under, "etc/security", "PAM configuration", kMed},
    {Match::Under, "lib/security", "PAM module", kLow},
    {Match::Under, "lib64/security", "PAM module", kLow},
    {Match::Under, "usr/lib/security", "PAM module", kLow},
    {Match::Under, "usr/lib64/security", "PAM module", kLow},
    {Match::Exact, "etc/ssh/sshd_config", "SSH server configuration", kMed},
    {Match::Under, "etc/ssh/sshd_config.d", "SSH server configuration", kMed},
    {Match::Under, "etc/polkit-1/rules.d", "polkit rule", kMed},
    {Match::Under, "etc/polkit-1/localauthority", "polkit rule", kMed},
    {Match::Under, "usr/share/polkit-1/rules.d", "polkit rule", kMed},
    // Package management: hooks run on every transaction, keys decide trust.
    {Match::Under, "etc/apt/apt.conf.d", "package-manager hook", kMed},
    {Match::Under, "etc/dpkg/dpkg.cfg.d", "package-manager hook", kMed},
    {Match::Under, "usr/share/libalpm/hooks", "package-manager hook", kMed},
    {Match::Under, "etc/pacman.d/hooks", "package-manager hook", kMed},
    {Match::Exact, "etc/apt/sources.list", "package repository or signing key", kMed},
    {Match::Under, "etc/apt/sources.list.d", "package repository or signing key", kMed},
    {Match::Exact, "etc/apt/trusted.gpg", "package repository or signing key", kMed},
    {Match::Under, "etc/apt/trusted.gpg.d", "package repository or signing key", kMed},
    {Match::Under, "etc/apt/keyrings", "package repository or signing key", kMed},
    {Match::Under, "usr/share/keyrings", "package repository or signing key", kMed},
    {Match::Exact, "etc/pacman.conf", "package repository or signing key", kMed},
    {Match::Under, "etc/pacman.d", "package repository or signing key", kMed},
    // Code run by every login shell or session.
    {Match::Exact, "etc/profile", "shell startup", kMed},
    {Match::Under, "etc/profile.d", "shell startup", kMed},
    {Match::Exact, "etc/bash.bashrc", "shell startup", kMed},
    {Match::Exact, "etc/environment", "shell startup", kMed},
    {Match::Under, "etc/zsh", "shell startup", kMed},
    {Match::Under, "etc/skel", "shell startup", kMed},
    {Match::Under, "etc/update-motd.d", "login script", kMed},
    {Match::Under, "etc/X11/Xsession.d", "login script", kMed},
    {Match::Exact, "etc/rc.local", "boot script", kMed},
    // Kernel-level hooks.
    {Match::Exact, "etc/modules", "kernel module loading", kMed},
    {Match::Under, "etc/modules-load.d", "kernel module loading", kMed},
    {Match::Under, "lib/modules-load.d", "kernel module loading", kMed},
    {Match::Under, "usr/lib/modules-load.d", "kernel module loading", kMed},
    {Match::Under, "etc/modprobe.d", "kernel module loading", kMed},
    {Match::Under, "lib/modprobe.d", "kernel module loading", kMed},
    {Match::Under, "usr/lib/modprobe.d", "kernel module loading", kMed},
    {Match::Under, "etc/binfmt.d", "binfmt_misc interpreter", kMed},
    {Match::Under, "usr/lib/binfmt.d", "binfmt_misc interpreter", kMed},
    {Match::Under, "etc/udev/rules.d", "udev rule", kMed},
    {Match::Under, "lib/udev/rules.d", "udev rule", kMed},
    {Match::Under, "usr/lib/udev/rules.d", "udev rule", kMed},
    {Match::Exact, "etc/sysctl.conf", "kernel parameters", kMed},
    {Match::Under, "etc/sysctl.d", "kernel parameters", kMed},
    {Match::Under, "usr/lib/sysctl.d", "kernel parameters", kMed},
    {Match::Under, "lib/systemd/system-generators", "systemd generator", kMed},
    {Match::Under, "usr/lib/systemd/system-generators", "systemd generator", kMed},
    {Match::Under, "etc/systemd/system-generators", "systemd generator", kMed},
    {Match::Under, "usr/lib/systemd/user-generators", "systemd generator", kMed},
    // Services and scheduled jobs: normal for daemons, still worth seeing.
    {Match::Under, "etc/systemd/system", "systemd unit", kLow},
    {Match::Under, "etc/systemd/user", "systemd unit", kLow},
    {Match::Under, "lib/systemd/system", "systemd unit", kLow},
    {Match::Under, "lib/systemd/user", "systemd unit", kLow},
    {Match::Under, "usr/lib/systemd/system", "systemd unit", kLow},
    {Match::Under, "usr/lib/systemd/user", "systemd unit", kLow},
    {Match::Under, "usr/lib/systemd/system-preset", "systemd preset", kLow},
    {Match::Under, "lib/systemd/system-preset", "systemd preset", kLow},
    {Match::Under, "etc/init.d", "SysV init script", kLow},
    {Match::Exact, "etc/crontab", "cron job", kLow},
    {Match::Exact, "etc/anacrontab", "cron job", kLow},
    {Match::Under, "var/spool/cron", "cron job", kLow},
    {Match::Under, "etc/tmpfiles.d", "systemd-tmpfiles rule", kLow},
    {Match::Under, "usr/lib/tmpfiles.d", "systemd-tmpfiles rule", kLow},
    {Match::Under, "etc/logrotate.d", "logrotate script", kLow},
    {Match::Under, "usr/share/dbus-1/system-services", "D-Bus system service", kLow},
    {Match::Under, "etc/xdg/autostart", "desktop autostart", kLow},
    {Match::Under, "etc/NetworkManager/dispatcher.d", "network event hook", kLow},
}};

// Mechanisms every daemon and desktop program uses; the others change how the
// system boots, installs software, handles devices or starts a session.
constexpr std::array<std::string_view, 8> kOrdinaryMechanisms = {
    "systemd unit", "D-Bus service", "desktop autostart",  "cron job",
    "init script",  "logrotate script", "power event hook", "network event hook"};

bool matches_rule(std::string_view path, const PersistenceRule& r) {
  if (r.match == Match::Exact) {
    return path == r.path;
  }
  return path.size() > r.path.size() && path.starts_with(r.path) && path[r.path.size()] == '/';
}

// --- Finding matching ----------------------------------------------------------------------

struct Indexed {
  std::size_t index;
  Severity severity;
};

std::map<FindingKey, std::vector<Indexed>> group_findings(const std::vector<Finding>& findings,
                                                          std::string_view artifact_name) {
  std::map<FindingKey, std::vector<Indexed>> groups;
  for (std::size_t i = 0; i < findings.size(); ++i) {
    groups[finding_key(findings[i], artifact_name)].push_back(Indexed{i, findings[i].severity});
  }
  // Most severe first, then original order: pairs the most severe findings
  // of both sides with each other.
  for (auto& [key, list] : groups) {
    std::stable_sort(list.begin(), list.end(), [](const Indexed& a, const Indexed& b) {
      return a.severity > b.severity;
    });
  }
  return groups;
}

// --- Diff findings ---------------------------------------------------------------------------

Finding diff_finding(std::string_view rule, Severity severity, Confidence confidence,
                     std::string path, std::string evidence, const Sha256Digest& digest,
                     std::string_view rationale, std::string_view remediation) {
  Finding f;
  f.rule_id = std::string(rule);
  f.category = Category::Diff;
  f.severity = severity;
  f.confidence = confidence;
  f.score_weight = 1.0;
  f.artifact_path = std::move(path);
  f.artifact_path.resize(std::min(f.artifact_path.size(), kMaxArtifactPathLength));
  f.evidence = clip(std::move(evidence));
  f.rationale = std::string(rationale);
  f.remediation = std::string(remediation);
  f.artifact_sha256 = digest;
  return f;
}

Severity raise(Severity s) noexcept {
  return s == Severity::Critical ? s : static_cast<Severity>(static_cast<std::uint8_t>(s) + 1U);
}

// Where package-level diff findings point: the candidate's control file or
// .PKGINFO, else the package file itself.
std::string metadata_path(const PackageManifest& m) {
  for (const std::uint32_t index : m.metadata_files) {
    const ManifestEntry& e = m.entries[index];
    const std::string p = install_path(e);
    if ((e.stream == EntryStream::DebControl && p == "control") ||
        (e.stream == EntryStream::ArchPackage && p == ".PKGINFO")) {
      return ingestion::display_path(e);
    }
  }
  return m.artifact_name;
}

std::string_view value_or(const std::optional<std::string>& v, std::string_view fallback) {
  return v.has_value() ? std::string_view(*v) : fallback;
}

// --- The comparison --------------------------------------------------------------------------

class Comparer {
 public:
  Comparer(const PackageSnapshot& baseline, const PackageSnapshot& candidate)
      : b_(baseline), c_(candidate), budget_(kMaxDiffFindingsPerRule) {}

  DiffResult run() {
    out_.identical = b_.manifest.artifact_sha256 == c_.manifest.artifact_sha256;
    index_entries();
    classify_findings();
    compare_entries();
    compare_scripts();
    compare_elfs();
    compare_metadata();  // after the entries: a same-version rebuild is judged by them
    out_.diff_findings_omitted = budget_.omitted();
    for (Finding& f : budget_.take()) {
      diff_findings_.push_back(rules::DeltaFinding{std::move(f), rules::FindingDelta{}});
    }
    // Candidate findings, diff findings, resolved findings.
    std::vector<rules::DeltaFinding> all;
    all.reserve(candidate_findings_.size() + diff_findings_.size() + resolved_.size());
    for (auto* list : {&candidate_findings_, &diff_findings_, &resolved_}) {
      for (rules::DeltaFinding& d : *list) {
        all.push_back(std::move(d));
      }
    }
    out_.findings = std::move(all);
    return std::move(out_);
  }

 private:
  void index_entries() {
    for (std::size_t i = 0; i < b_.manifest.entries.size(); ++i) {
      b_entries_[key_of(b_.manifest.entries[i])] = i;  // the last duplicate wins, as on extraction
    }
    for (std::size_t i = 0; i < c_.manifest.entries.size(); ++i) {
      c_entries_[key_of(c_.manifest.entries[i])] = i;
    }
  }

  // --- finding delta ---
  void classify_findings() {
    const auto b_groups = group_findings(b_.findings, b_.manifest.artifact_name);
    const auto c_groups = group_findings(c_.findings, c_.manifest.artifact_name);
    std::vector<std::optional<rules::FindingDelta>> c_delta(c_.findings.size());
    std::vector<bool> b_matched(b_.findings.size(), false);
    for (const auto& [key, c_list] : c_groups) {
      const auto it = b_groups.find(key);
      const std::size_t paired = it == b_groups.end() ? 0 : std::min(c_list.size(), it->second.size());
      for (std::size_t k = 0; k < c_list.size(); ++k) {
        rules::FindingDelta d;
        if (k < paired) {
          const Finding& base = b_.findings[it->second[k].index];
          b_matched[it->second[k].index] = true;
          d.kind = c_list[k].severity > base.severity ? rules::DeltaKind::Escalated
                                                      : rules::DeltaKind::Unchanged;
          d.baseline_severity = base.severity;
          d.baseline_sha256 = base.artifact_sha256;
          d.baseline_location = base.location;
        } else {
          d.kind = rules::DeltaKind::Added;
        }
        c_delta[c_list[k].index] = d;
      }
    }
    for (std::size_t i = 0; i < c_.findings.size(); ++i) {
      candidate_findings_.push_back(
          rules::DeltaFinding{c_.findings[i], c_delta[i].value_or(rules::FindingDelta{})});
    }
    for (std::size_t i = 0; i < b_.findings.size(); ++i) {
      if (!b_matched[i]) {
        rules::FindingDelta d;
        d.kind = rules::DeltaKind::Resolved;
        resolved_.push_back(rules::DeltaFinding{b_.findings[i], d});
      }
    }
  }

  // --- metadata ---
  void compare_metadata() {
    const ingestion::PackageMetadata& bm = b_.manifest.metadata;
    const ingestion::PackageMetadata& cm = c_.manifest.metadata;
    MetadataDelta& md = out_.metadata;
    md.baseline_name = bm.name;
    md.candidate_name = cm.name;
    md.baseline_version = bm.version;
    md.candidate_version = cm.version;
    md.baseline_architecture = bm.architecture;
    md.candidate_architecture = cm.architecture;
    md.order = version_order(c_.manifest.format, bm.version, cm.version);
    md.relations_truncated = bm.relations_truncated || cm.relations_truncated;
    for (std::uint8_t f = 0; f <= ingestion::kRelationFieldMax; ++f) {
      const auto field = static_cast<ingestion::RelationField>(f);
      std::set<std::string> before;
      std::set<std::string> after;
      for (const ingestion::PackageRelation& r : bm.relations) {
        if (r.field == field) {
          before.insert(r.text);
        }
      }
      for (const ingestion::PackageRelation& r : cm.relations) {
        if (r.field == field) {
          after.insert(r.text);
        }
      }
      RelationDelta d;
      d.field = field;
      std::set_difference(after.begin(), after.end(), before.begin(), before.end(),
                          std::back_inserter(d.added));
      std::set_difference(before.begin(), before.end(), after.begin(), after.end(),
                          std::back_inserter(d.removed));
      if (!d.added.empty() || !d.removed.empty()) {
        md.relations.push_back(std::move(d));
      }
    }

    const std::string where = metadata_path(c_.manifest);
    const Sha256Digest& artifact = c_.manifest.artifact_sha256;
    std::vector<std::string> identity;
    if (bm.name.has_value() && cm.name.has_value() && *bm.name != *cm.name) {
      identity.push_back("package name '" + *bm.name + "' -> '" + *cm.name + "'");
    }
    if (bm.architecture.has_value() && cm.architecture.has_value() &&
        *bm.architecture != *cm.architecture) {
      identity.push_back("architecture '" + *bm.architecture + "' -> '" + *cm.architecture + "'");
    }
    if (!identity.empty()) {
      std::string evidence = "the packages describe different software: ";
      for (std::size_t i = 0; i < identity.size(); ++i) {
        evidence += (i == 0 ? "" : ", ") + identity[i];
      }
      budget_.add(diff_finding(kRuleDiffIdentity, Severity::Medium, Confidence::High, where,
                               std::move(evidence), artifact, kIdentityRationale,
                               kIdentityRemediation));
    }
    if (out_.identical) {
      return;
    }
    if (md.order == VersionOrder::Older) {
      budget_.add(diff_finding(
          kRuleDiffVersion, Severity::Medium, Confidence::High, where,
          "downgrade: version " + std::string(value_or(bm.version, "?")) + " -> " +
              std::string(value_or(cm.version, "?")) + " (baseline sha256 " +
              b_.manifest.artifact_sha256.to_hex() + ")",
          artifact, kVersionRationale, kVersionRemediation));
    } else if (md.order == VersionOrder::Same) {
      // Identical members and relations: only the archive bytes differ
      // (compression, member order, timestamps), i.e. a repackaging.
      const EntryCounts& e = out_.surface.entries;
      const bool same_members = e.added == 0 && e.removed == 0 && e.modified == 0 &&
                                md.relations.empty() && bm == cm;
      budget_.add(diff_finding(
          kRuleDiffVersion, same_members ? Severity::Low : Severity::Medium, Confidence::Medium,
          where,
          "same version " + std::string(value_or(cm.version, "?")) +
              (same_members ? " repackaged: identical members and metadata, different archive "
                              "bytes (compression or archive metadata)"
                            : " with different content") +
              "; baseline sha256 " + b_.manifest.artifact_sha256.to_hex(),
          artifact, kVersionRationale, kVersionRemediation));
    }
  }

  // --- entries: counts, privileges, world-writable, persistence ---
  void compare_entries() {
    EntryCounts& counts = out_.surface.entries;
    counts.baseline = b_entries_.size();
    counts.candidate = c_entries_.size();
    for (const auto& [key, b_index] : b_entries_) {
      if (c_entries_.find(key) == c_entries_.end()) {
        ++counts.removed;
      }
    }
    for (const auto& [key, c_index] : c_entries_) {
      const ManifestEntry& c = c_.manifest.entries[c_index];
      const auto it = b_entries_.find(key);
      const ManifestEntry* b = it == b_entries_.end() ? nullptr : &b_.manifest.entries[it->second];
      if (b == nullptr) {
        ++counts.added;
      } else if (!same_entry(*b, c)) {
        ++counts.modified;
      }
      if (!analyzers::is_installed_payload(c)) {
        continue;
      }
      check_privilege(b, c);
      check_world_writable(b, c);
      check_persistence(b, c);
    }
  }

  static bool same_entry(const ManifestEntry& a, const ManifestEntry& b) {
    return a.type == b.type && a.mode == b.mode && a.uid == b.uid && a.gid == b.gid &&
           a.size == b.size && a.sha256 == b.sha256 && a.link_target == b.link_target &&
           a.device_major == b.device_major && a.device_minor == b.device_minor &&
           a.capability == b.capability;
  }

  void check_privilege(const ManifestEntry* b, const ManifestEntry& c) {
    const auto now = analyzers::entry_privilege(c);
    if (!now.has_value()) {
      return;
    }
    std::optional<std::string> before;
    if (b != nullptr) {
      before = analyzers::entry_privilege(*b);
    }
    if (before == now) {
      return;
    }
    PrivilegeChange p;
    p.path = ingestion::display_path(c);
    p.new_entry = b == nullptr;
    if (b != nullptr) {
      p.baseline_mode = b->mode;
    }
    p.candidate_mode = c.mode;
    p.uid = c.uid;
    p.gid = c.gid;
    p.privilege = *now;
    p.baseline_privilege = before;
    out_.surface.privileged.add(std::move(p));
  }

  void check_world_writable(const ManifestEntry* b, const ManifestEntry& c) {
    const auto writable = [](const ManifestEntry& e) {
      return e.type != EntryType::Symlink && (e.mode & 02U) != 0;
    };
    if (!writable(c) || (b != nullptr && writable(*b))) {
      return;
    }
    WritableChange w;
    w.path = ingestion::display_path(c);
    w.type = c.type;
    w.new_entry = b == nullptr;
    if (b != nullptr) {
      w.baseline_mode = b->mode;
    }
    w.candidate_mode = c.mode;
    out_.surface.world_writable.add(std::move(w));
  }

  void check_persistence(const ManifestEntry* b, const ManifestEntry& c) {
    if (c.type != EntryType::Regular && c.type != EntryType::Symlink &&
        c.type != EntryType::Hardlink) {
      return;
    }
    const std::string path = install_path(c);
    const auto mechanism = persistence_mechanism(path);
    if (!mechanism.has_value()) {
      return;
    }
    const bool added = b == nullptr || b->type == EntryType::Directory;
    if (!added && same_entry(*b, c)) {
      return;
    }
    PersistenceChange p;
    p.path = ingestion::display_path(c);
    p.mechanism = std::string(mechanism->label);
    p.change = added ? ChangeKind::Added : ChangeKind::Modified;
    p.type = c.type;
    p.candidate_sha256 = c.sha256;
    p.link_target = c.link_target.substr(0, 1024);
    if (added) {
      std::string evidence = std::string(mechanism->label) + ": " + p.path +
                             " is new in the candidate package (" +
                             std::string(ingestion::to_string(c.type)) + ", mode " +
                             octal_mode(c.mode);
      if (!c.link_target.empty()) {
        evidence += ", -> " + c.link_target.substr(0, 512);
      }
      evidence += ")";
      budget_.add(diff_finding(
          kRuleDiffPersistence, mechanism->severity, Confidence::Medium, p.path,
          std::move(evidence),
          c.type == EntryType::Regular && c.sha256.has_value() ? *c.sha256
                                                               : c_.manifest.artifact_sha256,
          kPersistRationale, kPersistRemediation));
    } else if (runs_something_else(path, *b, c)) {
      std::string evidence = p.mechanism + ": " + p.path + " changed";
      if (b->type != c.type) {
        evidence += " from " + std::string(ingestion::to_string(b->type)) + " to " +
                    std::string(ingestion::to_string(c.type));
      } else if (c.type == EntryType::Regular) {
        evidence += " its content";
      }
      if (!c.link_target.empty()) {
        evidence += ", -> " + c.link_target.substr(0, 512);
      }
      if (!b->link_target.empty()) {
        evidence += ", was -> " + b->link_target.substr(0, 512);
      } else if (b->sha256.has_value()) {
        evidence += "; baseline sha256 " + b->sha256->to_hex();
      }
      budget_.add(diff_finding(kRuleDiffPersistence, Severity::Low, Confidence::High, p.path,
                               std::move(evidence),
                               c.type == EntryType::Regular && c.sha256.has_value()
                                   ? *c.sha256
                                   : c_.manifest.artifact_sha256,
                               kChangedRationale, kChangedRemediation));
    }
    out_.surface.persistence.add(std::move(p));
  }

  // True when a file the system runs by itself has other content or leads
  // elsewhere. Programs change with every rebuild and are compared as ELF
  // objects; a script that became a program is a change like any other.
  static bool runs_something_else(std::string_view path, const ManifestEntry& b,
                                  const ManifestEntry& c) {
    const auto kind = analyzers::autorun::classify(path);
    // Kernel parameters rarely name a program; what they run is analysed.
    if (!kind.has_value() || kind->format == analyzers::autorun::Format::SysctlConfig ||
        (b.content == ingestion::ContentKind::Elf && c.content == ingestion::ContentKind::Elf)) {
      return false;
    }
    return b.type != c.type || b.sha256 != c.sha256 || b.link_target != c.link_target;
  }

  // --- install-time scripts ---
  void compare_scripts() {
    const auto collect = [](const PackageSnapshot& s) {
      std::map<EntryKey, std::pair<std::size_t, analyzers::ScriptAnalyzer>> m;
      for (std::size_t i = 0; i < s.manifest.script_entries.size(); ++i) {
        const std::uint32_t index = s.manifest.script_entries[i];
        m[key_of(s.manifest.entries[index])] = {index, s.script_coverage[i].analyzer};
      }
      return m;
    };
    const auto before = collect(b_);
    const auto after = collect(c_);
    for (const auto& [key, value] : after) {
      const ManifestEntry& c = c_.manifest.entries[value.first];
      const auto it = before.find(key);
      ScriptChange sc;
      sc.path = ingestion::display_path(c);
      sc.candidate_sha256 = c.sha256;
      sc.candidate_analyzer = value.second;
      if (it == before.end()) {
        sc.change = ChangeKind::Added;
        budget_.add(diff_finding(
            kRuleDiffScript, Severity::Low, Confidence::High, sc.path,
            "install-time script added: " + sc.path + " (" +
                std::string(analyzers::to_string(value.second)) + ", sha256 " +
                (c.sha256.has_value() ? c.sha256->to_hex() : std::string("none")) + ")",
            c.sha256.value_or(c_.manifest.artifact_sha256), kScriptRationale,
            kScriptRemediation));
        out_.surface.scripts.add(std::move(sc));
        continue;
      }
      const ManifestEntry& b = b_.manifest.entries[it->second.first];
      sc.baseline_sha256 = b.sha256;
      sc.baseline_analyzer = it->second.second;
      if (b.sha256 == c.sha256 && it->second.second == value.second) {
        continue;
      }
      sc.change = ChangeKind::Modified;
      if (it->second.second != value.second) {
        budget_.add(diff_finding(
            kRuleDiffScript, Severity::Low, Confidence::High, sc.path,
            "install-time script interpreter changed: " + sc.path + " was analysed as " +
                std::string(analyzers::to_string(it->second.second)) + ", is now " +
                std::string(analyzers::to_string(value.second)) + " (baseline sha256 " +
                (b.sha256.has_value() ? b.sha256->to_hex() : std::string("none")) + ")",
            c.sha256.value_or(c_.manifest.artifact_sha256), kScriptRationale,
            kScriptRemediation));
      }
      out_.surface.scripts.add(std::move(sc));
    }
    for (const auto& [key, value] : before) {
      if (after.find(key) != after.end()) {
        continue;
      }
      const ManifestEntry& b = b_.manifest.entries[value.first];
      ScriptChange sc;
      sc.path = ingestion::display_path(b);
      sc.change = ChangeKind::Removed;
      sc.baseline_sha256 = b.sha256;
      sc.baseline_analyzer = value.second;
      out_.surface.scripts.add(std::move(sc));
    }
  }

  // --- ELF objects and hardening regressions ---
  void compare_elfs() {
    const auto collect = [](const PackageSnapshot& s) {
      std::map<EntryKey, const ElfSummaryRecord*> m;
      for (const ElfSummaryRecord& r : s.elf_summaries) {
        m[key_of(s.manifest.entries[r.entry_index])] = &r;
      }
      return m;
    };
    const auto before = collect(b_);
    const auto after = collect(c_);
    for (const auto& [key, rc] : after) {
      const ManifestEntry& c = c_.manifest.entries[rc->entry_index];
      const auto it = before.find(key);
      ElfChange ch;
      ch.path = ingestion::display_path(c);
      ch.kind = rc->kind;
      ch.weaknesses = rc->weaknesses;
      ch.candidate_sha256 = c.sha256;
      if (it == before.end()) {
        ch.change = ChangeKind::Added;
        out_.surface.elf_objects.add(std::move(ch));
        continue;
      }
      const ElfSummaryRecord& rb = *it->second;
      const ManifestEntry& b = b_.manifest.entries[rb.entry_index];
      if (b.sha256 != c.sha256) {
        ch.change = ChangeKind::Modified;
        ch.baseline_sha256 = b.sha256;
        out_.surface.elf_objects.add(std::move(ch));
      }
      check_regression(rb, b, *rc, c);
    }
    for (const auto& [key, rb] : before) {
      if (after.find(key) != after.end()) {
        continue;
      }
      const ManifestEntry& b = b_.manifest.entries[rb->entry_index];
      ElfChange ch;
      ch.path = ingestion::display_path(b);
      ch.change = ChangeKind::Removed;
      ch.kind = rb->kind;
      ch.weaknesses = rb->weaknesses;
      ch.baseline_sha256 = b.sha256;
      out_.surface.elf_objects.add(std::move(ch));
    }
  }

  void check_regression(const ElfSummaryRecord& rb, const ManifestEntry& b,
                        const ElfSummaryRecord& rc, const ManifestEntry& c) {
    std::vector<std::string> lost;
    Severity severity = Severity::Info;
    bool high_confidence = false;
    const auto note = [&](std::string what, Severity s, bool confident) {
      lost.push_back(std::move(what));
      severity = std::max(severity, s);
      high_confidence = high_confidence || confident;
    };
    if (rb.userland && rc.userland) {
      const std::uint32_t newly = rc.weaknesses & ~rb.weaknesses;
      const bool had_exec_memory = (rb.weaknesses & analyzers::kElfExecutableMemoryWeaknesses) != 0;
      if (!had_exec_memory && (newly & analyzers::kElfExecutableMemoryWeaknesses) != 0) {
        std::vector<std::string> how;
        if ((newly & bit(ElfWeakness::ExecutableStack)) != 0) {
          how.emplace_back("PT_GNU_STACK requests an executable stack");
        }
        if ((newly & bit(ElfWeakness::WritableExecutable)) != 0) {
          how.emplace_back("a writable+executable PT_LOAD segment");
        }
        if ((newly & bit(ElfWeakness::NoGnuStack)) != 0) {
          how.emplace_back("no PT_GNU_STACK header, so the stack defaults to executable");
        }
        std::string text = "NX (";
        for (std::size_t i = 0; i < how.size(); ++i) {
          text += (i == 0 ? "" : "; ") + how[i];
        }
        text += ")";
        const bool explicit_hit =
            (newly & (bit(ElfWeakness::ExecutableStack) | bit(ElfWeakness::WritableExecutable))) !=
            0;
        note(std::move(text), Severity::High, explicit_hit);
      }
      if ((newly & bit(ElfWeakness::NoPie)) != 0) {
        note("PIE (now a fixed-address ET_EXEC executable)", Severity::High, true);
      }
      if ((newly & bit(ElfWeakness::DangerousSearchPath)) != 0) {
        note("a safe library search path (DT_RPATH/DT_RUNPATH or PT_INTERP is now dangerous)",
             Severity::High, true);
      }
      if ((newly & bit(ElfWeakness::NoRelro)) != 0) {
        note("RELRO (no PT_GNU_RELRO)", Severity::Medium, true);
      }
      // BIND_NOW is only recorded for privileged executables: compare it only
      // when the baseline was privileged too.
      if ((newly & bit(ElfWeakness::NoBindNow)) != 0 &&
          analyzers::entry_privilege(b).has_value()) {
        note("BIND_NOW (only partial RELRO)", Severity::Medium, true);
      }
    } else if (rb.userland && !rc.userland &&
               (rc.kind == ElfObjectKind::StaticImage || rc.kind == ElfObjectKind::Other)) {
      note("its Linux userland classification: the hardening rules no longer apply (was a " +
               std::string(analyzers::to_string(rb.kind)) + ", now a " +
               std::string(analyzers::to_string(rc.kind)) + ")",
           Severity::Medium, false);
    }
    if (lost.empty()) {
      return;
    }
    const auto privilege = analyzers::entry_privilege(c);
    if (privilege.has_value()) {
      severity = raise(severity);
    }
    ElfRegression r;
    r.path = ingestion::display_path(c);
    r.lost = lost;
    r.baseline_kind = rb.kind;
    r.candidate_kind = rc.kind;
    r.baseline_sha256 = *b.sha256;
    r.candidate_sha256 = *c.sha256;
    r.privileged = privilege.has_value();
    r.severity = severity;
    std::string evidence = r.path + " lost ";
    for (std::size_t i = 0; i < lost.size(); ++i) {
      evidence += (i == 0 ? "" : ", ") + lost[i];
    }
    if (privilege.has_value()) {
      evidence += "; the member is privileged (" + *privilege + ")";
    }
    evidence += "; baseline: " + std::string(analyzers::to_string(rb.kind)) + ", sha256 " +
                b.sha256->to_hex() + "; candidate: " + std::string(analyzers::to_string(rc.kind));
    budget_.add(diff_finding(kRuleDiffElfRegression, severity,
                             high_confidence ? Confidence::High : Confidence::Medium, r.path,
                             std::move(evidence), *c.sha256, kElfRationale, kElfRemediation));
    out_.surface.elf_regressions.add(std::move(r));
  }

  const PackageSnapshot& b_;
  const PackageSnapshot& c_;
  analyzers::FindingBudget budget_;
  std::map<EntryKey, std::size_t> b_entries_;
  std::map<EntryKey, std::size_t> c_entries_;
  std::vector<rules::DeltaFinding> candidate_findings_;
  std::vector<rules::DeltaFinding> diff_findings_;
  std::vector<rules::DeltaFinding> resolved_;
  DiffResult out_;
};

}  // namespace

std::string_view to_string(ChangeKind kind) noexcept {
  switch (kind) {
    case ChangeKind::Added:
      return "added";
    case ChangeKind::Removed:
      return "removed";
    case ChangeKind::Modified:
      return "modified";
  }
  return "modified";
}

std::string_view to_string(VersionOrder order) noexcept {
  switch (order) {
    case VersionOrder::Newer:
      return "newer";
    case VersionOrder::Same:
      return "same";
    case VersionOrder::Older:
      return "older";
    case VersionOrder::Unknown:
      return "unknown";
  }
  return "unknown";
}

FindingKey finding_key(const Finding& finding, std::string_view artifact_name) {
  FindingKey key;
  key.rule_id = finding.rule_id;
  key.path = !artifact_name.empty() && finding.artifact_path == artifact_name
                 ? std::string(kPackagePlaceholder)
                 : finding.artifact_path;
  std::string evidence = strip_omitted_note(finding.evidence, finding.rule_id);
  if (!artifact_name.empty()) {
    evidence = replace_all(std::move(evidence), artifact_name, kPackagePlaceholder);
  }
  switch (finding.category) {
    case Category::Script:
      evidence = mask_number_after(mask_number_after(evidence, "line"), "column");
      break;
    case Category::Elf:
      // The ELF analyzer reports at most one finding per rule and object,
      // so (rule, member path) identifies the weakness class of a binary.
      // Its evidence is analyzer output about structure (offsets, sizes,
      // which header) plus the member's privilege, which decides the
      // severity: a privilege change must show as an escalation, not as a
      // new finding.
      evidence.clear();
      break;
    case Category::Filesystem:
      // Which file leads to a script says nothing about what the script does.
      if (const std::size_t at = evidence.rfind(analyzers::autorun::kOriginMark);
          at != std::string::npos && evidence.ends_with(']')) {
        evidence.resize(at);
      }
      evidence = mask_byte_counts(
          mask_number_after(mask_number_after(evidence, "line"), "column"));
      break;
    case Category::Container:
    case Category::SupplyChain:
    case Category::Diff:
      break;
  }
  key.evidence = std::move(evidence);
  return key;
}

std::optional<PersistenceMechanism> persistence_mechanism(std::string_view path) {
  while (path.starts_with('/')) {
    path.remove_prefix(1);
  }
  for (const PersistenceRule& r : kPersistenceRules) {
    if (matches_rule(path, r)) {
      return PersistenceMechanism{r.label, r.severity};
    }
  }
  // PAM modules in multiarch directories (lib/x86_64-linux-gnu/security/).
  for (const std::string_view root : {std::string_view("lib/"), std::string_view("usr/lib/")}) {
    if (path.starts_with(root)) {
      const std::string_view rest = path.substr(root.size());
      const std::size_t slash = rest.find('/');
      if (slash != std::string_view::npos && rest.substr(0, slash).find("-linux-") !=
                                                 std::string_view::npos &&
          rest.substr(slash).starts_with("/security/") && rest.size() > slash + 10) {
        return PersistenceMechanism{"PAM module", Severity::Low};
      }
    }
  }
  // SSH keys in any home directory.
  if (path.ends_with("/.ssh/authorized_keys") || path.ends_with("/.ssh/authorized_keys2")) {
    return PersistenceMechanism{"SSH authorized key", Severity::Medium};
  }
  // SysV runlevel links.
  if (path.size() > 9 && path.starts_with("etc/rc") && path[7] == '.' && path[8] == 'd' &&
      path[9] == '/' && (path[6] == 'S' || (path[6] >= '0' && path[6] <= '6'))) {
    return PersistenceMechanism{"SysV init script", Severity::Low};
  }
  // cron.hourly/daily/weekly/monthly/yearly and cron.d.
  if (path.starts_with("etc/cron.")) {
    const std::size_t slash = path.find('/', 9);
    if (slash != std::string_view::npos && slash + 1 < path.size()) {
      return PersistenceMechanism{"cron job", Severity::Low};
    }
  }
  if (const auto found = analyzers::autorun::classify(path); found.has_value()) {
    const bool ordinary = std::find(kOrdinaryMechanisms.begin(), kOrdinaryMechanisms.end(),
                                    found->label) != kOrdinaryMechanisms.end();
    return PersistenceMechanism{found->label, ordinary ? Severity::Low : Severity::Medium};
  }
  return std::nullopt;
}

VersionOrder version_order(PackageFormat format, const std::optional<std::string>& baseline,
                           const std::optional<std::string>& candidate) {
  if (!baseline.has_value() || !candidate.has_value()) {
    return VersionOrder::Unknown;
  }
  if (*baseline == *candidate) {
    return VersionOrder::Same;
  }
  std::optional<int> rc;
  if (format == PackageFormat::Deb) {
    rc = compare_debian_versions(*candidate, *baseline);
  } else if (format == PackageFormat::Arch) {
    rc = compare_arch_versions(*candidate, *baseline);
  }
  if (!rc.has_value()) {
    return VersionOrder::Unknown;
  }
  return *rc > 0 ? VersionOrder::Newer : (*rc < 0 ? VersionOrder::Older : VersionOrder::Same);
}

Result<void> validate_snapshot(const PackageSnapshot& s, const Sha256Digest& expected_artifact,
                               std::uint64_t max_extracted_bytes) {
  const auto bad = [](std::string what) {
    return fail(ErrorCode::InternalProtocol, "diff snapshot: " + std::move(what));
  };
  if (auto r = ingestion::validate_manifest(s.manifest, max_extracted_bytes); !r) {
    return r;
  }
  if (s.manifest.format != PackageFormat::Deb && s.manifest.format != PackageFormat::Arch) {
    return bad("only binary packages can be compared");
  }
  if (s.manifest.artifact_sha256 != expected_artifact) {
    return bad("the manifest describes a different artifact");
  }
  if (s.findings.size() > kMaxSnapshotFindings) {
    return bad("too many findings");
  }
  for (const Finding& f : s.findings) {
    if (auto r = validate_finding(f); !r) {
      return r;
    }
    if (f.category == Category::Diff) {
      return bad("a package analysis reported a diff finding");
    }
  }
  if (s.script_coverage.size() != s.manifest.script_entries.size()) {
    return bad("coverage does not list every install-time script exactly once");
  }
  for (std::size_t i = 0; i < s.script_coverage.size(); ++i) {
    const analyzers::ScriptCoverage& c = s.script_coverage[i];
    if (c.entry_index != s.manifest.script_entries[i] ||
        c.status != analyzers::CoverageStatus::Analyzed ||
        static_cast<std::uint8_t>(c.analyzer) > static_cast<std::uint8_t>(analyzers::ScriptAnalyzer::Perl)) {
      return bad("an install-time script was not fully analysed");
    }
  }
  if (s.elf_summaries.size() != s.manifest.elf_candidates.size()) {
    return bad("ELF summaries do not list every ELF candidate exactly once");
  }
  for (std::size_t i = 0; i < s.elf_summaries.size(); ++i) {
    const ElfSummaryRecord& r = s.elf_summaries[i];
    if (r.entry_index != s.manifest.elf_candidates[i]) {
      return bad("ELF summaries out of order");
    }
    if (auto problem = analyzers::elf_summary_problem(r, s.manifest.entries[r.entry_index]);
        problem.has_value()) {
      return bad("inconsistent ELF summary: " + *problem);
    }
  }
  return ok();
}

DiffResult compare(const PackageSnapshot& baseline, const PackageSnapshot& candidate) {
  return Comparer(baseline, candidate).run();
}

}  // namespace packguard::diff
