// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// The package version diff engine behind `packguard diff <old> <new>`
// (Phase 4C).
//
// Trust model. The engine runs in the supervisor. It never reads an archive,
// script or ELF byte: its only inputs are the two PackageSnapshots that the
// sandboxed backend produced (Worker A manifest + Worker B findings, per-
// script coverage and per-ELF summaries), each validated at the IPC boundary
// and again by validate_snapshot(). Everything it derives is computed from
// those validated structures.
//
// Finding delta. Findings are matched by a stable key
//     (rule_id, logical path, normalised evidence)
// where the logical path is the member path (container findings on the
// package file itself use "<package>", because the file name carries the
// version) and the evidence is normalised by removing what changes between
// builds without changing the finding: source lines and columns (script
// and filesystem findings), "N more occurrences omitted" notes, the package
// file name, byte counts of uninspected files and the "[run by ...]" origin
// of a script the system runs (filesystem findings). ELF findings are
// keyed by (rule_id, member path) alone: the ELF analyzer reports at most
// one finding per rule and object, and its evidence (offsets, sizes, the
// member's privilege) changes with every build or with the privilege that
// decides the severity. Payload text (commands, URLs, paths, modes) is never
// normalised, so a changed download URL is a new finding. Keys are matched
// as multisets: each candidate finding pairs with at most one baseline
// finding (most severe first).
//   added      no baseline counterpart (and every DIFF-* finding)
//   escalated  paired, candidate more severe
//   unchanged  paired, candidate as severe or less (baseline severity kept)
//   resolved   baseline finding without a candidate counterpart
//
// Attack-surface delta (from the manifests, ELF summaries and coverage):
// install-time scripts added/removed/modified (SHA-256, analyzer), setuid/
// setgid/file-capability privileges gained, world-writable entries added,
// persistence locations added or modified (systemd, cron, init, linker
// preload, sudoers, PAM, SSH, polkit, package-manager hooks, shell startup,
// udev, kernel modules, ...), ELF objects added/removed/modified, ELF
// hardening regressions, and package metadata and relations.
//
// Diff rules (Category::Diff, bound to the candidate artifact or member
// digest; the baseline digest is quoted in the evidence):
//   DIFF-ELF-001      high/critical*  an ELF member lost NX (executable stack
//                                     or W+X segment appeared) or PIE, or its
//                                     library search path became dangerous;
//                     medium/high*    lost RELRO, lost BIND_NOW (privileged),
//                                     or is no longer a Linux userland object
//                                     the hardening rules can check
//   DIFF-PERSIST-001  medium          a new linker, sudo, PAM configuration,
//                                     SSH, polkit, package-manager hook,
//                                     repository, shell-startup, login, udev,
//                                     kernel-module, sysctl, binfmt, systemd-
//                                     generator, boot-loader, kernel,
//                                     initramfs, sleep or shutdown location;
//                     low             a new service, timer, cron, init,
//                                     tmpfiles, logrotate, D-Bus, autostart,
//                                     power- or network-hook location or PAM
//                                     module; or (1.0.4) another content or
//                                     link target of an existing file that the
//                                     system runs (autorun::classify)
//   DIFF-SCRIPT-001   low             an install-time script appeared, or its
//                                     interpreter changed (shell <-> perl)
//   DIFF-META-001     medium          package name or architecture changed
//   DIFF-META-002     medium          the candidate is not newer: a downgrade,
//                                     or the same version with other content
//   * the higher severity when the candidate member is privileged (setuid,
//     setgid or file capabilities).
//
// Budget. Diff findings have their own share: at most
// kMaxDiffFindingsPerRule per rule and kMaxDiffFindings in total (most
// severe kept, analyzers::FindingBudget). Every attack-surface list keeps at
// most kMaxSurfaceItems items and counts the rest.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <packguard/analyzers/coverage.hpp>
#include <packguard/analyzers/elf_summary.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/core/result.hpp>
#include <packguard/core/sha256.hpp>
#include <packguard/ingestion/manifest.hpp>
#include <packguard/rules/scorer.hpp>

namespace packguard::diff {

inline constexpr std::string_view kRuleDiffElfRegression = "DIFF-ELF-001";
inline constexpr std::string_view kRuleDiffPersistence = "DIFF-PERSIST-001";
inline constexpr std::string_view kRuleDiffScript = "DIFF-SCRIPT-001";
inline constexpr std::string_view kRuleDiffIdentity = "DIFF-META-001";
inline constexpr std::string_view kRuleDiffVersion = "DIFF-META-002";

inline constexpr std::size_t kDiffRuleCount = 5;
inline constexpr std::size_t kMaxDiffFindingsPerRule = 150;
// The diff engine's share of the finding budget (see ipc::kMaxWorkerFindings).
inline constexpr std::size_t kMaxDiffFindings = 768;
static_assert(kDiffRuleCount * kMaxDiffFindingsPerRule <= kMaxDiffFindings);

// Upper bound on the findings of one snapshot (the worker cap).
inline constexpr std::size_t kMaxSnapshotFindings = 8192;
// Items kept per attack-surface list.
inline constexpr std::size_t kMaxSurfaceItems = 1024;

// One package as the sandboxed backend analysed it.
struct PackageSnapshot {
  ingestion::PackageManifest manifest;
  std::vector<Finding> findings;  // worker findings (never Category::Diff)
  std::vector<analyzers::ScriptCoverage> script_coverage;  // one per script entry
  std::vector<analyzers::ElfSummaryRecord> elf_summaries;  // one per ELF candidate
};

struct SnapshotPair {
  PackageSnapshot baseline;   // <old>: the previously trusted package
  PackageSnapshot candidate;  // <new>: the package about to be installed
};

// Re-checks, in the supervisor, every invariant the engine relies on: a
// valid manifest of a binary package for `expected_artifact`, at most
// kMaxSnapshotFindings valid non-diff findings, one Analyzed coverage record
// per script entry and one consistent ELF summary per ELF candidate, in
// manifest order. InternalProtocol otherwise.
[[nodiscard]] Result<void> validate_snapshot(const PackageSnapshot& snapshot,
                                             const Sha256Digest& expected_artifact,
                                             std::uint64_t max_extracted_bytes);

enum class ChangeKind : std::uint8_t { Added = 0, Removed = 1, Modified = 2 };
[[nodiscard]] std::string_view to_string(ChangeKind kind) noexcept;

enum class VersionOrder : std::uint8_t {
  Newer = 0,    // the candidate is a newer version (an upgrade)
  Same = 1,     // identical version strings or equal by the format's ordering
  Older = 2,    // a downgrade
  Unknown = 3,  // a version is missing or not comparable
};
[[nodiscard]] std::string_view to_string(VersionOrder order) noexcept;

template <typename T>
struct BoundedList {
  std::vector<T> items;
  std::size_t omitted{0};  // items beyond kMaxSurfaceItems

  void add(T item) {
    if (items.size() < kMaxSurfaceItems) {
      items.push_back(std::move(item));
    } else {
      ++omitted;
    }
  }
  [[nodiscard]] std::size_t total() const noexcept { return items.size() + omitted; }
  [[nodiscard]] bool empty() const noexcept { return items.empty() && omitted == 0; }
};

struct ScriptChange {
  std::string path;  // display path ("control/postinst", ".INSTALL")
  ChangeKind change{ChangeKind::Added};
  std::optional<Sha256Digest> baseline_sha256;
  std::optional<Sha256Digest> candidate_sha256;
  std::optional<analyzers::ScriptAnalyzer> baseline_analyzer;
  std::optional<analyzers::ScriptAnalyzer> candidate_analyzer;
};

// setuid/setgid bits or file capabilities gained by an installed entry.
struct PrivilegeChange {
  std::string path;
  bool new_entry{false};
  std::optional<std::uint32_t> baseline_mode;
  std::uint32_t candidate_mode{0};
  std::uint32_t uid{0};
  std::uint32_t gid{0};
  std::string privilege;                          // "setuid root", "file capabilities ..."
  std::optional<std::string> baseline_privilege;  // what it had before, if anything
};

struct WritableChange {
  std::string path;
  ingestion::EntryType type{ingestion::EntryType::Regular};
  bool new_entry{false};
  std::optional<std::uint32_t> baseline_mode;
  std::uint32_t candidate_mode{0};
};

struct PersistenceChange {
  std::string path;
  std::string mechanism;  // "cron job", "systemd unit", ...
  ChangeKind change{ChangeKind::Added};
  ingestion::EntryType type{ingestion::EntryType::Regular};
  std::optional<Sha256Digest> candidate_sha256;  // regular files
  std::string link_target;                       // links
};

struct ElfRegression {
  std::string path;
  std::vector<std::string> lost;  // "NX (executable stack)", "PIE", "RELRO", ...
  analyzers::ElfObjectKind baseline_kind{analyzers::ElfObjectKind::Malformed};
  analyzers::ElfObjectKind candidate_kind{analyzers::ElfObjectKind::Malformed};
  Sha256Digest baseline_sha256;
  Sha256Digest candidate_sha256;
  bool privileged{false};
  Severity severity{Severity::Info};  // of the DIFF-ELF-001 finding
};

struct ElfChange {
  std::string path;
  ChangeKind change{ChangeKind::Added};
  analyzers::ElfObjectKind kind{analyzers::ElfObjectKind::Malformed};  // candidate's (baseline's when removed)
  std::uint32_t weaknesses{0};                                         // same side as `kind`
  std::optional<Sha256Digest> baseline_sha256;
  std::optional<Sha256Digest> candidate_sha256;
};

struct RelationDelta {
  ingestion::RelationField field{ingestion::RelationField::Depends};
  std::vector<std::string> added;    // sorted
  std::vector<std::string> removed;  // sorted
};

struct MetadataDelta {
  std::optional<std::string> baseline_name;
  std::optional<std::string> candidate_name;
  std::optional<std::string> baseline_version;
  std::optional<std::string> candidate_version;
  std::optional<std::string> baseline_architecture;
  std::optional<std::string> candidate_architecture;
  VersionOrder order{VersionOrder::Unknown};
  std::vector<RelationDelta> relations;  // only fields that changed, in field order
  bool relations_truncated{false};       // either side recorded only part of its relations
};

struct EntryCounts {
  std::size_t baseline{0};
  std::size_t candidate{0};
  std::size_t added{0};
  std::size_t removed{0};
  std::size_t modified{0};
};

struct AttackSurfaceDelta {
  EntryCounts entries;
  BoundedList<ScriptChange> scripts;
  BoundedList<PrivilegeChange> privileged;
  BoundedList<WritableChange> world_writable;
  BoundedList<PersistenceChange> persistence;
  BoundedList<ElfRegression> elf_regressions;
  BoundedList<ElfChange> elf_objects;
};

struct DiffResult {
  bool identical{false};  // both snapshots describe the same artifact digest
  // Candidate findings (added/escalated/unchanged), diff findings (added)
  // and resolved baseline findings, in that order.
  std::vector<rules::DeltaFinding> findings;
  std::size_t diff_findings_omitted{0};  // DIFF-* findings beyond the budget
  AttackSurfaceDelta surface;
  MetadataDelta metadata;
};

// Compares two validated snapshots of the same package format.
[[nodiscard]] DiffResult compare(const PackageSnapshot& baseline,
                                 const PackageSnapshot& candidate);

// --- Building blocks (exposed for tests) -------------------------------------------------

// The matching key of a finding of a package whose file is `artifact_name`.
struct FindingKey {
  std::string rule_id;
  std::string path;
  std::string evidence;

  friend auto operator<=>(const FindingKey&, const FindingKey&) = default;
};
[[nodiscard]] FindingKey finding_key(const Finding& finding, std::string_view artifact_name);

// Persistence class of an installed path (normalised, no leading '/').
struct PersistenceMechanism {
  std::string_view label;  // "cron job", "dynamic linker preload", ...
  Severity severity{Severity::Low};
};
[[nodiscard]] std::optional<PersistenceMechanism> persistence_mechanism(
    std::string_view install_path);

// Ordering of two version strings of `format` (Deb: dpkg, Arch: libalpm).
[[nodiscard]] VersionOrder version_order(ingestion::PackageFormat format,
                                         const std::optional<std::string>& baseline,
                                         const std::optional<std::string>& candidate);

}  // namespace packguard::diff
