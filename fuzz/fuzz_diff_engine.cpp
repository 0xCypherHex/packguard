// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// libFuzzer harness for the Phase 4C supervisor-side diff path. The first
// byte selects the target:
//
//   0  version ordering: dpkg and libalpm comparisons must be total,
//      reflexive and antisymmetric on arbitrary strings;
//   1  relation extraction: control / .PKGINFO text through Worker A's
//      parsers; every relation they record must pass validate_manifest();
//   2  the diff engine: two snapshots synthesised from the input (entries,
//      findings, ELF summaries, relations, versions) through
//      validate_snapshot(), compare(), assess_diff() and all three
//      reporters, checking the classification invariants, the diff budget,
//      digest binding and the JSON schema.
//
// Any violated invariant aborts (a crash for libFuzzer).

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/diff/diff_engine.hpp>
#include <packguard/diff/version_compare.hpp>
#include <packguard/ingestion/ingest.hpp>
#include <packguard/reporting/json_reporter.hpp>
#include <packguard/reporting/sarif_reporter.hpp>
#include <packguard/reporting/terminal_reporter.hpp>
#include <packguard/rules/scorer.hpp>

#include "json_schema_validator.hpp"

using namespace packguard;

namespace {

void require(bool condition) {
  if (!condition) {
    std::abort();
  }
}

class Input {
 public:
  Input(const std::uint8_t* data, std::size_t size) : data_(data), size_(size) {}
  [[nodiscard]] bool empty() const noexcept { return pos_ >= size_; }
  std::uint8_t byte() { return pos_ < size_ ? data_[pos_++] : 0; }
  std::string text(std::size_t max) {
    const std::size_t want = byte() % (max + 1);
    const std::size_t left = size_ - std::min(pos_, size_);
    const std::size_t n = std::min(want, left);
    std::string out(reinterpret_cast<const char*>(data_ + std::min(pos_, size_)), n);
    pos_ += n;
    return out;
  }
  std::string rest() {
    std::string out(reinterpret_cast<const char*>(data_ + std::min(pos_, size_)),
                    size_ - std::min(pos_, size_));
    pos_ = size_;
    return out;
  }

 private:
  const std::uint8_t* data_;
  std::size_t size_;
  std::size_t pos_{0};
};

int sign(int v) {
  return v < 0 ? -1 : (v > 0 ? 1 : 0);
}

void fuzz_versions(Input& in) {
  const std::string a = in.text(64);
  const std::string b = in.text(64);
  for (const auto cmp : {&diff::compare_debian_versions, &diff::compare_arch_versions}) {
    const auto ab = cmp(a, b);
    const auto ba = cmp(b, a);
    require(ab.has_value() == ba.has_value());
    if (ab.has_value()) {
      require(sign(*ab) == -sign(*ba));
    }
    if (const auto aa = cmp(a, a); aa.has_value()) {
      require(*aa == 0);
    }
  }
  require(sign(diff::dpkg_verrevcmp(a, b)) == -sign(diff::dpkg_verrevcmp(b, a)));
  require(sign(diff::alpm_rpmvercmp(a, b)) == -sign(diff::alpm_rpmvercmp(b, a)));
}

void fuzz_relations(Input& in) {
  const bool deb = (in.byte() & 1U) != 0;
  const std::string text = in.rest();
  auto md = deb ? ingestion::parse_deb_control(text) : ingestion::parse_pkginfo(text);
  if (!md) {
    return;
  }
  ingestion::PackageManifest m;
  m.format = deb ? ingestion::PackageFormat::Deb : ingestion::PackageFormat::Arch;
  m.artifact_name = deb ? "x.deb" : "x.pkg.tar.zst";
  if (deb) {
    using ingestion::ArMember;
    using ingestion::ArMemberRole;
    using ingestion::Compression;
    m.deb_format_version = "2.0";
    m.members = {ArMember{"debian-binary", 4, ArMemberRole::DebianBinary, Compression::None},
                 ArMember{"control.tar", 1, ArMemberRole::ControlTar, Compression::None},
                 ArMember{"data.tar", 1, ArMemberRole::DataTar, Compression::None}};
  }
  m.metadata = std::move(*md);
  require(ingestion::validate_manifest(m, rules::Limits{}.max_extracted_bytes).has_value());
}

// --- Snapshot synthesis ------------------------------------------------------------------

constexpr std::string_view kPaths[] = {
    "./usr/bin/hello", "./usr/bin/tool",          "./usr/lib/libx.so.1", "./etc/cron.d/job",
    "./etc/ld.so.preload", "./etc/profile.d/x.sh", "./var/lib/state/",    "./usr/share/doc/README",
    "./etc/sudoers.d/x", "./lib/systemd/system/x.service"};
constexpr std::string_view kRules[] = {"AST-NET-001", "ELF-HARD-001", "FS-PERM-001",
                                       "CONT-MAGIC-001", "SUP-META-001", "AST-OBF-002"};

// The supervisor never sees member bytes: only the digest and the content
// class (set below) matter here.
std::string elf_bytes(std::uint8_t variant) {
  return variant == 0 ? std::string("elf object a") : std::string("elf object b");
}

diff::PackageSnapshot synthesise(Input& in, const Sha256Digest& artifact, bool arch) {
  using namespace ingestion;
  diff::PackageSnapshot s;
  PackageManifest& m = s.manifest;
  m.format = arch ? PackageFormat::Arch : PackageFormat::Deb;
  m.artifact_name = arch ? "demo-1-1-x86_64.pkg.tar.zst" : "demo_1_amd64.deb";
  m.artifact_sha256 = artifact;
  if (!arch) {
    m.deb_format_version = "2.0";
    m.members = {ArMember{"debian-binary", 4, ArMemberRole::DebianBinary, Compression::None},
                 ArMember{"control.tar.xz", 1, ArMemberRole::ControlTar, Compression::Xz},
                 ArMember{"data.tar.xz", 1, ArMemberRole::DataTar, Compression::Xz}};
  }
  m.metadata.name = (in.byte() & 7U) == 0 ? "other" : "demo";
  m.metadata.version = in.text(16);
  m.metadata.architecture = "amd64";
  const std::size_t nrel = in.byte() % 6;
  for (std::size_t i = 0; i < nrel; ++i) {
    if (auto t = normalize_relation_text(in.text(24)); t.has_value()) {
      m.metadata.relations.push_back(
          PackageRelation{static_cast<RelationField>(in.byte() % (kRelationFieldMax + 1)), *t});
    }
  }
  const EntryStream payload = arch ? EntryStream::ArchPackage : EntryStream::DebData;
  if (in.byte() % 2 == 0) {
    ManifestEntry script;
    script.stream = arch ? EntryStream::ArchPackage : EntryStream::DebControl;
    script.path = arch ? ".INSTALL" : "./postinst";
    script.mode = 0755;
    const std::string body = "#!/bin/sh\n" + in.text(8);
    script.size = body.size();
    script.content = ContentKind::Script;
    script.sha256 = sha256_buffer(body).value();
    script.has_blob = true;
    m.entries.push_back(script);
    m.script_entries.push_back(0);
    analyzers::ScriptCoverage c;
    c.status = analyzers::CoverageStatus::Analyzed;
    c.analyzer = arch || (in.byte() & 1U) == 0 ? analyzers::ScriptAnalyzer::Shell
                                               : analyzers::ScriptAnalyzer::Perl;
    s.script_coverage.push_back(c);
  }
  const std::size_t n = in.byte() % 12;
  std::set<std::string> used;
  for (std::size_t i = 0; i < n && !in.empty(); ++i) {
    const std::uint8_t sel = in.byte();
    const std::string_view path = kPaths[sel % std::size(kPaths)];
    if (!used.insert(std::string(path)).second) {
      continue;
    }
    ManifestEntry e;
    e.stream = payload;
    e.path = arch ? std::string(path.substr(2)) : std::string(path);
    if (path.ends_with('/')) {
      e.type = EntryType::Directory;
      e.mode = (in.byte() & 1U) != 0 ? 0777 : 0755;
    } else if ((sel & 0x80U) != 0) {
      e.type = EntryType::Symlink;
      e.mode = 0777;
      e.link_target = "target";
    } else {
      e.type = EntryType::Regular;
      static constexpr std::uint32_t kModes[] = {0644, 0755, 04755, 02755, 0666};
      e.mode = kModes[in.byte() % std::size(kModes)];
      const bool elf = path.starts_with("./usr/bin") || path.starts_with("./usr/lib");
      const std::string body = elf ? elf_bytes(static_cast<std::uint8_t>(in.byte() & 1U)) : in.text(8);
      e.size = body.size();
      e.content = elf ? ContentKind::Elf : (body.empty() ? ContentKind::Empty : ContentKind::Data);
      e.sha256 = sha256_buffer(body).value();
      e.has_blob = true;
    }
    m.entries.push_back(e);
  }
  for (std::uint32_t i = 0; i < m.entries.size(); ++i) {
    const ManifestEntry& e = m.entries[i];
    if (e.type == EntryType::Regular && e.content == ContentKind::Elf) {
      m.elf_candidates.push_back(i);
      analyzers::ElfSummaryRecord r;
      r.entry_index = i;
      r.kind = static_cast<analyzers::ElfObjectKind>(in.byte() % (analyzers::kElfObjectKindMax + 1));
      r.userland = analyzers::is_userland_kind(r.kind);
      const std::uint32_t high = in.byte();
      const std::uint32_t low = in.byte();
      r.weaknesses = ((high << 1U) | low) & analyzers::kAllElfWeaknesses;
      if (analyzers::elf_summary_problem(r, e).has_value()) {
        r.kind = analyzers::ElfObjectKind::PieExecutable;
        r.userland = true;
        r.weaknesses &= analyzers::kElfExecutableMemoryWeaknesses | bit(analyzers::ElfWeakness::NoRelro);
      }
      s.elf_summaries.push_back(r);
    }
  }
  for (std::size_t i = 0; i < s.script_coverage.size(); ++i) {
    s.script_coverage[i].entry_index = m.script_entries[i];
  }
  const std::size_t nf = in.byte() % 10;
  for (std::size_t i = 0; i < nf && !in.empty(); ++i) {
    Finding f;
    f.rule_id = std::string(kRules[in.byte() % std::size(kRules)]);
    f.category = static_cast<Category>(in.byte() % 5);  // never Diff
    f.severity = static_cast<Severity>(in.byte() % 5);
    f.confidence = Confidence::High;
    if (!m.entries.empty() && (in.byte() & 1U) != 0) {
      const ManifestEntry& e = m.entries[in.byte() % m.entries.size()];
      f.artifact_path = display_path(e);
      f.artifact_sha256 = e.sha256.value_or(artifact);
    } else {
      f.artifact_path = m.artifact_name;
      f.artifact_sha256 = artifact;
    }
    f.evidence = in.text(48);
    if ((in.byte() & 1U) != 0) {
      f.location = SourceLocation{static_cast<std::uint32_t>(in.byte()) + 1U, 1};
    }
    f.rationale = "r";
    f.remediation = "m";
    s.findings.push_back(std::move(f));
  }
  return s;
}

void fuzz_engine(Input& in) {
  const bool arch = (in.byte() & 1U) != 0;
  // One input in four compares a package with itself (the same file: the
  // same digest and therefore the same analysis).
  const bool same_file = (in.byte() & 3U) == 0;
  const Sha256Digest old_digest = sha256_buffer("old").value();
  const Sha256Digest new_digest = same_file ? old_digest : sha256_buffer("new").value();
  const diff::PackageSnapshot b = synthesise(in, old_digest, arch);
  const diff::PackageSnapshot c = same_file ? b : synthesise(in, new_digest, arch);
  const std::uint64_t limit = rules::Limits{}.max_extracted_bytes;
  if (!diff::validate_snapshot(b, old_digest, limit) ||
      !diff::validate_snapshot(c, new_digest, limit)) {
    return;
  }
  diff::DiffResult r = diff::compare(b, c);

  // Classification invariants.
  std::set<Sha256Digest> candidate_digests{c.manifest.artifact_sha256};
  for (const auto& e : c.manifest.entries) {
    if (e.sha256.has_value()) {
      candidate_digests.insert(*e.sha256);
    }
  }
  std::size_t from_candidate = 0;
  std::size_t resolved = 0;
  std::size_t paired = 0;
  std::size_t diff_total = 0;
  std::map<std::string, std::size_t> diff_per_rule;
  for (const rules::DeltaFinding& d : r.findings) {
    require(validate_finding(d.finding).has_value());
    switch (d.delta.kind) {
      case rules::DeltaKind::Added:
        if (d.finding.category == Category::Diff) {
          ++diff_total;
          ++diff_per_rule[d.finding.rule_id];
          require(candidate_digests.count(d.finding.artifact_sha256) == 1);
        } else {
          ++from_candidate;
        }
        require(!d.delta.baseline_severity.has_value());
        break;
      case rules::DeltaKind::Escalated:
        require(d.delta.baseline_severity.has_value() && d.finding.severity > *d.delta.baseline_severity);
        ++from_candidate;
        ++paired;
        break;
      case rules::DeltaKind::Unchanged:
        require(d.delta.baseline_severity.has_value() &&
                d.finding.severity <= *d.delta.baseline_severity);
        ++from_candidate;
        ++paired;
        break;
      case rules::DeltaKind::Resolved:
        require(d.finding.category != Category::Diff);
        ++resolved;
        break;
    }
  }
  require(from_candidate == c.findings.size());
  require(resolved + paired == b.findings.size());
  require(diff_total <= diff::kMaxDiffFindings);
  for (const auto& [rule, count] : diff_per_rule) {
    require(count <= diff::kMaxDiffFindingsPerRule);
  }
  require(r.identical == same_file);
  if (same_file) {
    // A package compared with itself: every finding pairs with itself, and
    // nothing is added (no diff finding either).
    require(resolved == 0 && from_candidate == paired && diff_total == 0);
  }

  rules::Policy policy;
  rules::ScoringOptions candidate;
  candidate.package_name = c.manifest.metadata.name;
  rules::ScoringOptions baseline;
  baseline.package_name = b.manifest.metadata.name;
  auto a = rules::assess_diff(std::move(r.findings), policy, candidate, baseline);
  require(a.has_value());
  std::optional<Severity> max;
  for (const auto& sf : a->findings) {
    if (sf.counted() && (!max.has_value() || sf.finding.severity > *max)) {
      max = sf.finding.severity;
    }
  }
  require(a->max_severity == max);
  require(a->exit_code == exit_code_for(max));

  reporting::TargetInfo target;
  target.path = "new";
  target.kind = ArtifactKind::PackageDiff;
  target.sha256 = new_digest;
  target.baseline_path = "old";
  target.baseline_sha256 = old_digest;
  reporting::ScanReport report{target, "fuzz", std::move(*a)};
  reporting::DiffReport d;
  d.identical = r.identical;
  d.counts = rules::count_deltas(report.assessment);
  d.metadata = std::move(r.metadata);
  d.surface = std::move(r.surface);
  report.diff = std::move(d);

  static const test::JsonSchemaValidator validator{[] {
    std::ifstream schema(std::filesystem::path(PACKGUARD_SOURCE_DIR) / "schema" /
                         "report-1.0.schema.json");
    return nlohmann::json::parse(schema);
  }()};
  const nlohmann::json doc = reporting::build_json(report);
  require(validator.validate(doc).empty());
  static_cast<void>(reporting::render_json(report));
  static_cast<void>(reporting::render_sarif(report));
  std::ostringstream os;
  reporting::TerminalOptions opts;
  opts.color = true;
  reporting::render_terminal(os, report, opts);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 1) {
    return 0;
  }
  Input in(data + 1, size - 1);
  switch (data[0] % 3) {
    case 0:
      fuzz_versions(in);
      break;
    case 1:
      fuzz_relations(in);
      break;
    default:
      fuzz_engine(in);
      break;
  }
  return 0;
}
