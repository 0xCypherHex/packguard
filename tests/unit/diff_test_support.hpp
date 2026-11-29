// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Shared helpers for the Phase 4C diff tests: minimal valid manifests and
// snapshots, ELF summary records and finding builders.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <packguard/analyzers/coverage.hpp>
#include <packguard/analyzers/elf_summary.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/diff/diff_engine.hpp>
#include <packguard/ingestion/manifest.hpp>
#include <packguard/orchestrator/pipeline.hpp>

#include "test_support.hpp"

namespace packguard::test {

// A structurally valid binary-package manifest without entries.
inline ingestion::PackageManifest minimal_manifest(ingestion::PackageFormat format,
                                                   const Sha256Digest& digest,
                                                   std::string name = "demo",
                                                   std::string version = "1.0-1") {
  using namespace ingestion;
  PackageManifest m;
  m.format = format;
  m.artifact_sha256 = digest;
  m.metadata.name = std::move(name);
  m.metadata.version = std::move(version);
  if (format == PackageFormat::Deb) {
    m.compression = Compression::Xz;
    m.artifact_name = "demo_" + *m.metadata.version + "_amd64.deb";
    m.deb_format_version = "2.0";
    m.members = {ArMember{"debian-binary", 4, ArMemberRole::DebianBinary, Compression::None},
                 ArMember{"control.tar.xz", 512, ArMemberRole::ControlTar, Compression::Xz},
                 ArMember{"data.tar.xz", 512, ArMemberRole::DataTar, Compression::Xz}};
    m.metadata.architecture = "amd64";
  } else {
    m.compression = Compression::Zstd;
    m.artifact_name = "demo-" + *m.metadata.version + "-x86_64.pkg.tar.zst";
    m.metadata.architecture = "x86_64";
  }
  return m;
}

inline diff::PackageSnapshot minimal_snapshot(ingestion::PackageFormat format,
                                              const Sha256Digest& digest,
                                              std::string version = "1.0-1") {
  diff::PackageSnapshot s;
  s.manifest = minimal_manifest(format, digest, "demo", std::move(version));
  return s;
}

// The reply of a backend for a diff of two packages whose files hash to
// `old_digest` and `new_digest`.
inline orchestrator::AnalysisOutput diff_output(const Sha256Digest& old_digest,
                                                const Sha256Digest& new_digest,
                                                ingestion::PackageFormat format =
                                                    ingestion::PackageFormat::Deb) {
  orchestrator::AnalysisOutput out;
  out.package_name = "demo";
  diff::SnapshotPair pair;
  pair.baseline = minimal_snapshot(format, old_digest, "1.0-1");
  pair.candidate = minimal_snapshot(format, new_digest, "2.0-1");
  out.diff = std::move(pair);
  return out;
}

inline analyzers::ElfSummaryRecord elf_record(std::uint32_t index, analyzers::ElfObjectKind kind,
                                              std::uint32_t weaknesses = 0) {
  analyzers::ElfSummaryRecord r;
  r.entry_index = index;
  r.kind = kind;
  r.userland = analyzers::is_userland_kind(kind);
  r.weaknesses = weaknesses;
  return r;
}

inline Finding finding_at(std::string rule, Category category, Severity severity,
                          std::string path, std::string evidence, const Sha256Digest& digest,
                          std::optional<SourceLocation> location = std::nullopt) {
  Finding f;
  f.rule_id = std::move(rule);
  f.category = category;
  f.severity = severity;
  f.confidence = Confidence::High;
  f.artifact_path = std::move(path);
  f.evidence = std::move(evidence);
  f.rationale = "test rationale";
  f.remediation = "test remediation";
  f.artifact_sha256 = digest;
  f.location = location;
  return f;
}

}  // namespace packguard::test
