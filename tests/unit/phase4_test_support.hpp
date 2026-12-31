// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Shared helpers for the Phase 4A unit tests: an in-memory manifest builder
// that fills the derived lists (elf_candidates, metadata_files,
// script_entries) exactly like Worker A, plus finding queries.
#pragma once

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/analyzers/container_analyzer.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/ingestion/magic_bytes.hpp>
#include <packguard/ingestion/manifest.hpp>

#include "test_support.hpp"

namespace packguard::test {

inline const Sha256Digest& phase4_artifact() {
  static const Sha256Digest d = digest_of("the phase 4a artifact");
  return d;
}

class Phase4Manifest {
 public:
  explicit Phase4Manifest(ingestion::PackageFormat format = ingestion::PackageFormat::Deb,
                          std::optional<std::string> name = std::string("packguard-fixture"),
                          std::optional<std::string> arch = std::string("amd64")) {
    using ingestion::Compression;
    using ingestion::EntryStream;
    using ingestion::PackageFormat;
    m.format = format;
    m.artifact_name = format == PackageFormat::Arch       ? "t-1-1-x86_64.pkg.tar.zst"
                      : format == PackageFormat::Pkgbuild ? "build"
                                                          : "t_1_amd64.deb";
    m.compression = format == PackageFormat::Arch       ? Compression::Zstd
                    : format == PackageFormat::Pkgbuild ? Compression::None
                                                        : Compression::Xz;
    m.artifact_sha256 = phase4_artifact();
    m.metadata.name = std::move(name);
    m.metadata.architecture = std::move(arch);
    stream = format == PackageFormat::Deb    ? EntryStream::DebData
             : format == PackageFormat::Arch ? EntryStream::ArchPackage
                                             : EntryStream::BuildDirectory;
  }

  Phase4Manifest& in(ingestion::EntryStream s) {
    stream = s;
    return *this;
  }

  ingestion::ManifestEntry& file(std::string path, std::string content, std::uint32_t mode = 0644,
                                 std::uint32_t uid = 0, std::uint32_t gid = 0) {
    ingestion::ManifestEntry e = base(std::move(path), ingestion::EntryType::Regular, mode);
    e.uid = uid;
    e.gid = gid;
    e.size = content.size();
    e.content = ingestion::classify_content(
        std::as_bytes(std::span<const char>(content.data(), content.size())), content.size());
    e.sha256 = digest_of(content);
    e.has_blob = true;
    blobs[static_cast<std::uint32_t>(m.entries.size())] = std::move(content);
    m.entries.push_back(std::move(e));
    return m.entries.back();
  }
  ingestion::ManifestEntry& dir(std::string path, std::uint32_t mode = 0755, std::uint32_t uid = 0,
                                std::uint32_t gid = 0) {
    ingestion::ManifestEntry e = base(std::move(path), ingestion::EntryType::Directory, mode);
    e.uid = uid;
    e.gid = gid;
    m.entries.push_back(std::move(e));
    return m.entries.back();
  }
  ingestion::ManifestEntry& link(std::string path, std::string target,
                                 ingestion::EntryType type = ingestion::EntryType::Symlink) {
    ingestion::ManifestEntry e = base(std::move(path), type, 0777);
    e.link_target = std::move(target);
    m.entries.push_back(std::move(e));
    return m.entries.back();
  }

  // Derived lists, as finalize_manifest()/classify_role() produce them.
  ingestion::PackageManifest& done() {
    using ingestion::EntryStream;
    m.elf_candidates.clear();
    m.metadata_files.clear();
    m.script_entries.clear();
    for (std::size_t i = 0; i < m.entries.size(); ++i) {
      const ingestion::ManifestEntry& e = m.entries[i];
      const auto index = static_cast<std::uint32_t>(i);
      if (e.type == ingestion::EntryType::Regular && e.content == ingestion::ContentKind::Elf) {
        m.elf_candidates.push_back(index);
      }
      const std::string p = ingestion::normalize_member_path(e.path).path;
      const bool meta = (e.stream == EntryStream::DebControl && p == "control") ||
                        (e.stream == EntryStream::ArchPackage && p == ".PKGINFO") ||
                        (e.stream == EntryStream::BuildDirectory && p == "PKGBUILD");
      const bool script =
          (e.stream == EntryStream::DebControl &&
           (p == "config" || p == "preinst" || p == "postinst" || p == "prerm" ||
            p == "postrm")) ||
          (e.stream == EntryStream::ArchPackage && p == ".INSTALL") ||
          (e.stream == EntryStream::BuildDirectory && (p == "PKGBUILD" || p.ends_with(".install")));
      if (meta) {
        m.metadata_files.push_back(index);
      }
      if (script) {
        m.script_entries.push_back(index);
      }
    }
    return m;
  }

  ingestion::PackageManifest m;
  std::map<std::uint32_t, std::string> blobs;
  ingestion::EntryStream stream;

 private:
  ingestion::ManifestEntry base(std::string path, ingestion::EntryType type, std::uint32_t mode) {
    ingestion::ManifestEntry e;
    e.stream = stream;
    e.type = type;
    e.path = std::move(path);
    e.mode = mode;
    return e;
  }
};

inline std::size_t count_rule(const std::vector<Finding>& findings, std::string_view rule) {
  return static_cast<std::size_t>(std::count_if(
      findings.begin(), findings.end(), [&](const Finding& f) { return f.rule_id == rule; }));
}

// By value: callers often pass the findings of a temporary analysis result.
inline Finding only_rule(const std::vector<Finding>& findings, std::string_view rule) {
  REQUIRE(count_rule(findings, rule) == 1);
  return *std::find_if(findings.begin(), findings.end(),
                       [&](const Finding& f) { return f.rule_id == rule; });
}

inline bool contains(std::string_view haystack, std::string_view needle) {
  return haystack.find(needle) != std::string_view::npos;
}

}  // namespace packguard::test
