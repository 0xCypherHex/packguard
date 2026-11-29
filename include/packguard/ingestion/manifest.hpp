// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// PackageManifest: the normalised description of a package that the
// ingestion worker (Worker A) produces and every later stage consumes.
//
// The manifest records *facts* about the container (member names exactly as
// stored, entry types, modes, owners, link targets, sizes, digests and a
// coarse content classification). It never contains judgements: those are
// derived from it by the analyzers running in Worker B.
//
// Regular-file payloads are stored by Worker A as flat blobs named
// blob_name(index) inside the ephemeral workspace. Hostile member names never
// touch the filesystem, so path traversal during ingestion is impossible by
// construction; traversal attempts are *recorded* and reported instead.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/result.hpp>
#include <packguard/core/sha256.hpp>
#include <packguard/ingestion/file_capability.hpp>

namespace packguard::ingestion {

enum class PackageFormat : std::uint8_t { Deb = 1, Arch = 2, Pkgbuild = 3 };

enum class Compression : std::uint8_t {
  None = 0,
  Gzip = 1,
  Bzip2 = 2,
  Xz = 3,
  Lzma = 4,
  Zstd = 5,
  Lz4 = 6,
  Lzip = 7,
  Compress = 8,
};

// Each stream is an independent extraction namespace (its own root).
enum class EntryStream : std::uint8_t {
  DebControl = 1,      // control.tar.* of a .deb  (installed under the dpkg admin dir)
  DebData = 2,         // data.tar.* of a .deb     (installed under /)
  ArchPackage = 3,     // the single tar stream of a .pkg.tar.*
  BuildDirectory = 4,  // files of a PKGBUILD build directory
};

enum class EntryType : std::uint8_t {
  Regular = 0,
  Directory = 1,
  Symlink = 2,
  Hardlink = 3,
  CharDevice = 4,
  BlockDevice = 5,
  Fifo = 6,
  Socket = 7,
};

// Classification of a regular file's leading bytes (NotApplicable otherwise).
enum class ContentKind : std::uint8_t {
  NotApplicable = 0,
  Empty = 1,
  Elf = 2,     // valid ELF identification header
  Script = 3,  // "#!" interpreter line
  Data = 4,    // anything else
};

enum class ArMemberRole : std::uint8_t {
  DebianBinary = 0,
  ControlTar = 1,
  DataTar = 2,
  Ignored = 3
};

[[nodiscard]] std::string_view to_string(PackageFormat value) noexcept;
[[nodiscard]] std::string_view to_string(Compression value) noexcept;
[[nodiscard]] std::string_view to_string(EntryStream value) noexcept;
[[nodiscard]] std::string_view to_string(EntryType value) noexcept;
[[nodiscard]] std::string_view to_string(ContentKind value) noexcept;
[[nodiscard]] std::string_view to_string(ArMemberRole value) noexcept;

struct ManifestEntry {
  EntryStream stream{EntryStream::DebData};
  EntryType type{EntryType::Regular};
  std::string path;         // member name exactly as stored (untrusted bytes, no NUL)
  std::string link_target;  // Symlink and Hardlink only (untrusted bytes, no NUL)
  std::uint32_t mode{0};    // permission bits including setuid/setgid/sticky (<= 07777)
  std::uint32_t uid{0};
  std::uint32_t gid{0};
  std::uint64_t size{0};          // Regular only: logical size in bytes (holes included)
  std::uint32_t device_major{0};  // CharDevice / BlockDevice only
  std::uint32_t device_minor{0};
  ContentKind content{ContentKind::NotApplicable};
  std::optional<Sha256Digest> sha256;  // Regular only
  bool has_blob{false};                // Regular only: payload stored as blob_name(index)
  // Regular and Hardlink only: decoded "security.capability" extended
  // attribute from the member's pax header (Phase 4A, see file_capability.hpp).
  std::optional<FileCapability> capability;

  friend bool operator==(const ManifestEntry&, const ManifestEntry&) = default;
};

struct ArMember {
  std::string name;
  std::uint64_t size{0};
  ArMemberRole role{ArMemberRole::Ignored};
  Compression compression{Compression::None};

  friend bool operator==(const ArMember&, const ArMember&) = default;
};

// Package relationship fields (Phase 4C): Debian control fields and the
// install-time relation keys of an Arch .PKGINFO (depend, optdepend,
// conflict, provides, replaces).
enum class RelationField : std::uint8_t {
  Depends = 0,     // Debian Depends, Arch depend
  PreDepends = 1,  // Debian Pre-Depends
  Recommends = 2,
  Suggests = 3,
  Enhances = 4,
  Breaks = 5,
  Conflicts = 6,   // Debian Conflicts, Arch conflict
  Replaces = 7,    // Debian Replaces, Arch replaces
  Provides = 8,    // Debian Provides, Arch provides
  OptDepends = 9,  // Arch optdepend (package part only, the description is dropped)
};
inline constexpr std::uint8_t kRelationFieldMax = static_cast<std::uint8_t>(RelationField::OptDepends);

// One relation as written by the packager: a Debian comma-separated element
// ("libc6 (>= 2.36)", alternatives "a | b" stay one element) or one Arch
// .PKGINFO value ("glibc>=2.38"). Whitespace runs are collapsed to one space;
// bytes outside printable ASCII are written as \xNN and a backslash as \\,
// so `text` is always printable ASCII of at most kMaxRelationBytes.
struct PackageRelation {
  RelationField field{RelationField::Depends};
  std::string text;

  friend bool operator==(const PackageRelation&, const PackageRelation&) = default;
};

[[nodiscard]] std::string_view to_string(RelationField value) noexcept;

// Normalises one relation as described for PackageRelation::text. Returns
// nullopt for an element that is empty after trimming.
[[nodiscard]] std::optional<std::string> normalize_relation_text(std::string_view raw);

struct PackageMetadata {
  std::optional<std::string> name;
  std::optional<std::string> version;
  std::optional<std::string> architecture;
  // Phase 4C: package relations in file order (Debian: first paragraph of
  // control; Arch: .PKGINFO). PKGBUILD directories record none.
  std::vector<PackageRelation> relations{};
  // More than kMaxPackageRelations relations: only the first are recorded.
  bool relations_truncated{false};

  friend bool operator==(const PackageMetadata&, const PackageMetadata&) = default;
};

struct PackageManifest {
  PackageFormat format{PackageFormat::Deb};
  // Arch: compression of the package stream as identified by magic bytes.
  // Deb: compression of data.tar. Pkgbuild: None.
  Compression compression{Compression::None};
  std::string artifact_name;       // file (or directory) name, for extension checks
  Sha256Digest artifact_sha256;    // digest of the bytes ingested (PKGBUILD: of the PKGBUILD file)
  std::string deb_format_version;  // Deb only: content of debian-binary without the newline
  std::vector<ArMember> members;   // Deb only: ar members in archive order
  PackageMetadata metadata;
  // Sorted, unique indices into `entries`.
  std::vector<std::uint32_t> metadata_files;  // control/control, .PKGINFO, PKGBUILD, ...
  std::vector<std::uint32_t> script_entries;  // install-time executable content
  std::vector<std::uint32_t> elf_candidates;  // regular files with ContentKind::Elf
  std::vector<ManifestEntry> entries;         // archive order
  std::uint64_t compressed_bytes{0};          // bytes read from the artifact
  std::uint64_t uncompressed_bytes{0};        // decompressed bytes processed

  friend bool operator==(const PackageManifest&, const PackageManifest&) = default;
};

// --- Bounds -----------------------------------------------------------------
inline constexpr std::size_t kMaxManifestEntries = 250'000;
inline constexpr std::size_t kMaxEntryPathBytes = 4000;
inline constexpr std::size_t kMaxLinkTargetBytes = 4095;
inline constexpr std::size_t kMaxArMembers = 32;
inline constexpr std::size_t kMaxArMemberNameBytes = 255;
inline constexpr std::size_t kMaxMetadataValueBytes = 256;
inline constexpr std::size_t kMaxArtifactNameBytes = 255;
inline constexpr std::size_t kMaxDebFormatVersionBytes = 16;
inline constexpr std::uint32_t kMaxEntryMode = 07777;
inline constexpr std::size_t kMaxPackageRelations = 4096;
inline constexpr std::size_t kMaxRelationBytes = 1024;

// Name of the workspace blob holding the payload of entry `index`.
[[nodiscard]] std::string blob_name(std::uint32_t index);

// Lexical normalisation of a member name, as an extractor rooted at the
// stream root would interpret it.
struct NormalizedPath {
  std::string path;            // components joined by '/', no '.', '' or leading '/'
  bool absolute{false};        // the raw name started with '/'
  bool has_parent_ref{false};  // the raw name contains a ".." component
  bool escapes{false};         // a ".." climbed above the root (clamped in `path`)

  friend bool operator==(const NormalizedPath&, const NormalizedPath&) = default;
};

[[nodiscard]] NormalizedPath normalize_member_path(std::string_view raw);

// Resolves a link target against the directory that contains the link
// (`link_path` is the link's normalised path). Absolute targets are resolved
// from the stream root and flagged `absolute`.
[[nodiscard]] NormalizedPath resolve_link_target(std::string_view link_path,
                                                 std::string_view target);

// "control/", "data/" or "" depending on the stream.
[[nodiscard]] std::string_view stream_prefix(EntryStream stream) noexcept;

// Human-facing location of an entry, e.g. "data/usr/bin/tool" or
// "control/postinst": the stream prefix plus the stored name with leading
// "./" sequences removed (".." and absolute slashes are kept visible).
[[nodiscard]] std::string display_path(const ManifestEntry& entry);

// True when `stream` may appear in a manifest of `format`.
[[nodiscard]] bool stream_belongs_to(EntryStream stream, PackageFormat format) noexcept;

// Structural validation of an untrusted manifest. Every violation is an
// InternalProtocol error: the manifest crossed a trust boundary.
[[nodiscard]] Result<void> validate_manifest(const PackageManifest& manifest,
                                             std::uint64_t max_extracted_bytes);

}  // namespace packguard::ingestion
