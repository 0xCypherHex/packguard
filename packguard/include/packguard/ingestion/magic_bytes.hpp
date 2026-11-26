// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Binary signature ("magic byte") identification. Artifact and member types
// are decided from their leading bytes; file name extensions are only ever
// used to detect *contradictions* (CONT-MAGIC-001), never to choose a parser.
//
// Everything here runs inside the sandboxed workers.
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string_view>

#include <packguard/core/artifact.hpp>
#include <packguard/core/result.hpp>
#include <packguard/core/unique_fd.hpp>
#include <packguard/ingestion/manifest.hpp>

namespace packguard::ingestion {

enum class MagicType : std::uint8_t {
  Unknown,
  Empty,
  DebPackage,  // "!<arch>\n" whose first member is debian-binary
  ArArchive,   // any other ar archive
  Tar,         // POSIX/GNU tar ("ustar" at offset 257)
  Zstd,        // 28 B5 2F FD (or a zstd skippable frame)
  Xz,          // FD 37 7A 58 5A 00
  Gzip,        // 1F 8B
  Bzip2,       // "BZh" + block size digit
  Lz4,         // 04 22 4D 18
  Lzip,        // "LZIP"
  Compress,    // 1F 9D (.Z)
  Lrzip,       // "LRZI"  (unsupported: needs an external program)
  Lzop,        // 89 "LZO" 00 0D 0A 1A 0A  (unsupported: needs an external program)
  Elf,         // 7F "ELF" with valid class, data encoding and version
  Script,      // "#!"
  Png,
  Jpeg,
  Gif,
  Pdf,
  Zip,
  Webp,
};

// Bytes needed to recognise every signature above (tar needs 263).
inline constexpr std::size_t kMagicProbeBytes = 512;

[[nodiscard]] std::string_view to_string(MagicType type) noexcept;

[[nodiscard]] MagicType identify_magic(std::span<const std::byte> head) noexcept;

// A complete ELF identification prefix (magic, class, data encoding, version).
[[nodiscard]] bool is_elf_header(std::span<const std::byte> bytes) noexcept;

// Searches for an ELF identification prefix at any offset >= `from`.
[[nodiscard]] std::optional<std::size_t> find_embedded_elf(std::span<const std::byte> bytes,
                                                           std::size_t from = 1) noexcept;

// Classification used for manifest entries.
[[nodiscard]] ContentKind classify_content(std::span<const std::byte> head,
                                           std::uint64_t total_size) noexcept;

[[nodiscard]] bool is_data_format(MagicType type) noexcept;  // image/document/archive formats

[[nodiscard]] std::optional<Compression> compression_for_magic(MagicType type) noexcept;

// Compression implied by an Arch package file name: the suffix after
// ".pkg.tar" ("" -> None, ".zst" -> Zstd, ...). nullopt when unrecognised.
[[nodiscard]] std::optional<Compression> arch_compression_from_name(
    std::string_view filename) noexcept;

// Debian ar member names: "<stem>.tar" or "<stem>.tar.<ext>". Returns the
// compression dpkg would select for this name, or nullopt if the name is not
// a member of that stem or uses a compressor dpkg does not accept for it.
[[nodiscard]] std::optional<Compression> deb_member_compression(std::string_view member_name,
                                                                std::string_view stem) noexcept;

// True when the file name's final extension promises non-executable data
// (documentation, configuration, media, archives, patches, ...).
[[nodiscard]] bool extension_implies_data(std::string_view path) noexcept;

// What an artifact really is, determined from its leading bytes.
struct ArtifactIdentity {
  PackageFormat format{PackageFormat::Deb};
  Compression compression{Compression::None};
  MagicType magic{MagicType::Unknown};
};

// Identifies a package from its leading bytes. `declared` is the kind the
// parent derived from the file name. A contradiction (e.g. an ELF executable
// named *.deb) cannot be analysed as a package and fails closed with
// ContainerMalformed; unsupported compressors fail with ContainerUnsupported.
[[nodiscard]] Result<ArtifactIdentity> identify_package(std::span<const std::byte> head,
                                                        ArtifactKind declared,
                                                        std::string_view artifact_name);

// Opens the PKGBUILD of a scan target. `target_fd` is either a directory
// (which must contain a regular file named PKGBUILD) or the PKGBUILD file
// itself. The file is opened with O_NOFOLLOW: symlinks, directories, FIFOs and
// devices are rejected with ContainerMalformed.
[[nodiscard]] Result<UniqueFd> open_pkgbuild(int target_fd, bool target_is_directory,
                                             const std::filesystem::path& display_path);

// A PKGBUILD must be text: no NUL bytes and no binary signature.
[[nodiscard]] Result<void> require_text_pkgbuild(std::span<const std::byte> head,
                                                 const std::filesystem::path& display_path);

}  // namespace packguard::ingestion
