// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <array>
#include <cstdio>
#include <string>
#include <vector>

#include <packguard/ingestion/manifest.hpp>
#include <packguard/rules/policy.hpp>

namespace packguard::ingestion {

std::string_view to_string(PackageFormat value) noexcept {
  switch (value) {
    case PackageFormat::Deb:
      return "deb";
    case PackageFormat::Arch:
      return "arch";
    case PackageFormat::Pkgbuild:
      return "pkgbuild";
  }
  return "invalid";
}

std::string_view to_string(Compression value) noexcept {
  switch (value) {
    case Compression::None:
      return "none";
    case Compression::Gzip:
      return "gzip";
    case Compression::Bzip2:
      return "bzip2";
    case Compression::Xz:
      return "xz";
    case Compression::Lzma:
      return "lzma";
    case Compression::Zstd:
      return "zstd";
    case Compression::Lz4:
      return "lz4";
    case Compression::Lzip:
      return "lzip";
    case Compression::Compress:
      return "compress";
  }
  return "invalid";
}

std::string_view to_string(EntryStream value) noexcept {
  switch (value) {
    case EntryStream::DebControl:
      return "deb-control";
    case EntryStream::DebData:
      return "deb-data";
    case EntryStream::ArchPackage:
      return "arch-package";
    case EntryStream::BuildDirectory:
      return "build-directory";
  }
  return "invalid";
}

std::string_view to_string(EntryType value) noexcept {
  switch (value) {
    case EntryType::Regular:
      return "regular";
    case EntryType::Directory:
      return "directory";
    case EntryType::Symlink:
      return "symlink";
    case EntryType::Hardlink:
      return "hardlink";
    case EntryType::CharDevice:
      return "char-device";
    case EntryType::BlockDevice:
      return "block-device";
    case EntryType::Fifo:
      return "fifo";
    case EntryType::Socket:
      return "socket";
  }
  return "invalid";
}

std::string_view to_string(ContentKind value) noexcept {
  switch (value) {
    case ContentKind::NotApplicable:
      return "n/a";
    case ContentKind::Empty:
      return "empty";
    case ContentKind::Elf:
      return "elf";
    case ContentKind::Script:
      return "script";
    case ContentKind::Data:
      return "data";
  }
  return "invalid";
}

std::string_view to_string(ArMemberRole value) noexcept {
  switch (value) {
    case ArMemberRole::DebianBinary:
      return "debian-binary";
    case ArMemberRole::ControlTar:
      return "control-tar";
    case ArMemberRole::DataTar:
      return "data-tar";
    case ArMemberRole::Ignored:
      return "ignored";
  }
  return "invalid";
}

std::string_view to_string(RelationField value) noexcept {
  switch (value) {
    case RelationField::Depends:
      return "depends";
    case RelationField::PreDepends:
      return "pre-depends";
    case RelationField::Recommends:
      return "recommends";
    case RelationField::Suggests:
      return "suggests";
    case RelationField::Enhances:
      return "enhances";
    case RelationField::Breaks:
      return "breaks";
    case RelationField::Conflicts:
      return "conflicts";
    case RelationField::Replaces:
      return "replaces";
    case RelationField::Provides:
      return "provides";
    case RelationField::OptDepends:
      return "optdepends";
  }
  return "invalid";
}

std::optional<std::string> normalize_relation_text(std::string_view raw) {
  static constexpr std::string_view kHex = "0123456789abcdef";
  constexpr std::string_view kEllipsis = "...";
  std::string out;
  bool pending_space = false;
  for (const char c : raw) {
    const auto u = static_cast<unsigned char>(c);
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
      pending_space = !out.empty();
      continue;
    }
    std::string piece;
    if (c == '\\') {
      piece = "\\\\";
    } else if (u < 0x21 || u > 0x7e) {
      piece = std::string("\\x") + kHex[u >> 4U] + kHex[u & 0x0fU];
    } else {
      piece.push_back(c);
    }
    const std::size_t need = piece.size() + (pending_space ? 1U : 0U);
    if (out.size() + need > kMaxRelationBytes) {
      // Keep the result bounded and visibly cut.
      while (out.size() + kEllipsis.size() > kMaxRelationBytes) {
        out.pop_back();
      }
      out += kEllipsis;
      return out;
    }
    if (pending_space) {
      out.push_back(' ');
      pending_space = false;
    }
    out += piece;
  }
  if (out.empty()) {
    return std::nullopt;
  }
  return out;
}

std::string blob_name(std::uint32_t index) {
  std::array<char, 32> buf{};
  const int n = std::snprintf(buf.data(), buf.size(), "%08u.blob", index);
  return std::string(buf.data(), n > 0 ? static_cast<std::size_t>(n) : 0U);
}

namespace {

void apply_components(std::string_view raw, std::vector<std::string_view>& stack,
                      NormalizedPath& out) {
  std::size_t pos = 0;
  while (pos <= raw.size()) {
    const std::size_t slash = raw.find('/', pos);
    const std::size_t end = slash == std::string_view::npos ? raw.size() : slash;
    const std::string_view comp = raw.substr(pos, end - pos);
    if (comp.empty() || comp == ".") {
      // skip
    } else if (comp == "..") {
      out.has_parent_ref = true;
      if (stack.empty()) {
        out.escapes = true;
      } else {
        stack.pop_back();
      }
    } else {
      stack.push_back(comp);
    }
    if (slash == std::string_view::npos) {
      break;
    }
    pos = slash + 1;
  }
}

std::string join(const std::vector<std::string_view>& stack) {
  std::string out;
  for (std::size_t i = 0; i < stack.size(); ++i) {
    if (i != 0) {
      out.push_back('/');
    }
    out.append(stack[i]);
  }
  return out;
}

}  // namespace

NormalizedPath normalize_member_path(std::string_view raw) {
  NormalizedPath out;
  out.absolute = !raw.empty() && raw.front() == '/';
  std::vector<std::string_view> stack;
  apply_components(raw, stack, out);
  out.path = join(stack);
  return out;
}

NormalizedPath resolve_link_target(std::string_view link_path, std::string_view target) {
  NormalizedPath out;
  std::vector<std::string_view> stack;
  if (!target.empty() && target.front() == '/') {
    out.absolute = true;
  } else {
    // Start from the directory containing the link.
    NormalizedPath dir_state;
    const std::size_t slash = link_path.rfind('/');
    const std::string_view dir =
        slash == std::string_view::npos ? std::string_view{} : link_path.substr(0, slash);
    apply_components(dir, stack, dir_state);
  }
  apply_components(target, stack, out);
  out.path = join(stack);
  return out;
}

std::string_view stream_prefix(EntryStream stream) noexcept {
  switch (stream) {
    case EntryStream::DebControl:
      return "control/";
    case EntryStream::DebData:
      return "data/";
    case EntryStream::ArchPackage:
    case EntryStream::BuildDirectory:
      return "";
  }
  return "";
}

std::string display_path(const ManifestEntry& entry) {
  std::string_view raw = entry.path;
  while (raw.starts_with("./")) {
    raw.remove_prefix(2);
  }
  std::string out{stream_prefix(entry.stream)};
  if (raw.empty() || raw == ".") {
    out.push_back('.');
  } else {
    out.append(raw);
  }
  return out;
}

bool stream_belongs_to(EntryStream stream, PackageFormat format) noexcept {
  switch (format) {
    case PackageFormat::Deb:
      return stream == EntryStream::DebControl || stream == EntryStream::DebData;
    case PackageFormat::Arch:
      return stream == EntryStream::ArchPackage;
    case PackageFormat::Pkgbuild:
      return stream == EntryStream::BuildDirectory;
  }
  return false;
}

namespace {

Unexpected<Error> invalid(std::string what) {
  return fail(ErrorCode::InternalProtocol, "invalid package manifest: " + what);
}

bool has_nul(std::string_view s) noexcept {
  return s.find('\0') != std::string_view::npos;
}

// Printable ASCII without whitespace (Debian/Arch version and architecture
// strings never contain anything else).
bool is_token(std::string_view s) noexcept {
  if (s.empty() || s.size() > kMaxMetadataValueBytes) {
    return false;
  }
  return std::all_of(s.begin(), s.end(), [](char c) { return c > 0x20 && c < 0x7f; });
}

Result<void> validate_index_list(const std::vector<std::uint32_t>& list, std::size_t count,
                                 std::string_view name) {
  for (std::size_t i = 0; i < list.size(); ++i) {
    if (list[i] >= count) {
      return invalid(std::string(name) + " references a non-existent entry");
    }
    if (i > 0 && list[i] <= list[i - 1]) {
      return invalid(std::string(name) + " is not sorted and unique");
    }
  }
  return ok();
}

Result<void> validate_entry(const ManifestEntry& e, PackageFormat format, std::size_t index) {
  const std::string where = "entry " + std::to_string(index) + ": ";
  if (static_cast<std::uint8_t>(e.type) > static_cast<std::uint8_t>(EntryType::Socket)) {
    return invalid(where + "type out of range");
  }
  if (static_cast<std::uint8_t>(e.content) > static_cast<std::uint8_t>(ContentKind::Data)) {
    return invalid(where + "content kind out of range");
  }
  if (!stream_belongs_to(e.stream, format)) {
    return invalid(where + "stream does not belong to the package format");
  }
  if (e.path.empty() || e.path.size() > kMaxEntryPathBytes || has_nul(e.path)) {
    return invalid(where + "path is empty, too long or contains NUL");
  }
  if (e.mode > kMaxEntryMode) {
    return invalid(where + "mode has bits outside 07777");
  }
  const bool is_link = e.type == EntryType::Symlink || e.type == EntryType::Hardlink;
  if (is_link) {
    if (e.link_target.empty() || e.link_target.size() > kMaxLinkTargetBytes ||
        has_nul(e.link_target)) {
      return invalid(where + "link target is empty, too long or contains NUL");
    }
  } else if (!e.link_target.empty()) {
    return invalid(where + "link target set on a non-link entry");
  }
  if (e.capability.has_value()) {
    if (e.type != EntryType::Regular && e.type != EntryType::Hardlink) {
      return invalid(where + "file capability recorded on a non-file entry");
    }
    if (!file_capability_consistent(*e.capability)) {
      return invalid(where + "inconsistent file capability record");
    }
  }
  const bool is_device = e.type == EntryType::CharDevice || e.type == EntryType::BlockDevice;
  if (!is_device && (e.device_major != 0 || e.device_minor != 0)) {
    return invalid(where + "device numbers set on a non-device entry");
  }
  if (e.type == EntryType::Regular) {
    if (!e.sha256.has_value() || !e.has_blob) {
      return invalid(where + "regular file without digest or blob");
    }
    if (e.content == ContentKind::NotApplicable) {
      return invalid(where + "regular file without content classification");
    }
    if ((e.size == 0) != (e.content == ContentKind::Empty)) {
      return invalid(where + "content kind 'empty' does not match the size");
    }
  } else {
    if (e.size != 0 || e.sha256.has_value() || e.has_blob ||
        e.content != ContentKind::NotApplicable) {
      return invalid(where + "payload attributes set on a non-regular entry");
    }
  }
  return ok();
}

}  // namespace

Result<void> validate_manifest(const PackageManifest& m, std::uint64_t max_extracted_bytes) {
  if (static_cast<std::uint8_t>(m.format) < static_cast<std::uint8_t>(PackageFormat::Deb) ||
      static_cast<std::uint8_t>(m.format) > static_cast<std::uint8_t>(PackageFormat::Pkgbuild)) {
    return invalid("format out of range");
  }
  if (static_cast<std::uint8_t>(m.compression) > static_cast<std::uint8_t>(Compression::Compress)) {
    return invalid("compression out of range");
  }
  if (m.artifact_name.empty() || m.artifact_name.size() > kMaxArtifactNameBytes ||
      has_nul(m.artifact_name) || m.artifact_name.find('/') != std::string::npos) {
    return invalid("artifact name is empty, too long or contains '/' or NUL");
  }
  if (m.entries.size() > kMaxManifestEntries) {
    return invalid("too many entries");
  }
  if (m.uncompressed_bytes > max_extracted_bytes) {
    return invalid("uncompressed byte count exceeds the extraction limit");
  }

  std::uint64_t payload_total = 0;
  for (std::size_t i = 0; i < m.entries.size(); ++i) {
    if (auto r = validate_entry(m.entries[i], m.format, i); !r) {
      return r;
    }
    const std::uint64_t size = m.entries[i].size;
    if (size > max_extracted_bytes - payload_total) {
      return invalid("total payload size exceeds the extraction limit");
    }
    payload_total += size;
  }

  for (const auto& [list, name] :
       {std::pair{&m.metadata_files, "metadata_files"}, std::pair{&m.script_entries, "scripts"},
        std::pair{&m.elf_candidates, "elf_candidates"}}) {
    if (auto r = validate_index_list(*list, m.entries.size(), name); !r) {
      return r;
    }
  }
  // elf_candidates must be exactly the regular files classified as ELF.
  std::size_t elf_seen = 0;
  for (std::size_t i = 0; i < m.entries.size(); ++i) {
    const ManifestEntry& e = m.entries[i];
    if (e.type == EntryType::Regular && e.content == ContentKind::Elf) {
      if (elf_seen >= m.elf_candidates.size() || m.elf_candidates[elf_seen] != i) {
        return invalid("elf_candidates does not match the entry table");
      }
      ++elf_seen;
    }
  }
  if (elf_seen != m.elf_candidates.size()) {
    return invalid("elf_candidates lists entries that are not ELF regular files");
  }

  // Metadata strings.
  const PackageMetadata& md = m.metadata;
  if (md.name.has_value() && !rules::is_valid_package_name(*md.name)) {
    return invalid("package name is not a valid Debian/Arch package name");
  }
  if (md.version.has_value() && !is_token(*md.version)) {
    return invalid("package version contains invalid characters");
  }
  if (md.architecture.has_value() && !is_token(*md.architecture)) {
    return invalid("package architecture contains invalid characters");
  }
  if (m.format != PackageFormat::Pkgbuild && !md.name.has_value()) {
    return invalid("binary package without a package name");
  }
  // Phase 4C: package relations (normalised by Worker A, see PackageRelation).
  if (md.relations.size() > kMaxPackageRelations) {
    return invalid("too many package relations");
  }
  if (md.relations_truncated && md.relations.size() != kMaxPackageRelations) {
    return invalid("package relations marked truncated below the limit");
  }
  for (const PackageRelation& rel : md.relations) {
    if (static_cast<std::uint8_t>(rel.field) > kRelationFieldMax) {
      return invalid("package relation field out of range");
    }
    if (rel.text.empty() || rel.text.size() > kMaxRelationBytes || rel.text.front() == ' ' ||
        rel.text.back() == ' ' || rel.text.find("  ") != std::string::npos ||
        !std::all_of(rel.text.begin(), rel.text.end(),
                     [](char c) { return c >= 0x20 && c < 0x7f; })) {
      return invalid("package relation is empty, too long or not normalised printable ASCII");
    }
  }
  if (m.format == PackageFormat::Pkgbuild && !md.relations.empty()) {
    return invalid("package relations recorded for a PKGBUILD directory");
  }

  if (m.format == PackageFormat::Deb) {
    if (m.members.empty() || m.members.size() > kMaxArMembers) {
      return invalid("Debian package with no or too many ar members");
    }
    if (m.members.front().role != ArMemberRole::DebianBinary) {
      return invalid("first ar member is not debian-binary");
    }
    std::size_t control = 0;
    std::size_t data = 0;
    for (const ArMember& member : m.members) {
      if (member.name.empty() || member.name.size() > kMaxArMemberNameBytes ||
          has_nul(member.name)) {
        return invalid("ar member name is empty, too long or contains NUL");
      }
      if (static_cast<std::uint8_t>(member.role) >
              static_cast<std::uint8_t>(ArMemberRole::Ignored) ||
          static_cast<std::uint8_t>(member.compression) >
              static_cast<std::uint8_t>(Compression::Compress)) {
        return invalid("ar member role or compression out of range");
      }
      control += member.role == ArMemberRole::ControlTar ? 1U : 0U;
      data += member.role == ArMemberRole::DataTar ? 1U : 0U;
    }
    if (control != 1 || data != 1) {
      return invalid("Debian package must have exactly one control and one data member");
    }
    if (!is_token(m.deb_format_version) ||
        m.deb_format_version.size() > kMaxDebFormatVersionBytes) {
      return invalid("debian-binary format version is invalid");
    }
  } else if (!m.members.empty() || !m.deb_format_version.empty()) {
    return invalid("ar members recorded for a non-Debian artifact");
  }
  if (m.format == PackageFormat::Pkgbuild && m.compression != Compression::None) {
    return invalid("PKGBUILD artifacts are never compressed");
  }
  return ok();
}

}  // namespace packguard::ingestion
