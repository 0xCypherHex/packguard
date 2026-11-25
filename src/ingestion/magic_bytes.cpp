// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <string>

#include <packguard/ingestion/magic_bytes.hpp>

namespace packguard::ingestion {
namespace fs = std::filesystem;

namespace {

std::uint8_t byte_at(std::span<const std::byte> b, std::size_t i) noexcept {
  return static_cast<std::uint8_t>(b[i]);
}

bool starts_with(std::span<const std::byte> b, std::size_t offset,
                 std::initializer_list<std::uint8_t> sig) noexcept {
  if (b.size() < offset || b.size() - offset < sig.size()) {
    return false;
  }
  std::size_t i = offset;
  for (const std::uint8_t s : sig) {
    if (byte_at(b, i++) != s) {
      return false;
    }
  }
  return true;
}

bool starts_with_text(std::span<const std::byte> b, std::size_t offset,
                      std::string_view text) noexcept {
  if (b.size() < offset || b.size() - offset < text.size()) {
    return false;
  }
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (byte_at(b, offset + i) != static_cast<std::uint8_t>(text[i])) {
      return false;
    }
  }
  return true;
}

// "!<arch>\n" followed by an ar header whose 16-byte name field is
// "debian-binary" terminated by a space (dpkg-deb) or '/' (GNU/SVR4 ar).
bool is_deb_header(std::span<const std::byte> b) noexcept {
  constexpr std::string_view kName = "debian-binary";
  if (!starts_with_text(b, 8, kName) || b.size() < 8 + 16) {
    return false;
  }
  const auto term = byte_at(b, 8 + kName.size());
  if (term != ' ' && term != '/') {
    return false;
  }
  for (std::size_t i = 8 + kName.size() + 1; i < 8 + 16; ++i) {
    if (byte_at(b, i) != ' ') {
      return false;
    }
  }
  return true;
}

std::string lower_ascii(std::string_view s) {
  std::string out{s};
  for (char& c : out) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
  }
  return out;
}

}  // namespace

std::string_view to_string(MagicType type) noexcept {
  switch (type) {
    case MagicType::Unknown:
      return "unknown data";
    case MagicType::Empty:
      return "an empty file";
    case MagicType::DebPackage:
      return "a Debian package";
    case MagicType::ArArchive:
      return "an ar archive";
    case MagicType::Tar:
      return "an uncompressed tar archive";
    case MagicType::Zstd:
      return "zstd-compressed data";
    case MagicType::Xz:
      return "xz-compressed data";
    case MagicType::Gzip:
      return "gzip-compressed data";
    case MagicType::Bzip2:
      return "bzip2-compressed data";
    case MagicType::Lz4:
      return "lz4-compressed data";
    case MagicType::Lzip:
      return "lzip-compressed data";
    case MagicType::Compress:
      return "compress(1) data";
    case MagicType::Lrzip:
      return "lrzip-compressed data";
    case MagicType::Lzop:
      return "lzop-compressed data";
    case MagicType::Elf:
      return "an ELF executable or shared object";
    case MagicType::Script:
      return "an interpreter script";
    case MagicType::Png:
      return "a PNG image";
    case MagicType::Jpeg:
      return "a JPEG image";
    case MagicType::Gif:
      return "a GIF image";
    case MagicType::Pdf:
      return "a PDF document";
    case MagicType::Zip:
      return "a ZIP archive";
    case MagicType::Webp:
      return "a WebP image";
  }
  return "unknown data";
}

bool is_elf_header(std::span<const std::byte> b) noexcept {
  if (!starts_with(b, 0, {0x7f, 'E', 'L', 'F'}) || b.size() < 7) {
    return false;
  }
  const auto cls = byte_at(b, 4);
  const auto data = byte_at(b, 5);
  const auto version = byte_at(b, 6);
  return (cls == 1 || cls == 2) && (data == 1 || data == 2) && version == 1;
}

std::optional<std::size_t> find_embedded_elf(std::span<const std::byte> b,
                                             std::size_t from) noexcept {
  if (b.size() < 7) {
    return std::nullopt;
  }
  for (std::size_t i = from; i + 7 <= b.size(); ++i) {
    if (byte_at(b, i) == 0x7f && is_elf_header(b.subspan(i))) {
      return i;
    }
  }
  return std::nullopt;
}

MagicType identify_magic(std::span<const std::byte> b) noexcept {
  if (b.empty()) {
    return MagicType::Empty;
  }
  if (starts_with_text(b, 0, "!<arch>\n")) {
    return is_deb_header(b) ? MagicType::DebPackage : MagicType::ArArchive;
  }
  if (starts_with(b, 0, {0x28, 0xb5, 0x2f, 0xfd})) {
    return MagicType::Zstd;
  }
  // zstd skippable frame: 0x184D2A5? little-endian (pzstd and friends).
  if (b.size() >= 4 && (byte_at(b, 0) & 0xf0U) == 0x50U && byte_at(b, 1) == 0x2a &&
      byte_at(b, 2) == 0x4d && byte_at(b, 3) == 0x18) {
    return MagicType::Zstd;
  }
  if (starts_with(b, 0, {0xfd, '7', 'z', 'X', 'Z', 0x00})) {
    return MagicType::Xz;
  }
  if (starts_with(b, 0, {0x1f, 0x8b})) {
    return MagicType::Gzip;
  }
  if (starts_with_text(b, 0, "BZh") && b.size() >= 4 && byte_at(b, 3) >= '1' &&
      byte_at(b, 3) <= '9') {
    return MagicType::Bzip2;
  }
  if (starts_with(b, 0, {0x04, 0x22, 0x4d, 0x18})) {
    return MagicType::Lz4;
  }
  if (starts_with_text(b, 0, "LZIP")) {
    return MagicType::Lzip;
  }
  if (starts_with(b, 0, {0x1f, 0x9d})) {
    return MagicType::Compress;
  }
  if (starts_with_text(b, 0, "LRZI")) {
    return MagicType::Lrzip;
  }
  if (starts_with(b, 0, {0x89, 'L', 'Z', 'O', 0x00, 0x0d, 0x0a, 0x1a, 0x0a})) {
    return MagicType::Lzop;
  }
  if (is_elf_header(b)) {
    return MagicType::Elf;
  }
  // POSIX "ustar\0" / GNU "ustar  \0" at offset 257.
  if (starts_with_text(b, 257, "ustar") && b.size() >= 263 &&
      (byte_at(b, 262) == 0x00 || byte_at(b, 262) == ' ')) {
    return MagicType::Tar;
  }
  if (starts_with(b, 0, {0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})) {
    return MagicType::Png;
  }
  if (starts_with(b, 0, {0xff, 0xd8, 0xff})) {
    return MagicType::Jpeg;
  }
  if (starts_with_text(b, 0, "GIF87a") || starts_with_text(b, 0, "GIF89a")) {
    return MagicType::Gif;
  }
  if (starts_with_text(b, 0, "%PDF-")) {
    return MagicType::Pdf;
  }
  if (starts_with(b, 0, {'P', 'K', 0x03, 0x04}) || starts_with(b, 0, {'P', 'K', 0x05, 0x06})) {
    return MagicType::Zip;
  }
  if (starts_with_text(b, 0, "RIFF") && starts_with_text(b, 8, "WEBP")) {
    return MagicType::Webp;
  }
  if (starts_with_text(b, 0, "#!")) {
    return MagicType::Script;
  }
  return MagicType::Unknown;
}

ContentKind classify_content(std::span<const std::byte> head, std::uint64_t total_size) noexcept {
  if (total_size == 0) {
    return ContentKind::Empty;
  }
  if (is_elf_header(head)) {
    return ContentKind::Elf;
  }
  if (starts_with_text(head, 0, "#!")) {
    return ContentKind::Script;
  }
  return ContentKind::Data;
}

bool is_data_format(MagicType type) noexcept {
  switch (type) {
    case MagicType::Png:
    case MagicType::Jpeg:
    case MagicType::Gif:
    case MagicType::Pdf:
    case MagicType::Zip:
    case MagicType::Webp:
      return true;
    default:
      return false;
  }
}

std::optional<Compression> compression_for_magic(MagicType type) noexcept {
  switch (type) {
    case MagicType::Tar:
      return Compression::None;
    case MagicType::Zstd:
      return Compression::Zstd;
    case MagicType::Xz:
      return Compression::Xz;
    case MagicType::Gzip:
      return Compression::Gzip;
    case MagicType::Bzip2:
      return Compression::Bzip2;
    case MagicType::Lz4:
      return Compression::Lz4;
    case MagicType::Lzip:
      return Compression::Lzip;
    case MagicType::Compress:
      return Compression::Compress;
    default:
      return std::nullopt;
  }
}

std::optional<Compression> arch_compression_from_name(std::string_view filename) noexcept {
  constexpr std::string_view kPkgTar = ".pkg.tar";
  const auto pos = filename.rfind(kPkgTar);
  if (pos == std::string_view::npos) {
    return std::nullopt;
  }
  const std::string_view suffix = filename.substr(pos + kPkgTar.size());
  constexpr std::array<std::pair<std::string_view, Compression>, 8> kMap{{
      {"", Compression::None},
      {".zst", Compression::Zstd},
      {".xz", Compression::Xz},
      {".gz", Compression::Gzip},
      {".bz2", Compression::Bzip2},
      {".lz4", Compression::Lz4},
      {".lz", Compression::Lzip},
      {".Z", Compression::Compress},
  }};
  for (const auto& [ext, c] : kMap) {
    if (suffix == ext) {
      return c;
    }
  }
  return std::nullopt;
}

std::optional<Compression> deb_member_compression(std::string_view name,
                                                  std::string_view stem) noexcept {
  if (!name.starts_with(stem)) {
    return std::nullopt;
  }
  const std::string_view rest = name.substr(stem.size());
  const bool is_data = stem == "data";
  if (rest == ".tar") {
    return Compression::None;
  }
  if (rest == ".tar.gz") {
    return Compression::Gzip;
  }
  if (rest == ".tar.xz") {
    return Compression::Xz;
  }
  if (rest == ".tar.zst") {
    return Compression::Zstd;
  }
  if (is_data && rest == ".tar.bz2") {
    return Compression::Bzip2;
  }
  if (is_data && rest == ".tar.lzma") {
    return Compression::Lzma;
  }
  return std::nullopt;
}

bool extension_implies_data(std::string_view path) noexcept {
  const auto slash = path.rfind('/');
  const std::string_view base = slash == std::string_view::npos ? path : path.substr(slash + 1);
  const auto dot = base.rfind('.');
  if (dot == std::string_view::npos || dot == 0 || dot + 1 >= base.size()) {
    return false;
  }
  // Numeric extensions are deliberately excluded: "libfoo.so.1" is an ELF.
  static constexpr std::array<std::string_view, 50> kDataExtensions = {
      "txt",  "md",   "rst",   "text", "log", "conf", "cfg",  "ini",   "json", "xml",
      "yaml", "yml",  "toml",  "csv",  "tsv", "html", "htm",  "css",   "svg",  "png",
      "jpg",  "jpeg", "gif",   "bmp",  "ico", "webp", "tif",  "tiff",  "pdf",  "mo",
      "po",   "pot",  "gz",    "xz",   "bz2", "zst",  "lz4",  "zip",   "tar",  "ttf",
      "otf",  "woff", "woff2", "wav",  "mp3", "ogg",  "flac", "patch", "diff", "desktop"};
  const std::string ext = lower_ascii(base.substr(dot + 1));
  return std::find(kDataExtensions.begin(), kDataExtensions.end(), ext) != kDataExtensions.end();
}

Result<ArtifactIdentity> identify_package(std::span<const std::byte> head, ArtifactKind declared,
                                          std::string_view artifact_name) {
  const MagicType magic = identify_magic(head);
  const std::string name{artifact_name};
  if (magic == MagicType::Empty) {
    return fail(ErrorCode::ContainerMalformed, name + ": empty file");
  }
  if (magic == MagicType::Lrzip || magic == MagicType::Lzop) {
    return fail(ErrorCode::ContainerUnsupported,
                name + ": " + std::string(to_string(magic)) +
                    " cannot be decompressed in-process; refusing to analyse it");
  }
  ArtifactIdentity id;
  id.magic = magic;
  switch (declared) {
    case ArtifactKind::DebPackage:
      if (magic == MagicType::DebPackage) {
        id.format = PackageFormat::Deb;
        return id;
      }
      if (magic == MagicType::ArArchive) {
        return fail(ErrorCode::ContainerMalformed,
                    name + ": ar archive whose first member is not 'debian-binary'");
      }
      return fail(ErrorCode::ContainerMalformed,
                  "CONT-MAGIC-001: " + name +
                      " is named like a Debian package but its header identifies " +
                      std::string(to_string(magic)));
    case ArtifactKind::ArchPackage:
      if (const auto c = compression_for_magic(magic); c.has_value()) {
        id.format = PackageFormat::Arch;
        id.compression = *c;
        return id;
      }
      return fail(ErrorCode::ContainerMalformed,
                  "CONT-MAGIC-001: " + name +
                      " is named like an Arch package but its header identifies " +
                      std::string(to_string(magic)));
    case ArtifactKind::Pkgbuild:
    case ArtifactKind::PackageDiff:
      break;
  }
  return fail(ErrorCode::InternalInvariant, "identify_package called for a non-package artifact");
}

Result<UniqueFd> open_pkgbuild(int target_fd, bool target_is_directory,
                               const fs::path& display_path) {
  UniqueFd fd;
  if (target_is_directory) {
    fd.reset(
        ::openat(target_fd, "PKGBUILD", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY));
    if (!fd) {
      const int err = errno;
      if (err == ELOOP || err == ENXIO || err == EISDIR) {
        return fail(ErrorCode::ContainerMalformed,
                    display_path.string() +
                        ": PKGBUILD must be a regular file, not a symlink, directory or device");
      }
      if (err == ENOENT) {
        return fail(ErrorCode::ContainerMalformed, display_path.string() + ": PKGBUILD is missing");
      }
      if (err == EACCES || err == EPERM) {
        return fail(ErrorCode::IoPermissionDenied,
                    display_path.string() +
                        ": the unprivileged worker cannot read PKGBUILD; make the build "
                        "directory readable or run as its owner");
      }
      return fail(Error::from_errno(ErrorCode::IoOpenFailed, "open " + display_path.string(), err));
    }
  } else {
    fd.reset(::fcntl(target_fd, F_DUPFD_CLOEXEC, 0));
    if (!fd) {
      return fail(Error::from_errno(ErrorCode::IoOpenFailed, "dup PKGBUILD descriptor", errno));
    }
  }
  struct stat st {};
  if (::fstat(fd.get(), &st) != 0) {
    return fail(
        Error::from_errno(ErrorCode::IoReadFailed, "fstat " + display_path.string(), errno));
  }
  if (!S_ISREG(st.st_mode)) {
    return fail(ErrorCode::ContainerMalformed,
                display_path.string() +
                    ": PKGBUILD must be a regular file, not a symlink, directory or device");
  }
  const int flags = ::fcntl(fd.get(), F_GETFL);
  if (flags < 0 || ::fcntl(fd.get(), F_SETFL, flags & ~O_NONBLOCK) != 0) {
    return fail(
        Error::from_errno(ErrorCode::IoOpenFailed, "fcntl " + display_path.string(), errno));
  }
  return fd;
}

Result<void> require_text_pkgbuild(std::span<const std::byte> head, const fs::path& display_path) {
  const MagicType magic = identify_magic(head);
  if (magic != MagicType::Unknown && magic != MagicType::Script && magic != MagicType::Empty) {
    return fail(ErrorCode::ContainerMalformed, "CONT-MAGIC-001: " + display_path.string() + " is " +
                                                   std::string(to_string(magic)) +
                                                   ", not a PKGBUILD shell script");
  }
  if (std::any_of(head.begin(), head.end(), [](std::byte b) { return b == std::byte{0}; })) {
    return fail(ErrorCode::ContainerMalformed,
                display_path.string() + ": PKGBUILD contains NUL bytes; it is not a text file");
  }
  return ok();
}

}  // namespace packguard::ingestion
