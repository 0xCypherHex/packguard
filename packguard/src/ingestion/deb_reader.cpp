// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Debian binary package reader (runs inside Worker A only).
//
// Structure enforced (dpkg-deb(1), deb(5)):
//   "!<arch>\n"
//   debian-binary           "2.<minor>\n"                         (must be first)
//   [_* members]            ignored by dpkg
//   control.tar[.gz|.xz|.zst]
//   [_* members]
//   data.tar[.gz|.xz|.zst|.bz2|.lzma]
//   [_* members]
// Any other member, a duplicate, or a wrong order is ContainerMalformed: dpkg
// would refuse it, and a scanner that guesses differently from dpkg can be
// fooled into analysing something other than what gets installed.

#include <archive.h>
#include <archive_entry.h>

#include <array>
#include <string>

#include "ingestion/ingest_detail.hpp"

namespace packguard::ingestion::detail {

namespace {

constexpr std::size_t kMaxDebianBinaryBytes = 16;

Result<std::string> read_debian_binary(ArchiveReader& outer, std::string_view where) {
  std::array<std::byte, kMaxDebianBinaryBytes + 1> buf{};
  std::size_t total = 0;
  for (;;) {
    auto n = outer.read_data(std::span<std::byte>(buf).subspan(total), where);
    if (!n) {
      return fail(std::move(n).error());
    }
    if (*n == 0) {
      break;
    }
    total += *n;
    if (total > kMaxDebianBinaryBytes) {
      return malformed(where, "debian-binary member is too large");
    }
  }
  const std::string text(reinterpret_cast<const char*>(buf.data()), total);
  // "2.<digits>\n"
  if (text.size() < 4 || !text.starts_with("2.") || text.back() != '\n') {
    return malformed(where, "unsupported Debian package format version");
  }
  const std::string version = text.substr(0, text.size() - 1);
  for (std::size_t i = 2; i < version.size(); ++i) {
    if (version[i] < '0' || version[i] > '9') {
      return malformed(where, "unsupported Debian package format version");
    }
  }
  return version;
}

Result<void> read_member_tar(ArchiveReader& outer, const std::string& name, EntryStream stream,
                             Compression compression, IngestState& state,
                             std::span<const std::string_view> capture) {
  auto inner = ArchiveReader::create(ArchiveFormat::Tar, compression);
  if (!inner) {
    return fail(std::move(inner).error());
  }
  MemberInput input(outer, state.budget, name);
  if (auto r = inner->open(input, name); !r) {
    return r;
  }
  if (auto r = ingest_tar_entries(*inner, stream, name, state, capture); !r) {
    return r;
  }
  state.budget.close_stream();
  return ok();
}

}  // namespace

Result<void> read_deb(SourceInput& input, const IngestOptions& options, IngestState& state) {
  PackageManifest& m = state.manifest;
  const std::string& artifact = options.artifact_name;

  auto outer = ArchiveReader::create(ArchiveFormat::Ar, Compression::None);
  if (!outer) {
    return fail(std::move(outer).error());
  }
  if (auto r = outer->open(input, artifact); !r) {
    return r;
  }

  bool seen_control = false;
  bool seen_data = false;
  constexpr std::array<std::string_view, 1> kCaptureControl = {"control"};

  for (;;) {
    auto header = outer->next_header(artifact);
    if (!header) {
      return fail(std::move(header).error());
    }
    if (*header == nullptr) {
      break;
    }
    const char* raw_name = archive_entry_pathname(*header);
    const std::string name = raw_name == nullptr ? std::string{} : std::string{raw_name};
    if (name.empty() || name.size() > kMaxArMemberNameBytes ||
        name.find('/') != std::string::npos) {
      return malformed(artifact, "ar member with an empty, overlong or invalid name");
    }
    if (m.members.size() >= kMaxArMembers) {
      return malformed(artifact, "too many ar members");
    }
    const la_int64_t size = archive_entry_size(*header);
    ArMember member;
    member.name = name;
    member.size = size < 0 ? 0U : static_cast<std::uint64_t>(size);
    const std::string where = artifact + ": " + name;

    if (m.members.empty()) {
      if (name != "debian-binary") {
        return malformed(artifact, "first ar member must be 'debian-binary'");
      }
      auto version = read_debian_binary(*outer, where);
      if (!version) {
        return fail(std::move(version).error());
      }
      m.deb_format_version = std::move(*version);
      member.role = ArMemberRole::DebianBinary;
    } else if (name.starts_with("control.tar")) {
      if (seen_control || seen_data) {
        return malformed(where, seen_control ? "duplicate control member"
                                             : "control member after the data member");
      }
      const auto compression = deb_member_compression(name, "control");
      if (!compression.has_value()) {
        return malformed(where, "unsupported control member compression");
      }
      member.role = ArMemberRole::ControlTar;
      member.compression = *compression;
      if (auto r = read_member_tar(*outer, name, EntryStream::DebControl, *compression, state,
                                   kCaptureControl);
          !r) {
        return r;
      }
      seen_control = true;
    } else if (name.starts_with("data.tar")) {
      if (!seen_control || seen_data) {
        return malformed(
            where, seen_data ? "duplicate data member" : "data member before the control member");
      }
      const auto compression = deb_member_compression(name, "data");
      if (!compression.has_value()) {
        return malformed(where, "unsupported data member compression");
      }
      member.role = ArMemberRole::DataTar;
      member.compression = *compression;
      m.compression = *compression;
      if (auto r = read_member_tar(*outer, name, EntryStream::DebData, *compression, state, {});
          !r) {
        return r;
      }
      seen_data = true;
    } else if (name.starts_with("_")) {
      member.role = ArMemberRole::Ignored;
      if (auto r = outer->skip_data(where); !r) {
        return r;
      }
    } else {
      return malformed(where, "unexpected ar member (dpkg would reject this package)");
    }
    m.members.push_back(std::move(member));
  }

  if (m.members.empty()) {
    return malformed(artifact, "empty ar archive");
  }
  if (!seen_control) {
    return malformed(artifact, "missing control.tar member");
  }
  if (!seen_data) {
    return malformed(artifact, "missing data.tar member");
  }
  const auto control = state.captured_file("control");
  if (!control.has_value()) {
    return malformed(artifact, "control.tar has no regular 'control' file");
  }
  auto metadata = parse_deb_control(*control);
  if (!metadata) {
    return fail(std::move(metadata).error());
  }
  m.metadata = std::move(*metadata);
  return ok();
}

}  // namespace packguard::ingestion::detail
