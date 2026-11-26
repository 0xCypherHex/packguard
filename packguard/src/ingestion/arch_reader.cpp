// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Arch Linux package reader (runs inside Worker A only).
//
// A .pkg.tar.* is a single (optionally compressed) tar stream holding the
// metadata files .PKGINFO (required), .BUILDINFO, .MTREE, .CHANGELOG, the
// optional install scriptlet .INSTALL, and the payload. The decompressor is
// selected from the magic bytes; the file name suffix is only compared later
// (CONT-MAGIC-001).

#include <array>
#include <string>

#include "ingestion/ingest_detail.hpp"

namespace packguard::ingestion::detail {

Result<void> read_arch(SourceInput& input, const IngestOptions& options, IngestState& state,
                       Compression compression) {
  const std::string& artifact = options.artifact_name;
  auto reader = ArchiveReader::create(ArchiveFormat::Tar, compression);
  if (!reader) {
    return fail(std::move(reader).error());
  }
  input.set_track_stream(true, artifact);
  if (auto r = reader->open(input, artifact); !r) {
    return r;
  }
  constexpr std::array<std::string_view, 1> kCapture = {".PKGINFO"};
  if (auto r = ingest_tar_entries(*reader, EntryStream::ArchPackage, artifact, state, kCapture);
      !r) {
    return r;
  }
  state.budget.close_stream();
  input.set_track_stream(false, {});

  const auto pkginfo = state.captured_file(".PKGINFO");
  if (!pkginfo.has_value()) {
    return malformed(artifact, "package has no regular .PKGINFO file");
  }
  auto metadata = parse_pkginfo(*pkginfo);
  if (!metadata) {
    return fail(std::move(metadata).error());
  }
  state.manifest.metadata = std::move(*metadata);
  state.manifest.compression = compression;
  return ok();
}

}  // namespace packguard::ingestion::detail
