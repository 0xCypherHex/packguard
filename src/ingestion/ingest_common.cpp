// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <archive.h>
#include <archive_entry.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <limits>
#include <string>
#include <utility>

#include "ingestion/ingest_detail.hpp"

namespace packguard::ingestion {

// --- Byte sources -------------------------------------------------------------

Result<std::size_t> FdByteSource::read(std::span<std::byte> dst) {
  for (;;) {
    const ssize_t n = ::read(fd_, dst.data(), dst.size());
    if (n >= 0) {
      return static_cast<std::size_t>(n);
    }
    if (errno != EINTR) {
      return fail(Error::from_errno(ErrorCode::IoReadFailed, "read artifact", errno));
    }
  }
}

Result<std::size_t> MemoryByteSource::read(std::span<std::byte> dst) {
  const std::size_t n = std::min(dst.size(), data_.size() - offset_);
  std::copy_n(data_.begin() + static_cast<std::ptrdiff_t>(offset_), n, dst.begin());
  offset_ += n;
  return n;
}

namespace detail {

namespace {

constexpr std::array<std::byte, 65536> kZeros{};

std::string human_bytes(std::uint64_t n) {
  return std::to_string(n) + " bytes";
}

// "123.4" for 1234/10, without floating point.
std::string ratio_text(std::uint64_t numerator, std::uint64_t denominator) {
  const std::uint64_t tenths =
      numerator / denominator * 10 + (numerator % denominator) * 10 / denominator;
  return std::to_string(tenths / 10) + "." + std::to_string(tenths % 10);
}

std::uint64_t saturating_add(std::uint64_t a, std::uint64_t b) noexcept {
  return b > std::numeric_limits<std::uint64_t>::max() - a
             ? std::numeric_limits<std::uint64_t>::max()
             : a + b;
}

}  // namespace

Unexpected<Error> malformed(std::string_view where, std::string_view what) {
  return fail(ErrorCode::ContainerMalformed, std::string(where) + ": " + std::string(what));
}

std::uint32_t next_index(const PackageManifest& manifest) noexcept {
  return static_cast<std::uint32_t>(manifest.entries.size());
}

// --- ExtractionBudget -----------------------------------------------------------

void ExtractionBudget::add_compressed(std::uint64_t bytes) noexcept {
  compressed_ = saturating_add(compressed_, bytes);
}

std::uint64_t ExtractionBudget::uncompressed() const noexcept {
  return std::max(saturating_add(finished_streams_, current_stream_), payload_);
}

Result<void> ExtractionBudget::update_stream(std::uint64_t position, std::string_view where) {
  current_stream_ = std::max(current_stream_, position);
  return check(where);
}

void ExtractionBudget::close_stream() noexcept {
  finished_streams_ = saturating_add(finished_streams_, current_stream_);
  current_stream_ = 0;
}

Result<void> ExtractionBudget::add_plain(std::uint64_t bytes, std::string_view where) {
  compressed_ = saturating_add(compressed_, bytes);
  current_stream_ = saturating_add(current_stream_, bytes);
  return check(where);
}

Result<void> ExtractionBudget::reserve_payload(std::uint64_t declared, std::string_view where) {
  payload_ = saturating_add(payload_, declared);
  return check(where);
}

Result<void> ExtractionBudget::count_entry() {
  ++entries_;
  if (entries_ > kMaxManifestEntries) {
    return fail(ErrorCode::ContainerLimitExceeded,
                "container has more than " + std::to_string(kMaxManifestEntries) + " members");
  }
  return ok();
}

Result<void> ExtractionBudget::check(std::string_view where) {
  const std::uint64_t produced = uncompressed();
  if (produced > limits_.max_extracted_bytes) {
    if (mode_ == BudgetMode::Directory) {
      return fail(ErrorCode::ContainerLimitExceeded,
                  std::string(where) + ": build directory contents exceed max_extracted_bytes (" +
                      human_bytes(produced) + " > " + human_bytes(limits_.max_extracted_bytes) +
                      ")");
    }
    return fail(ErrorCode::ContainerDecompressionBomb,
                "CONT-BOMB-001: " + std::string(where) +
                    ": decompressed size exceeds max_extracted_bytes (" + human_bytes(produced) +
                    " > " + human_bytes(limits_.max_extracted_bytes) + "); extraction aborted");
  }
  // The ratio is measured on bytes actually decompressed so far. Declared
  // member sizes only count towards the absolute limit above: a large file's
  // header legitimately arrives long before its compressed data is read.
  const std::uint64_t decompressed = saturating_add(finished_streams_, current_stream_);
  if (mode_ == BudgetMode::Archive && decompressed >= kRatioEnforcementFloorBytes) {
    const std::uint64_t input = std::max<std::uint64_t>(compressed_, 1);
    const std::uint64_t allowed = input * limits_.max_compression_ratio;  // <= 6.4e14
    if (decompressed > allowed) {
      return fail(ErrorCode::ContainerDecompressionBomb,
                  "CONT-BOMB-001: " + std::string(where) +
                      ": compression ratio exceeds max_compression_ratio (" +
                      ratio_text(decompressed, input) + ":1 > " +
                      std::to_string(limits_.max_compression_ratio) + ":1 after " +
                      human_bytes(decompressed) + " decompressed from " + human_bytes(compressed_) +
                      "); extraction aborted");
    }
  }
  return ok();
}

// --- SourceInput -------------------------------------------------------------

Result<std::size_t> SourceInput::pull(std::span<std::byte> dst) {
  auto n = source_.read(dst);
  if (!n) {
    return n;
  }
  if (*n > dst.size()) {
    return fail(ErrorCode::InternalInvariant, "byte source returned more data than requested");
  }
  if (auto r = hasher_.update(dst.first(*n)); !r) {
    return fail(std::move(r).error());
  }
  budget_.add_compressed(*n);
  return n;
}

Result<std::span<const std::byte>> SourceInput::peek(std::size_t n) {
  while (head_.size() < n) {
    const std::size_t want = std::min(n - head_.size(), buffer_.size());
    auto got = pull(std::span<std::byte>(buffer_.data(), want));
    if (!got) {
      return fail(std::move(got).error());
    }
    if (*got == 0) {
      break;
    }
    head_.insert(head_.end(), buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(*got));
  }
  return std::span<const std::byte>(head_.data(), std::min(n, head_.size()));
}

Result<std::span<const std::byte>> SourceInput::next_chunk(struct archive* reader) {
  if (track_stream_ && reader != nullptr) {
    const la_int64_t pos = archive_filter_bytes(reader, 0);
    if (auto r = budget_.update_stream(pos < 0 ? 0U : static_cast<std::uint64_t>(pos), label_);
        !r) {
      return fail(std::move(r).error());
    }
  }
  if (!head_replay_done_) {
    head_replay_done_ = true;
    if (head_served_ < head_.size()) {
      const std::size_t from = head_served_;
      head_served_ = head_.size();
      return std::span<const std::byte>(head_.data() + from, head_.size() - from);
    }
  }
  auto n = pull(buffer_);
  if (!n) {
    return fail(std::move(n).error());
  }
  return std::span<const std::byte>(buffer_.data(), *n);
}

Result<void> SourceInput::drain() {
  head_replay_done_ = true;
  for (;;) {
    auto n = pull(buffer_);
    if (!n) {
      return fail(std::move(n).error());
    }
    if (*n == 0) {
      return ok();
    }
  }
}

// --- MemberInput ---------------------------------------------------------------

Result<std::span<const std::byte>> MemberInput::next_chunk(struct archive* reader) {
  if (reader != nullptr) {
    const la_int64_t pos = archive_filter_bytes(reader, 0);
    if (auto r = budget_.update_stream(pos < 0 ? 0U : static_cast<std::uint64_t>(pos), label_);
        !r) {
      return fail(std::move(r).error());
    }
  }
  auto n = outer_.read_data(buffer_, label_);
  if (!n) {
    return fail(std::move(n).error());
  }
  return std::span<const std::byte>(buffer_.data(), *n);
}

// --- PayloadRecorder ------------------------------------------------------------

PayloadRecorder::PayloadRecorder(BlobWriter& writer, std::uint64_t declared_size,
                                 std::size_t capture_limit) noexcept
    : writer_(writer), declared_(declared_size), capture_limit_(capture_limit) {}

Result<void> PayloadRecorder::init() {
  auto h = Sha256Hasher::create();
  if (!h) {
    return fail(std::move(h).error());
  }
  hasher_.emplace(std::move(*h));
  head_.reserve(kMagicProbeBytes);
  return ok();
}

Result<void> PayloadRecorder::absorb(std::span<const std::byte> data) {
  if (auto r = hasher_->update(data); !r) {
    return r;
  }
  if (head_.size() < kMagicProbeBytes) {
    const std::size_t take = std::min(kMagicProbeBytes - head_.size(), data.size());
    head_.insert(head_.end(), data.begin(), data.begin() + static_cast<std::ptrdiff_t>(take));
  }
  if (capture_limit_ > 0 && !capture_overflow_) {
    if (data.size() > capture_limit_ - captured_.size()) {
      capture_overflow_ = true;
    } else {
      captured_.append(reinterpret_cast<const char*>(data.data()), data.size());
    }
  }
  position_ += data.size();
  return ok();
}

Result<void> PayloadRecorder::absorb_zeros(std::uint64_t count) {
  while (count > 0) {
    const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(count, kZeros.size()));
    if (auto r = absorb(std::span<const std::byte>(kZeros.data(), n)); !r) {
      return r;
    }
    count -= n;
  }
  return ok();
}

Result<void> PayloadRecorder::write(std::uint64_t offset, std::span<const std::byte> data,
                                    std::string_view where) {
  if (offset < position_) {
    return malformed(where, "overlapping or out-of-order data blocks");
  }
  if (offset > declared_ || data.size() > declared_ - offset) {
    return malformed(where, "member data extends beyond its declared size");
  }
  if (offset > position_) {
    if (auto r = absorb_zeros(offset - position_); !r) {
      return r;
    }
  }
  if (data.empty()) {
    return ok();
  }
  if (auto r = writer_.write_at(offset, data); !r) {
    return r;
  }
  return absorb(data);
}

Result<PayloadRecorder::Outcome> PayloadRecorder::finish(std::string_view where) {
  if (position_ < declared_) {
    if (auto r = absorb_zeros(declared_ - position_); !r) {
      return fail(std::move(r).error());
    }
  }
  if (auto r = writer_.finish(declared_); !r) {
    return fail(std::move(r).error());
  }
  auto digest = hasher_->finalize();
  if (!digest) {
    return fail(std::move(digest).error());
  }
  Outcome out;
  out.sha256 = *digest;
  out.content = classify_content(head_, declared_);
  if (capture_limit_ > 0) {
    if (capture_overflow_) {
      return malformed(where, "metadata file exceeds " + std::to_string(capture_limit_) + " bytes");
    }
    out.captured = std::move(captured_);
  }
  return out;
}

// --- Roles ---------------------------------------------------------------------

EntryRole classify_role(EntryStream stream, const NormalizedPath& np) noexcept {
  if (np.escapes || np.path.empty() || np.path.find('/') != std::string::npos) {
    return EntryRole::Payload;
  }
  const std::string_view name = np.path;
  switch (stream) {
    case EntryStream::DebControl: {
      constexpr std::array<std::string_view, 7> kMeta = {
          "control", "md5sums", "conffiles", "shlibs", "symbols", "triggers", "templates"};
      constexpr std::array<std::string_view, 5> kScripts = {"preinst", "postinst", "prerm",
                                                            "postrm", "config"};
      if (std::find(kMeta.begin(), kMeta.end(), name) != kMeta.end()) {
        return EntryRole::Metadata;
      }
      if (std::find(kScripts.begin(), kScripts.end(), name) != kScripts.end()) {
        return EntryRole::Script;
      }
      return EntryRole::Payload;
    }
    case EntryStream::ArchPackage: {
      constexpr std::array<std::string_view, 4> kMeta = {".PKGINFO", ".BUILDINFO", ".MTREE",
                                                         ".CHANGELOG"};
      if (std::find(kMeta.begin(), kMeta.end(), name) != kMeta.end()) {
        return EntryRole::Metadata;
      }
      return name == ".INSTALL" ? EntryRole::Script : EntryRole::Payload;
    }
    case EntryStream::BuildDirectory:
      if (name == "PKGBUILD") {
        return EntryRole::MetadataAndScript;
      }
      if (name == ".SRCINFO") {
        return EntryRole::Metadata;
      }
      if (name.size() > 8 && name.ends_with(".install")) {
        return EntryRole::Script;
      }
      return EntryRole::Payload;
    case EntryStream::DebData:
      return EntryRole::Payload;
  }
  return EntryRole::Payload;
}

std::optional<std::string_view> IngestState::captured_file(std::string_view path) const {
  for (const auto& [name, content] : captured) {
    if (name == path) {
      return std::string_view{content};
    }
  }
  return std::nullopt;
}

void IngestState::add_role(std::uint32_t index, EntryRole role) {
  if (role == EntryRole::Metadata || role == EntryRole::MetadataAndScript) {
    manifest.metadata_files.push_back(index);
  }
  if (role == EntryRole::Script || role == EntryRole::MetadataAndScript) {
    manifest.script_entries.push_back(index);
  }
}

// --- Tar streams ------------------------------------------------------------------

// Extended attributes arrive as pax records (SCHILY.xattr.* / LIBARCHIVE.xattr.*),
// which libarchive exposes on the entry. Only security.capability matters
// for installation: extractors that restore xattrs make it a file capability.
// It is decoded here, inside the sandbox, and recorded for Worker B.
Result<void> record_capability(struct archive_entry* ae, ManifestEntry& e, std::string_view where) {
  const int count = archive_entry_xattr_reset(ae);
  if (count <= 0) {
    return ok();
  }
  if (count > static_cast<int>(kMaxXattrsPerMember)) {
    return malformed(where, "member carries more than " + std::to_string(kMaxXattrsPerMember) +
                                " extended attributes");
  }
  for (;;) {
    const char* name = nullptr;
    const void* value = nullptr;
    size_t size = 0;
    if (archive_entry_xattr_next(ae, &name, &value, &size) != ARCHIVE_OK) {
      break;
    }
    if (name == nullptr || std::string_view(name) != kCapabilityXattrName) {
      continue;
    }
    if (e.type != EntryType::Regular && e.type != EntryType::Hardlink) {
      continue;  // the kernel honours file capabilities on regular files only
    }
    const std::span<const std::byte> bytes =
        value == nullptr ? std::span<const std::byte>{}
                         : std::span<const std::byte>(static_cast<const std::byte*>(value), size);
    const FileCapability decoded = decode_file_capability(bytes);
    e.capability =
        e.capability.has_value() ? merge_file_capabilities(*e.capability, decoded) : decoded;
  }
  return ok();
}

Result<ManifestEntry> describe_entry(struct archive_entry* ae, EntryStream stream,
                                     std::string_view label) {
  ManifestEntry e;
  e.stream = stream;
  const char* name = archive_entry_pathname(ae);
  if (name == nullptr || name[0] == '\0') {
    return malformed(label, "member without a name");
  }
  e.path = name;
  if (e.path.size() > kMaxEntryPathBytes) {
    return malformed(label,
                     "member name longer than " + std::to_string(kMaxEntryPathBytes) + " bytes");
  }
  const std::string where = std::string(label) + " member '" + e.path.substr(0, 256) + "'";

  if (const char* hardlink = archive_entry_hardlink(ae); hardlink != nullptr) {
    e.type = EntryType::Hardlink;
    e.link_target = hardlink;
  } else {
    switch (archive_entry_filetype(ae)) {
      case AE_IFREG:
        e.type = EntryType::Regular;
        break;
      case AE_IFDIR:
        e.type = EntryType::Directory;
        break;
      case AE_IFLNK: {
        e.type = EntryType::Symlink;
        const char* target = archive_entry_symlink(ae);
        if (target != nullptr) {
          e.link_target = target;
        }
        break;
      }
      case AE_IFCHR:
        e.type = EntryType::CharDevice;
        break;
      case AE_IFBLK:
        e.type = EntryType::BlockDevice;
        break;
      case AE_IFIFO:
        e.type = EntryType::Fifo;
        break;
      case AE_IFSOCK:
        e.type = EntryType::Socket;
        break;
      default:
        return malformed(where, "member of unknown type");
    }
  }
  if (e.type == EntryType::Symlink || e.type == EntryType::Hardlink) {
    if (e.link_target.empty()) {
      return malformed(where, "link without a target");
    }
    if (e.link_target.size() > kMaxLinkTargetBytes) {
      return malformed(where,
                       "link target longer than " + std::to_string(kMaxLinkTargetBytes) + " bytes");
    }
  }
  e.mode = static_cast<std::uint32_t>(archive_entry_perm(ae)) & kMaxEntryMode;
  const la_int64_t uid = archive_entry_uid(ae);
  const la_int64_t gid = archive_entry_gid(ae);
  if (uid < 0 || gid < 0 || uid > std::numeric_limits<std::uint32_t>::max() ||
      gid > std::numeric_limits<std::uint32_t>::max()) {
    return malformed(where, "owner or group id out of range");
  }
  e.uid = static_cast<std::uint32_t>(uid);
  e.gid = static_cast<std::uint32_t>(gid);
  if (e.type == EntryType::CharDevice || e.type == EntryType::BlockDevice) {
    const auto major = archive_entry_rdevmajor(ae);
    const auto minor = archive_entry_rdevminor(ae);
    if (major > std::numeric_limits<std::uint32_t>::max() ||
        minor > std::numeric_limits<std::uint32_t>::max()) {
      return malformed(where, "device number out of range");
    }
    e.device_major = static_cast<std::uint32_t>(major);
    e.device_minor = static_cast<std::uint32_t>(minor);
  }
  if (e.type == EntryType::Regular) {
    const la_int64_t size = archive_entry_size(ae);
    if (size < 0) {
      return malformed(where, "negative member size");
    }
    e.size = static_cast<std::uint64_t>(size);
  }
  if (auto r = record_capability(ae, e, where); !r) {
    return fail(std::move(r).error());
  }
  return e;
}

Result<void> ingest_tar_entries(ArchiveReader& reader, EntryStream stream, std::string_view label,
                                IngestState& state,
                                std::span<const std::string_view> capture_paths) {
  for (;;) {
    auto header = reader.next_header(label);
    if (!header) {
      return fail(std::move(header).error());
    }
    if (*header == nullptr) {
      return ok();
    }
    if (auto r = state.budget.count_entry(); !r) {
      return r;
    }
    if (auto r = state.budget.update_stream(reader.uncompressed_position(), label); !r) {
      return r;
    }
    auto described = describe_entry(*header, stream, label);
    if (!described) {
      return fail(std::move(described).error());
    }
    ManifestEntry entry = std::move(*described);
    const std::uint32_t index = next_index(state.manifest);
    const NormalizedPath np = normalize_member_path(entry.path);
    const EntryRole role = classify_role(stream, np);
    const std::string where = std::string(label) + " member '" + entry.path.substr(0, 256) + "'";

    if (entry.type == EntryType::Regular) {
      if (auto r = state.budget.reserve_payload(entry.size, where); !r) {
        return r;
      }
      const bool capture = (role == EntryRole::Metadata || role == EntryRole::MetadataAndScript) &&
                           std::find(capture_paths.begin(), capture_paths.end(),
                                     std::string_view{np.path}) != capture_paths.end();
      auto writer = state.sink.create(index);
      if (!writer) {
        return fail(std::move(writer).error());
      }
      PayloadRecorder recorder(**writer, entry.size, capture ? kMaxMetadataFileBytes : 0U);
      if (auto r = recorder.init(); !r) {
        return r;
      }
      for (;;) {
        auto block = reader.read_block(where);
        if (!block) {
          return fail(std::move(block).error());
        }
        if (auto r = state.budget.update_stream(reader.uncompressed_position(), where); !r) {
          return r;
        }
        if (block->eof) {
          break;
        }
        if (auto r = recorder.write(block->offset, block->data, where); !r) {
          return r;
        }
      }
      auto outcome = recorder.finish(where);
      if (!outcome) {
        return fail(std::move(outcome).error());
      }
      entry.sha256 = outcome->sha256;
      entry.content = outcome->content;
      entry.has_blob = true;
      if (capture && outcome->captured.has_value()) {
        auto it = std::find_if(state.captured.begin(), state.captured.end(),
                               [&](const auto& p) { return p.first == np.path; });
        if (it != state.captured.end()) {
          it->second = std::move(*outcome->captured);  // last occurrence wins, as on extraction
        } else {
          state.captured.emplace_back(np.path, std::move(*outcome->captured));
        }
      }
    } else {
      if (auto r = reader.skip_data(where); !r) {
        return r;
      }
      if (auto r = state.budget.update_stream(reader.uncompressed_position(), where); !r) {
        return r;
      }
    }
    state.manifest.entries.push_back(std::move(entry));
    state.add_role(index, role);
  }
}

Result<PayloadRecorder::Outcome> store_buffer(BlobSink& sink, std::uint32_t index,
                                              std::string_view content, std::string_view where) {
  auto writer = sink.create(index);
  if (!writer) {
    return fail(std::move(writer).error());
  }
  PayloadRecorder recorder(**writer, content.size(), 0);
  if (auto r = recorder.init(); !r) {
    return fail(std::move(r).error());
  }
  const auto bytes = std::as_bytes(std::span<const char>(content.data(), content.size()));
  if (auto r = recorder.write(0, bytes, where); !r) {
    return fail(std::move(r).error());
  }
  return recorder.finish(where);
}

Result<void> finalize_manifest(IngestState& state, SourceInput* source, Sha256Hasher* hasher,
                               const IngestOptions& options) {
  PackageManifest& m = state.manifest;
  if (source != nullptr && hasher != nullptr) {
    if (auto r = source->drain(); !r) {
      return r;
    }
    auto digest = hasher->finalize();
    if (!digest) {
      return fail(std::move(digest).error());
    }
    m.artifact_sha256 = *digest;
  }
  if (options.expected_sha256.has_value() && *options.expected_sha256 != m.artifact_sha256) {
    return fail(ErrorCode::ContainerMalformed,
                options.artifact_name +
                    ": artifact content changed between hashing and analysis (SHA-256 "
                    "mismatch); refusing to bind findings to different bytes");
  }
  m.compressed_bytes = state.budget.compressed();
  m.uncompressed_bytes = state.budget.uncompressed();
  m.elf_candidates.clear();
  for (std::size_t i = 0; i < m.entries.size(); ++i) {
    if (m.entries[i].type == EntryType::Regular && m.entries[i].content == ContentKind::Elf) {
      m.elf_candidates.push_back(static_cast<std::uint32_t>(i));
    }
  }
  return validate_manifest(m, options.limits.max_extracted_bytes);
}

}  // namespace detail

// --- Entry points ----------------------------------------------------------------

namespace {

Result<void> check_artifact_name(const std::string& name) {
  if (name.empty() || name.size() > kMaxArtifactNameBytes || name.find('/') != std::string::npos ||
      name.find('\0') != std::string::npos) {
    return fail(ErrorCode::InternalInvariant, "invalid artifact name for ingestion");
  }
  return ok();
}

}  // namespace

Result<PackageManifest> ingest_package(ByteSource& source, const IngestOptions& options,
                                       BlobSink& sink) {
  if (options.kind != ArtifactKind::DebPackage && options.kind != ArtifactKind::ArchPackage) {
    return fail(ErrorCode::InternalInvariant, "ingest_package called for a non-package artifact");
  }
  if (auto r = check_artifact_name(options.artifact_name); !r) {
    return fail(std::move(r).error());
  }
  PackageManifest manifest;
  manifest.artifact_name = options.artifact_name;
  detail::ExtractionBudget budget(options.limits, detail::BudgetMode::Archive);
  auto hasher = Sha256Hasher::create();
  if (!hasher) {
    return fail(std::move(hasher).error());
  }
  detail::SourceInput input(source, budget, *hasher);
  auto head = input.peek(kMagicProbeBytes);
  if (!head) {
    return fail(std::move(head).error());
  }
  auto identity = identify_package(*head, options.kind, options.artifact_name);
  if (!identity) {
    return fail(std::move(identity).error());
  }
  manifest.format = identity->format;
  detail::IngestState state(manifest, sink, budget);
  Result<void> read = identity->format == PackageFormat::Deb
                          ? detail::read_deb(input, options, state)
                          : detail::read_arch(input, options, state, identity->compression);
  if (!read) {
    return fail(std::move(read).error());
  }
  if (auto r = detail::finalize_manifest(state, &input, &*hasher, options); !r) {
    return fail(std::move(r).error());
  }
  return manifest;
}

}  // namespace packguard::ingestion
