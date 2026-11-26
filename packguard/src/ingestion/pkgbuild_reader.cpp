// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// PKGBUILD build-directory reader (runs inside Worker A only).
//
// The directory is walked with descriptor-relative system calls only
// (openat/fstatat/readlinkat with O_NOFOLLOW / AT_SYMLINK_NOFOLLOW), so a
// symlink can never redirect the walk outside the build directory. Regular
// files are copied into blobs; symlinks, FIFOs, sockets and devices are only
// recorded and never opened. Each opened file is re-checked against the
// inode seen by fstatat, so swapping entries during the walk fails closed.

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <memory>
#include <string>
#include <vector>

#include <packguard/core/file_io.hpp>

#include "ingestion/ingest_detail.hpp"

namespace packguard::ingestion {

namespace {

using detail::IngestState;
using detail::malformed;

constexpr std::size_t kCopyChunk = std::size_t{64} * 1024U;

struct DirCloser {
  void operator()(DIR* d) const noexcept {
    if (d != nullptr) {
      static_cast<void>(::closedir(d));
    }
  }
};

Error access_error(int err, const std::string& path) {
  if (err == EACCES || err == EPERM) {
    return Error{ErrorCode::IoPermissionDenied,
                 "'" + path +
                     "': the unprivileged analysis worker cannot read it; make the build "
                     "directory readable or run packguard as its owner"};
  }
  if (err == ENOENT || err == ENOTDIR || err == ELOOP) {
    return Error{ErrorCode::ContainerMalformed,
                 "'" + path + "': build directory changed while it was being analysed"};
  }
  return Error::from_errno(ErrorCode::IoReadFailed, "'" + path + "'", err);
}

bool same_inode(const struct stat& a, const struct stat& b) noexcept {
  return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

class BuildDirWalker {
 public:
  BuildDirWalker(IngestState& state, std::string_view pkgbuild, const struct stat& pkgbuild_stat)
      : state_(state), pkgbuild_(pkgbuild), pkgbuild_stat_(pkgbuild_stat) {}

  [[nodiscard]] bool saw_pkgbuild() const noexcept { return saw_pkgbuild_; }

  Result<void> walk(int dir_fd, const std::string& prefix, std::size_t depth) {
    if (depth > kMaxBuildDirectoryDepth) {
      return fail(ErrorCode::ContainerLimitExceeded,
                  "'" + prefix + "': build directory nesting exceeds " +
                      std::to_string(kMaxBuildDirectoryDepth) + " levels");
    }
    auto names = list(dir_fd, prefix);
    if (!names) {
      return fail(std::move(names).error());
    }
    for (const std::string& name : *names) {
      if (auto r = state_.budget.count_entry(); !r) {
        return r;
      }
      std::string path = prefix.empty() ? name : prefix + "/" + name;
      if (path.size() > kMaxEntryPathBytes) {
        return malformed("build directory",
                         "path longer than " + std::to_string(kMaxEntryPathBytes) + " bytes");
      }
      struct stat st {};
      if (::fstatat(dir_fd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return fail(access_error(errno, path));
      }
      if (auto r = add(dir_fd, name, std::move(path), st, depth); !r) {
        return r;
      }
    }
    return ok();
  }

 private:
  Result<std::vector<std::string>> list(int dir_fd, const std::string& display) {
    UniqueFd dup{::fcntl(dir_fd, F_DUPFD_CLOEXEC, 0)};
    if (!dup) {
      return fail(Error::from_errno(ErrorCode::IoOpenFailed, "dup directory descriptor", errno));
    }
    std::unique_ptr<DIR, DirCloser> dir{::fdopendir(dup.get())};
    if (!dir) {
      return fail(access_error(errno, display.empty() ? std::string(".") : display));
    }
    static_cast<void>(dup.release());  // now owned by `dir`
    std::vector<std::string> names;
    for (;;) {
      errno = 0;
      const struct dirent* ent = ::readdir(dir.get());
      if (ent == nullptr) {
        if (errno != 0) {
          return fail(access_error(errno, display.empty() ? std::string(".") : display));
        }
        break;
      }
      const std::string_view n{ent->d_name};
      if (n == "." || n == "..") {
        continue;
      }
      if (names.size() >= kMaxManifestEntries) {
        return fail(ErrorCode::ContainerLimitExceeded, "build directory has too many entries");
      }
      names.emplace_back(n);
    }
    std::sort(names.begin(), names.end());
    return names;
  }

  Result<void> add(int dir_fd, const std::string& name, std::string path, const struct stat& st,
                   std::size_t depth) {
    ManifestEntry e;
    e.stream = EntryStream::BuildDirectory;
    e.path = std::move(path);
    e.mode = static_cast<std::uint32_t>(st.st_mode) & kMaxEntryMode;
    e.uid = st.st_uid;
    e.gid = st.st_gid;
    const std::uint32_t index = detail::next_index(state_.manifest);
    UniqueFd subdir;

    if (S_ISREG(st.st_mode)) {
      e.type = EntryType::Regular;
      if (auto r = copy_regular(dir_fd, name, e, st, index, depth); !r) {
        return r;
      }
    } else if (S_ISDIR(st.st_mode)) {
      e.type = EntryType::Directory;
      subdir.reset(::openat(dir_fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
      if (!subdir) {
        return fail(access_error(errno, e.path));
      }
      struct stat again {};
      if (::fstat(subdir.get(), &again) != 0 || !same_inode(st, again)) {
        return fail(access_error(ENOENT, e.path));
      }
    } else if (S_ISLNK(st.st_mode)) {
      e.type = EntryType::Symlink;
      std::array<char, kMaxLinkTargetBytes + 1> buf{};
      const ssize_t n = ::readlinkat(dir_fd, name.c_str(), buf.data(), buf.size());
      if (n < 0) {
        return fail(access_error(errno, e.path));
      }
      if (n == 0 || static_cast<std::size_t>(n) > kMaxLinkTargetBytes) {
        return malformed(e.path, "symlink target is empty or too long");
      }
      e.link_target.assign(buf.data(), static_cast<std::size_t>(n));
    } else if (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)) {
      e.type = S_ISCHR(st.st_mode) ? EntryType::CharDevice : EntryType::BlockDevice;
      e.device_major = static_cast<std::uint32_t>(major(st.st_rdev));
      e.device_minor = static_cast<std::uint32_t>(minor(st.st_rdev));
    } else if (S_ISFIFO(st.st_mode)) {
      e.type = EntryType::Fifo;
    } else if (S_ISSOCK(st.st_mode)) {
      e.type = EntryType::Socket;
    } else {
      return malformed(e.path, "unknown file type");
    }

    const detail::EntryRole role = depth == 0 ? detail::classify_role(EntryStream::BuildDirectory,
                                                                      normalize_member_path(e.path))
                                              : detail::EntryRole::Payload;
    const std::string sub_prefix = e.path;
    state_.manifest.entries.push_back(std::move(e));
    state_.add_role(index, role);
    if (subdir) {
      return walk(subdir.get(), sub_prefix, depth + 1);
    }
    return ok();
  }

  Result<void> copy_regular(int dir_fd, const std::string& name, ManifestEntry& e,
                            const struct stat& st, std::uint32_t index, std::size_t depth) {
    if (st.st_size < 0) {
      return malformed(e.path, "negative file size");
    }
    if (depth == 0 && name == "PKGBUILD") {
      if (!same_inode(st, pkgbuild_stat_)) {
        return fail(access_error(ENOENT, e.path));
      }
      saw_pkgbuild_ = true;
      if (auto r = state_.budget.reserve_payload(pkgbuild_.size(), e.path); !r) {
        return r;
      }
      auto outcome = detail::store_buffer(state_.sink, index, pkgbuild_, e.path);
      if (!outcome) {
        return fail(std::move(outcome).error());
      }
      e.size = pkgbuild_.size();
      e.sha256 = outcome->sha256;
      e.content = outcome->content;
      e.has_blob = true;
      return ok();
    }

    UniqueFd fd{
        ::openat(dir_fd, name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)};
    if (!fd) {
      return fail(access_error(errno, e.path));
    }
    struct stat again {};
    if (::fstat(fd.get(), &again) != 0 || !S_ISREG(again.st_mode) || !same_inode(st, again)) {
      return fail(access_error(ENOENT, e.path));
    }
    const auto declared = static_cast<std::uint64_t>(again.st_size);
    if (auto r = state_.budget.reserve_payload(declared, e.path); !r) {
      return r;
    }
    auto writer = state_.sink.create(index);
    if (!writer) {
      return fail(std::move(writer).error());
    }
    detail::PayloadRecorder recorder(**writer, declared, 0);
    if (auto r = recorder.init(); !r) {
      return r;
    }
    std::vector<std::byte> buf(kCopyChunk);
    std::uint64_t pos = 0;
    for (;;) {
      const ssize_t n = ::read(fd.get(), buf.data(), buf.size());
      if (n < 0) {
        if (errno == EINTR) {
          continue;
        }
        return fail(access_error(errno, e.path));
      }
      if (n == 0) {
        break;
      }
      const auto got = static_cast<std::size_t>(n);
      if (auto r = state_.budget.add_plain(got, e.path); !r) {
        return r;
      }
      if (got > declared - pos) {
        return fail(access_error(ENOENT, e.path));  // grew while being copied
      }
      if (auto r = recorder.write(pos, std::span<const std::byte>(buf.data(), got), e.path); !r) {
        return r;
      }
      pos += got;
    }
    if (pos != declared) {
      return fail(access_error(ENOENT, e.path));  // shrank while being copied
    }
    auto outcome = recorder.finish(e.path);
    if (!outcome) {
      return fail(std::move(outcome).error());
    }
    e.size = declared;
    e.sha256 = outcome->sha256;
    e.content = outcome->content;
    e.has_blob = true;
    return ok();
  }

  IngestState& state_;
  std::string_view pkgbuild_;
  struct stat pkgbuild_stat_;
  bool saw_pkgbuild_{false};
};

}  // namespace

Result<PackageManifest> ingest_pkgbuild(int target_fd, bool target_is_directory,
                                        const IngestOptions& options, BlobSink& sink) {
  if (options.kind != ArtifactKind::Pkgbuild) {
    return fail(ErrorCode::InternalInvariant, "ingest_pkgbuild called for a package artifact");
  }
  const std::string& name = options.artifact_name;
  if (name.empty() || name.size() > kMaxArtifactNameBytes || name.find('/') != std::string::npos) {
    return fail(ErrorCode::InternalInvariant, "invalid artifact name for ingestion");
  }
  PackageManifest manifest;
  manifest.format = PackageFormat::Pkgbuild;
  manifest.compression = Compression::None;
  manifest.artifact_name = name;
  detail::ExtractionBudget budget(options.limits, detail::BudgetMode::Directory);
  IngestState state(manifest, sink, budget);

  const std::string display = target_is_directory ? name + "/PKGBUILD" : name;
  auto pkgbuild_fd = open_pkgbuild(target_fd, target_is_directory, display);
  if (!pkgbuild_fd) {
    return fail(std::move(pkgbuild_fd).error());
  }
  struct stat pst {};
  if (::fstat(pkgbuild_fd->get(), &pst) != 0) {
    return fail(Error::from_errno(ErrorCode::IoReadFailed, "fstat " + display, errno));
  }
  auto content = read_fd_bounded(pkgbuild_fd->get(), kMaxPkgbuildBytes, display);
  if (!content) {
    Error e = std::move(content).error();
    if (e.code == ErrorCode::IoTooLarge) {
      e.code = ErrorCode::ContainerLimitExceeded;
    }
    return fail(std::move(e));
  }
  if (auto r = budget.add_plain(content->size(), display); !r) {
    return fail(std::move(r).error());
  }
  const auto bytes = std::as_bytes(std::span<const char>(content->data(), content->size()));
  if (auto r =
          require_text_pkgbuild(bytes.first(std::min(bytes.size(), kMagicProbeBytes)), display);
      !r) {
    return fail(std::move(r).error());
  }
  if (content->find('\0') != std::string::npos) {
    return malformed(display, "PKGBUILD contains NUL bytes; it is not a text file");
  }
  auto digest = sha256_buffer(*content);
  if (!digest) {
    return fail(std::move(digest).error());
  }
  manifest.artifact_sha256 = *digest;

  if (target_is_directory) {
    BuildDirWalker walker(state, *content, pst);
    if (auto r = walker.walk(target_fd, "", 0); !r) {
      return fail(std::move(r).error());
    }
    if (!walker.saw_pkgbuild()) {
      return malformed(display, "PKGBUILD changed while the build directory was being analysed");
    }
  } else {
    ManifestEntry e;
    e.stream = EntryStream::BuildDirectory;
    e.type = EntryType::Regular;
    e.path = "PKGBUILD";
    e.mode = static_cast<std::uint32_t>(pst.st_mode) & kMaxEntryMode;
    e.uid = pst.st_uid;
    e.gid = pst.st_gid;
    if (auto r = budget.reserve_payload(content->size(), display); !r) {
      return fail(std::move(r).error());
    }
    auto outcome = detail::store_buffer(sink, 0, *content, display);
    if (!outcome) {
      return fail(std::move(outcome).error());
    }
    e.size = content->size();
    e.sha256 = outcome->sha256;
    e.content = outcome->content;
    e.has_blob = true;
    manifest.entries.push_back(std::move(e));
    state.add_role(0, detail::EntryRole::MetadataAndScript);
  }

  manifest.metadata = parse_pkgbuild_metadata(*content);
  if (auto r = detail::finalize_manifest(state, nullptr, nullptr, options); !r) {
    return fail(std::move(r).error());
  }
  return manifest;
}

}  // namespace packguard::ingestion
