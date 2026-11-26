// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include <packguard/core/file_io.hpp>
#include <packguard/sandbox/worker_manager.hpp>

namespace packguard::sandbox {
namespace fs = std::filesystem;

namespace {

constexpr int kMaxRemovalDepth = 64;

struct DirCloser {
  void operator()(DIR* d) const noexcept {
    if (d != nullptr) {
      static_cast<void>(::closedir(d));
    }
  }
};

Result<std::vector<std::string>> list_names(int dir_fd) {
  UniqueFd dup{::fcntl(dir_fd, F_DUPFD_CLOEXEC, 0)};
  if (!dup) {
    return fail(Error::from_errno(ErrorCode::IoReadFailed, "dup workspace directory", errno));
  }
  std::unique_ptr<DIR, DirCloser> dir{::fdopendir(dup.get())};
  if (!dir) {
    return fail(Error::from_errno(ErrorCode::IoReadFailed, "fdopendir workspace directory", errno));
  }
  static_cast<void>(dup.release());
  ::rewinddir(dir.get());
  std::vector<std::string> names;
  for (;;) {
    errno = 0;
    const struct dirent* ent = ::readdir(dir.get());
    if (ent == nullptr) {
      if (errno != 0) {
        return fail(Error::from_errno(ErrorCode::IoReadFailed, "readdir workspace", errno));
      }
      return names;
    }
    const std::string_view n{ent->d_name};
    if (n != "." && n != "..") {
      names.emplace_back(n);
    }
  }
}

Result<void> remove_impl(int parent_fd, const std::string& name, int depth) {
  struct stat st {};
  if (::fstatat(parent_fd, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
    if (errno == ENOENT) {
      return ok();
    }
    return fail(Error::from_errno(ErrorCode::IoWriteFailed, "stat workspace entry " + name, errno));
  }
  if (!S_ISDIR(st.st_mode)) {
    if (::unlinkat(parent_fd, name.c_str(), 0) != 0 && errno != ENOENT) {
      return fail(
          Error::from_errno(ErrorCode::IoWriteFailed, "unlink workspace entry " + name, errno));
    }
    return ok();
  }
  if (depth > kMaxRemovalDepth) {
    return fail(ErrorCode::IoWriteFailed, "workspace nesting too deep to remove safely");
  }
  UniqueFd fd{::openat(parent_fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
  if (!fd && errno == EACCES) {
    // A compromised worker may have revoked its own permissions on a
    // directory. Restore them through an O_PATH handle (which never follows
    // a symlink and needs no read permission), then open it again.
    UniqueFd handle{
        ::openat(parent_fd, name.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
    if (handle) {
      const std::string proc = "/proc/self/fd/" + std::to_string(handle.get());
      static_cast<void>(::chmod(proc.c_str(), S_IRWXU));
      fd.reset(::openat(parent_fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    }
  }
  if (!fd) {
    if (errno == ENOENT) {
      return ok();
    }
    return fail(
        Error::from_errno(ErrorCode::IoWriteFailed, "open workspace directory " + name, errno));
  }
  static_cast<void>(::fchmod(fd.get(), S_IRWXU));
  auto names = list_names(fd.get());
  if (!names) {
    return fail(std::move(names).error());
  }
  std::optional<Error> first_error;
  for (const std::string& child : *names) {
    if (auto r = remove_impl(fd.get(), child, depth + 1); !r && !first_error.has_value()) {
      first_error = std::move(r).error();
    }
  }
  fd.reset();
  if (::unlinkat(parent_fd, name.c_str(), AT_REMOVEDIR) != 0 && errno != ENOENT) {
    if (!first_error.has_value()) {
      first_error =
          Error::from_errno(ErrorCode::IoWriteFailed, "remove workspace directory " + name, errno);
    }
  }
  if (first_error.has_value()) {
    return fail(std::move(*first_error));
  }
  return ok();
}

bool is_directory(const char* path) noexcept {
  struct stat st {};
  return ::stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

}  // namespace

fs::path default_workspace_base() {
  if (::geteuid() == 0) {
    return is_directory("/var/tmp") ? fs::path("/var/tmp") : fs::path("/tmp");
  }
  if (const char* tmp = std::getenv("TMPDIR");
      tmp != nullptr && tmp[0] == '/' && is_directory(tmp)) {
    return fs::path(tmp);
  }
  return fs::path("/tmp");
}

Result<void> remove_tree_at(int dir_fd, const std::string& name) {
  if (name.empty() || name == "." || name == ".." || name.find('/') != std::string::npos) {
    return fail(ErrorCode::InternalInvariant, "remove_tree_at: invalid entry name");
  }
  return remove_impl(dir_fd, name, 0);
}

Workspace::Workspace(fs::path root, UniqueFd base_fd, std::string name, UniqueFd root_fd,
                     UniqueFd ingest_fd) noexcept
    : root_(std::move(root)),
      base_fd_(std::move(base_fd)),
      name_(std::move(name)),
      root_fd_(std::move(root_fd)),
      ingest_fd_(std::move(ingest_fd)),
      active_(true) {}

Workspace::Workspace(Workspace&& other) noexcept
    : root_(std::move(other.root_)),
      base_fd_(std::move(other.base_fd_)),
      name_(std::move(other.name_)),
      root_fd_(std::move(other.root_fd_)),
      ingest_fd_(std::move(other.ingest_fd_)),
      active_(other.active_) {
  other.active_ = false;
}

Workspace& Workspace::operator=(Workspace&& other) noexcept {
  if (this != &other) {
    if (active_) {
      static_cast<void>(remove());
    }
    root_ = std::move(other.root_);
    base_fd_ = std::move(other.base_fd_);
    name_ = std::move(other.name_);
    root_fd_ = std::move(other.root_fd_);
    ingest_fd_ = std::move(other.ingest_fd_);
    active_ = other.active_;
    other.active_ = false;
  }
  return *this;
}

Workspace::~Workspace() {
  if (active_) {
    static_cast<void>(remove());
  }
}

Result<void> Workspace::remove() {
  if (!active_) {
    return ok();
  }
  active_ = false;
  ingest_fd_.reset();
  root_fd_.reset();
  return remove_tree_at(base_fd_.get(), name_);
}

Result<Workspace> Workspace::create(const fs::path& base, const std::optional<Identity>& owner) {
  auto base_fd = open_directory(base);
  if (!base_fd) {
    return fail(ErrorCode::SandboxSetupFailed, "cannot open workspace base directory " +
                                                   base.string() + ": " +
                                                   base_fd.error().describe());
  }
  std::string tmpl = (base / "packguard-XXXXXX").string();
  if (::mkdtemp(tmpl.data()) == nullptr) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed,
                                  "create workspace in " + base.string(), errno));
  }
  const fs::path root{tmpl};
  std::string name = root.filename().string();
  // From here on the directory exists: remove it on any failure.
  struct Cleanup {
    int base;
    const std::string& name;
    bool armed{true};
    ~Cleanup() {
      if (armed) {
        static_cast<void>(remove_tree_at(base, name));
      }
    }
  } cleanup{base_fd->get(), name};

  UniqueFd root_fd{
      ::openat(base_fd->get(), name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
  if (!root_fd) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "open workspace " + tmpl, errno));
  }
  struct stat st {};
  if (::fstat(root_fd.get(), &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != ::geteuid() ||
      (st.st_mode & 0077) != 0 || ::fchmod(root_fd.get(), 0700) != 0) {
    return fail(ErrorCode::SandboxSetupFailed,
                "workspace " + tmpl + " is not a private directory owned by this process");
  }
  if (::mkdirat(root_fd.get(), "ingest", 0700) != 0) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "create workspace/ingest", errno));
  }
  UniqueFd ingest_fd{
      ::openat(root_fd.get(), "ingest", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
  if (!ingest_fd) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "open workspace/ingest", errno));
  }
  if (::fchmod(ingest_fd.get(), 0700) != 0) {  // independent of the umask
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "chmod workspace/ingest", errno));
  }
  if (owner.has_value() && ::fchown(ingest_fd.get(), owner->uid, owner->gid) != 0) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed,
                                  "chown workspace to worker user '" + owner->user + "'", errno));
  }
  cleanup.armed = false;
  return Workspace{root, std::move(*base_fd), std::move(name), std::move(root_fd),
                   std::move(ingest_fd)};
}

}  // namespace packguard::sandbox
