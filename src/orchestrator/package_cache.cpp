// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <memory>
#include <set>
#include <string>
#include <utility>

#include <packguard/core/artifact.hpp>
#include <packguard/core/file_io.hpp>
#include <packguard/diff/version_compare.hpp>
#include <packguard/orchestrator/package_cache.hpp>
#include <packguard/rules/policy.hpp>

namespace packguard::orchestrator {
namespace fs = std::filesystem;

namespace {

constexpr std::size_t kMaxCmdlineBytes = 2 * 1024 * 1024;
constexpr std::size_t kMaxParentOperands = 4096;
constexpr std::size_t kMaxPacmanVersionBytes = 256;

struct DirCloser {
  void operator()(DIR* d) const noexcept {
    if (d != nullptr) {
      static_cast<void>(::closedir(d));
    }
  }
};
using DirHandle = std::unique_ptr<DIR, DirCloser>;

// Entry names of `dir` (no "." / ".."); ENOENT is an empty listing.
Result<std::vector<std::string>> list_directory(const fs::path& dir) {
  std::vector<std::string> names;
  DirHandle d{::opendir(dir.c_str())};
  if (!d) {
    if (errno == ENOENT || errno == ENOTDIR) {
      return names;
    }
    return fail(Error::from_errno(ErrorCode::IoOpenFailed, "opendir " + dir.string(), errno));
  }
  for (;;) {
    errno = 0;
    const struct dirent* ent = ::readdir(d.get());
    if (ent == nullptr) {
      if (errno != 0) {
        return fail(Error::from_errno(ErrorCode::IoReadFailed, "readdir " + dir.string(), errno));
      }
      break;
    }
    const std::string_view name{ent->d_name};
    if (name == "." || name == "..") {
      continue;
    }
    names.emplace_back(name);
    if (names.size() > kMaxCacheDirectoryEntries) {
      return fail(
          ErrorCode::IoTooLarge,
          dir.string() + ": more than " + std::to_string(kMaxCacheDirectoryEntries) + " entries");
    }
  }
  std::sort(names.begin(), names.end());
  return names;
}

std::optional<std::string> read_link(const std::string& path) {
  std::array<char, PATH_MAX> buf{};
  const ssize_t n = ::readlink(path.c_str(), buf.data(), buf.size());
  if (n <= 0 || static_cast<std::size_t>(n) >= buf.size()) {
    return std::nullopt;
  }
  return std::string(buf.data(), static_cast<std::size_t>(n));
}

bool is_pacman_version_part(std::string_view s) noexcept {
  if (s.empty() || s.size() > kMaxPacmanVersionBytes) {
    return false;
  }
  return std::all_of(s.begin(), s.end(), [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
           c == '_' || c == '+' || c == ':' || c == '~';
  });
}

bool is_pacman_release(std::string_view s) noexcept {
  if (s.empty() || s.size() > 32) {
    return false;
  }
  return std::all_of(s.begin(), s.end(), [](char c) { return (c >= '0' && c <= '9') || c == '.'; });
}

// Splits "<name>-<a>-<b>[...]" from the right into `parts` trailing fields.
bool split_right(std::string_view stem, std::size_t parts, std::string_view& name,
                 std::vector<std::string_view>& fields) {
  fields.assign(parts, std::string_view{});
  for (std::size_t i = parts; i-- > 0;) {
    const auto dash = stem.rfind('-');
    if (dash == std::string_view::npos || dash == 0 || dash + 1 == stem.size()) {
      return false;
    }
    fields[i] = stem.substr(dash + 1);
    stem = stem.substr(0, dash);
  }
  name = stem;
  return true;
}

std::string package_label(std::string_view package, std::optional<std::string_view> version) {
  std::string out(package);
  if (version.has_value()) {
    out += ' ';
    out += *version;
  }
  return out;
}

bool same_file(const fs::path& a, const fs::path& b) {
  struct stat sa {};
  struct stat sb {};
  if (::stat(a.c_str(), &sa) != 0 || ::stat(b.c_str(), &sb) != 0) {
    return a == b;
  }
  return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

}  // namespace

// --- APT --------------------------------------------------------------------------------

std::string apt_quote(std::string_view text, std::string_view bad) {
  static constexpr std::string_view kHex = "0123456789abcdef";
  std::string out;
  out.reserve(text.size());
  for (const char c : text) {
    const auto u = static_cast<unsigned char>(c);
    if (bad.find(c) != std::string_view::npos || c == '%' || u <= 0x20U || u >= 0x7FU) {
      out += '%';
      out += kHex[u >> 4U];
      out += kHex[u & 0x0FU];
    } else {
      out += c;
    }
  }
  return out;
}

std::string apt_archive_filename(std::string_view package, std::string_view version,
                                 std::string_view architecture) {
  return apt_quote(package, "_:") + "_" + apt_quote(version, "_:") + "_" +
         apt_quote(architecture, "_:.") + ".deb";
}

std::optional<AptArchiveName> parse_apt_archive_filename(std::string_view filename) {
  constexpr std::string_view kDeb = ".deb";
  if (!filename.ends_with(kDeb) || filename.find('/') != std::string_view::npos) {
    return std::nullopt;
  }
  std::string_view stem = filename.substr(0, filename.size() - kDeb.size());
  const auto first = stem.find('_');
  const auto last = stem.rfind('_');
  if (first == std::string_view::npos || first == last) {
    return std::nullopt;
  }
  const auto name = apt_unquote(stem.substr(0, first));
  const auto version = apt_unquote(stem.substr(first + 1, last - first - 1));
  const auto arch = apt_unquote(stem.substr(last + 1));
  if (!name || !version || !arch || !rules::is_valid_package_name(*name) ||
      !is_valid_hook_version(*version) || !is_valid_hook_architecture(*arch)) {
    return std::nullopt;
  }
  return AptArchiveName{*name, *version, *arch};
}

// --- pacman ------------------------------------------------------------------------------

std::optional<PacmanFileName> parse_pacman_filename(std::string_view filename) {
  const auto kind = classify_package_filename(filename);
  if (!kind.has_value() || *kind != ArtifactKind::ArchPackage) {
    return std::nullopt;
  }
  const auto pos = filename.rfind(".pkg.tar");
  std::string_view name;
  std::vector<std::string_view> f;
  if (!split_right(filename.substr(0, pos), 3, name, f)) {
    return std::nullopt;
  }
  if (!rules::is_valid_package_name(name) || !is_pacman_version_part(f[0]) ||
      !is_pacman_release(f[1]) || !is_valid_hook_architecture(f[2])) {
    return std::nullopt;
  }
  return PacmanFileName{std::string(name), std::string(f[0]) + "-" + std::string(f[1]),
                        std::string(f[2])};
}

std::optional<std::pair<std::string, std::string>> parse_pacman_db_entry(std::string_view dirname) {
  std::string_view name;
  std::vector<std::string_view> f;
  if (!split_right(dirname, 2, name, f)) {
    return std::nullopt;
  }
  if (!rules::is_valid_package_name(name) || !is_pacman_version_part(f[0]) ||
      !is_pacman_release(f[1])) {
    return std::nullopt;
  }
  return std::pair{std::string(name), std::string(f[0]) + "-" + std::string(f[1])};
}

Result<std::optional<std::string>> pacman_installed_version(const fs::path& dbpath,
                                                            std::string_view package) {
  auto names = list_directory(dbpath / "local");
  if (!names) {
    return fail(std::move(names).error());
  }
  std::optional<std::string> found;
  std::size_t matches = 0;
  const std::string prefix = std::string(package) + "-";
  for (const std::string& entry : *names) {
    if (!entry.starts_with(prefix)) {
      continue;
    }
    const auto parsed = parse_pacman_db_entry(entry);
    if (parsed.has_value() && parsed->first == package) {
      found = parsed->second;
      ++matches;
    }
  }
  if (matches != 1) {
    return std::optional<std::string>{};  // not installed, or an ambiguous database
  }
  return found;
}

Result<std::vector<CachedPackage>> pacman_cached_packages(const std::vector<fs::path>& cache_dirs,
                                                          std::string_view package) {
  std::vector<CachedPackage> out;
  const std::string prefix = std::string(package) + "-";
  for (const fs::path& dir : cache_dirs) {
    auto names = list_directory(dir);
    if (!names) {
      return fail(std::move(names).error());
    }
    for (const std::string& entry : *names) {
      if (!entry.starts_with(prefix)) {
        continue;
      }
      auto parsed = parse_pacman_filename(entry);
      if (parsed.has_value() && parsed->package == package) {
        out.push_back(CachedPackage{dir / entry, std::move(*parsed)});
      }
    }
  }
  std::stable_sort(out.begin(), out.end(), [](const CachedPackage& a, const CachedPackage& b) {
    return diff::compare_arch_versions(a.name.version, b.name.version).value_or(0) > 0;
  });
  return out;
}

std::vector<std::string> pacman_file_operands(const std::vector<std::string>& argv) {
  // pacman options that take a value (pacman.c parsearg_*), long and short.
  static const std::set<std::string_view> kLongWithValue = {
      "dbpath",  "root", "cachedir",         "color",  "config",      "gpgdir",    "hookdir",
      "logfile", "arch", "assume-installed", "ignore", "ignoregroup", "overwrite", "print-format",
      "sysroot", "ask"};
  std::vector<std::string> out;
  bool operands_only = false;
  for (std::size_t i = 1; i < argv.size(); ++i) {
    const std::string& a = argv[i];
    if (!operands_only) {
      if (a == "--") {
        operands_only = true;
        continue;
      }
      if (a.starts_with("--")) {
        const std::string_view name = std::string_view(a).substr(2);
        if (name.find('=') == std::string_view::npos && kLongWithValue.count(name) != 0) {
          ++i;  // its value
        }
        continue;
      }
      if (a.size() > 1 && a.front() == '-') {
        for (std::size_t j = 1; j < a.size(); ++j) {
          if (a[j] == 'b' || a[j] == 'r') {  // --dbpath, --root
            if (j + 1 == a.size()) {
              ++i;  // the value is the next argument
            }
            break;  // otherwise the rest of the cluster is the value
          }
        }
        continue;
      }
    }
    if (a.find("://") != std::string::npos) {
      continue;  // downloaded into the cache by pacman
    }
    const auto kind = classify_package_filename(fs::path(a).filename().string());
    if (kind.has_value() && *kind == ArtifactKind::ArchPackage) {
      out.push_back(a);
      if (out.size() >= kMaxParentOperands) {
        break;
      }
    }
  }
  return out;
}

std::vector<fs::path> parent_pacman_package_files(pid_t parent) {
  std::vector<fs::path> out;
  if (parent <= 1) {
    return out;
  }
  const std::string proc = "/proc/" + std::to_string(parent);
  auto exe = read_link(proc + "/exe");
  if (!exe.has_value()) {
    return out;
  }
  constexpr std::string_view kDeleted = " (deleted)";
  if (exe->ends_with(kDeleted)) {
    exe->erase(exe->size() - kDeleted.size());
  }
  if (fs::path(*exe).filename() != "pacman") {
    return out;
  }
  const UniqueFd fd{::open((proc + "/cmdline").c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY)};
  if (!fd) {
    return out;
  }
  auto cmdline = read_fd_bounded(fd.get(), kMaxCmdlineBytes, proc + "/cmdline");
  const auto cwd = read_link(proc + "/cwd");
  if (!cmdline || !cwd.has_value() || cwd->empty() || cwd->front() != '/') {
    return out;
  }
  std::vector<std::string> argv;
  std::string_view rest = *cmdline;
  while (!rest.empty()) {
    const auto nul = rest.find('\0');
    argv.emplace_back(rest.substr(0, nul));
    if (nul == std::string_view::npos) {
      break;
    }
    rest.remove_prefix(nul + 1);
  }
  for (const std::string& operand : pacman_file_operands(argv)) {
    const fs::path p{operand};
    out.push_back((p.is_absolute() ? p : fs::path(*cwd) / p).lexically_normal());
  }
  return out;
}

// --- Baselines and upgrade plans --------------------------------------------------------

std::optional<std::string> untrusted_baseline_reason(const fs::path& path) {
  auto fd = open_regular_file(path, SymlinkPolicy::Refuse);
  if (!fd) {
    if (fd.error().code == ErrorCode::IoNotRegularFile) {
      return std::string("it is a symbolic link or not a regular file");
    }
    return "it cannot be opened (" + fd.error().describe() + ")";
  }
  auto info = stat_fd(fd->get(), path);
  if (!info) {
    return "it cannot be inspected (" + info.error().describe() + ")";
  }
  const uid_t euid = ::geteuid();
  if (info->owner != 0 && info->owner != euid) {
    return "it is owned by uid " + std::to_string(info->owner) + ", not root";
  }
  if ((info->mode & (S_IWGRP | S_IWOTH)) != 0) {
    return std::string("it is group- or world-writable");
  }
  const fs::path dir = path.has_parent_path() ? path.parent_path() : fs::path(".");
  struct stat st {};
  if (::stat(dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
    return "its directory " + dir.string() + " cannot be inspected";
  }
  if (st.st_uid != 0 && st.st_uid != euid) {
    return "its directory " + dir.string() + " is owned by uid " + std::to_string(st.st_uid) +
           ", not root";
  }
  if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
    return "its directory " + dir.string() + " is group- or world-writable";
  }
  return std::nullopt;
}

UpgradePlan plan_apt_target(const HookTarget& target, const HookTransaction& tx,
                            const AptPlanOptions& options) {
  UpgradePlan plan;
  plan.candidate = target.package_path.value_or(fs::path(target.raw));
  plan.label = plan.candidate.filename().string();
  if (!target.apt.has_value()) {
    plan.baseline_note = tx.apt_protocol >= 2 ? "the APT record has an unrecognised layout"
                                              : "APT protocol version 1 names no installed version";
    return plan;
  }
  const AptRecord& rec = *target.apt;
  plan.expected_package = rec.package;
  plan.label = package_label(rec.package, rec.new_version);
  if (!options.use_baseline) {
    plan.baseline_note = "baseline comparison is disabled (--no-baseline)";
    return plan;
  }
  if (!rec.old_version.has_value()) {
    plan.baseline_note = "fresh install";
    return plan;
  }
  if (rec.comparison == '=') {
    plan.baseline_note = "reinstall of the installed version " + *rec.old_version;
    return plan;
  }

  // Architectures under which APT may have stored the installed version.
  std::vector<std::string> arches;
  if (rec.old_architecture.has_value()) {
    arches.push_back(*rec.old_architecture);  // v3: known exactly
  } else {
    if (const auto name = parse_apt_archive_filename(plan.candidate.filename().string());
        name.has_value() && name->package == rec.package) {
      arches.push_back(name->architecture);
    }
    if (tx.apt_native_architecture.has_value()) {
      arches.push_back(*tx.apt_native_architecture);
    }
    arches.emplace_back("all");
    std::vector<std::string> unique;
    for (std::string& a : arches) {
      if (std::find(unique.begin(), unique.end(), a) == unique.end()) {
        unique.push_back(std::move(a));
      }
    }
    arches = std::move(unique);
  }

  for (const fs::path& dir : options.cache_dirs) {
    for (const std::string& arch : arches) {
      const fs::path path = dir / apt_archive_filename(rec.package, *rec.old_version, arch);
      struct stat lst {};
      if (::lstat(path.c_str(), &lst) != 0) {
        continue;
      }
      if (const auto reason = untrusted_baseline_reason(path); reason.has_value()) {
        // A cached file that exists but cannot be trusted is never compared
        // against; nor is another name tried instead.
        plan.baseline_note = "the cached copy " + path.string() +
                             " of the installed version is not trusted: " + *reason;
        return plan;
      }
      if (same_file(path, plan.candidate)) {
        plan.baseline_note = "the cached copy of the installed version is the candidate itself";
        return plan;
      }
      plan.baseline = UpgradeBaseline{path, rec.package, *rec.old_version, arch};
      return plan;
    }
  }
  plan.baseline_note = "no cached copy of the installed version " + *rec.old_version + " was found";
  return plan;
}

Result<std::vector<UpgradePlan>> plan_pacman_target(const HookTarget& target,
                                                    const PacmanPlanOptions& options) {
  // Candidates for the target, with the package name they claim.
  struct Candidate {
    fs::path path;
    std::optional<PacmanFileName> name;
  };
  std::vector<Candidate> candidates;
  std::optional<std::string> package = target.package_name;

  if (target.package_path.has_value()) {
    // An explicit file: analysed whatever its name; the name only helps to
    // find the installed version for a comparison.
    auto name = parse_pacman_filename(target.package_path->filename().string());
    if (name.has_value()) {
      package = name->package;
    }
    candidates.push_back(Candidate{*target.package_path, std::move(name)});
  }

  std::optional<std::string> installed;
  if (package.has_value()) {
    auto v = pacman_installed_version(options.dbpath, *package);
    if (!v) {
      return fail(std::move(v).error());
    }
    installed = std::move(*v);
  }
  std::vector<CachedPackage> cached;
  if (package.has_value()) {
    auto c = pacman_cached_packages(options.cache_dirs, *package);
    if (!c) {
      return fail(std::move(c).error());
    }
    cached = std::move(*c);
  }

  if (!target.package_path.has_value()) {
    const std::string& name = *target.package_name;
    // 1. Files on the parent `pacman -U` command line: exactly what pacman loads.
    for (const fs::path& p : options.parent_files) {
      auto parsed = parse_pacman_filename(p.filename().string());
      if (parsed.has_value() && parsed->package == name) {
        candidates.push_back(Candidate{p, std::move(parsed)});
      }
    }
    // 2. The package cache (sync operations download there first).
    if (candidates.empty()) {
      std::vector<const CachedPackage*> pick;
      if (installed.has_value()) {
        for (const CachedPackage& c : cached) {
          if (diff::compare_arch_versions(c.name.version, *installed).value_or(1) > 0) {
            pick.push_back(&c);
          }
        }
      }
      if (pick.empty()) {
        for (const CachedPackage& c : cached) {
          pick.push_back(&c);
        }
      }
      for (const CachedPackage* c : pick) {
        candidates.push_back(Candidate{c->path, c->name});
      }
    }
    if (candidates.empty()) {
      return fail(ErrorCode::CliUnsupportedArtifact,
                  "pacman target '" + name +
                      "': cannot locate the package file being installed (it is not named on "
                      "the pacman command line and no " +
                      name +
                      "-<version>-<arch>.pkg.tar* file is in the package cache); the "
                      "target cannot be verified");
    }
    if (candidates.size() > kMaxPacmanCandidatesPerTarget) {
      return fail(ErrorCode::CliUnsupportedArtifact,
                  "pacman target '" + name + "': " + std::to_string(candidates.size()) +
                      " cached package files could be the one being installed (at most " +
                      std::to_string(kMaxPacmanCandidatesPerTarget) +
                      "); clean the package cache (paccache -r) and retry");
    }
  }

  std::vector<UpgradePlan> plans;
  for (const Candidate& c : candidates) {
    UpgradePlan plan;
    plan.candidate = c.path;
    plan.expected_package = target.package_name;  // names only; explicit paths carry no claim
    plan.label = c.name.has_value() ? package_label(c.name->package, c.name->version)
                                    : c.path.filename().string();
    if (!options.use_baseline) {
      plan.baseline_note = "baseline comparison is disabled (--no-baseline)";
    } else if (!c.name.has_value()) {
      plan.baseline_note = "the file name does not follow <name>-<version>-<arch>.pkg.tar*";
    } else if (!installed.has_value()) {
      plan.baseline_note = "fresh install";
    } else if (c.name->version == *installed) {
      plan.baseline_note = "reinstall of the installed version " + *installed;
    } else {
      // The cached copy of the installed version, preferring the candidate's
      // architecture.
      const CachedPackage* base = nullptr;
      for (const CachedPackage& b : cached) {
        if (b.name.version == *installed &&
            (base == nullptr || b.name.architecture == c.name->architecture)) {
          base = &b;
        }
      }
      if (base == nullptr) {
        plan.baseline_note = "no cached copy of the installed version " + *installed + " was found";
      } else if (const auto reason = untrusted_baseline_reason(base->path); reason.has_value()) {
        plan.baseline_note = "the cached copy " + base->path.string() +
                             " of the installed version is not trusted: " + *reason;
      } else if (same_file(base->path, c.path)) {
        plan.baseline_note = "the cached copy of the installed version is the candidate itself";
      } else {
        plan.baseline =
            UpgradeBaseline{base->path, c.name->package, *installed, base->name.architecture};
      }
    }
    plans.push_back(std::move(plan));
  }
  return plans;
}

}  // namespace packguard::orchestrator
