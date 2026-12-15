// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <packguard/analyzers/container_analyzer.hpp>
#include <packguard/core/unique_fd.hpp>
#include <packguard/ingestion/magic_bytes.hpp>

namespace packguard::analyzers {

using ingestion::ContentKind;
using ingestion::EntryStream;
using ingestion::EntryType;
using ingestion::ManifestEntry;
using ingestion::NormalizedPath;
using ingestion::PackageFormat;
using ingestion::PackageManifest;

// --- Blob sources ----------------------------------------------------------------

namespace {

Result<UniqueFd> open_blob(int dir_fd, std::uint32_t index) {
  const std::string name = ingestion::blob_name(index);
  UniqueFd fd{::openat(dir_fd, name.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NOCTTY)};
  if (!fd) {
    return fail(
        Error::from_errno(ErrorCode::InternalProtocol, "open workspace blob " + name, errno));
  }
  return fd;
}

Unexpected<Error> blob_mismatch(std::string_view what) {
  return fail(ErrorCode::InternalProtocol,
              "workspace does not match the package manifest: " + std::string(what));
}

}  // namespace

Result<std::uint64_t> DirectoryBlobSource::size(std::uint32_t index) {
  auto fd = open_blob(dir_fd_, index);
  if (!fd) {
    return fail(std::move(fd).error());
  }
  struct stat st {};
  if (::fstat(fd->get(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
    return blob_mismatch("blob is not a regular file");
  }
  return static_cast<std::uint64_t>(st.st_size);
}

Result<std::string> DirectoryBlobSource::read(std::uint32_t index, std::uint64_t offset,
                                              std::size_t max_bytes) {
  auto fd = open_blob(dir_fd_, index);
  if (!fd) {
    return fail(std::move(fd).error());
  }
  std::string out(max_bytes, '\0');
  std::size_t got = 0;
  while (got < max_bytes) {
    const std::uint64_t pos = offset + got;
    if (pos > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max())) {
      break;
    }
    const ssize_t n =
        ::pread(fd->get(), out.data() + got, max_bytes - got, static_cast<off_t>(pos));
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return fail(Error::from_errno(ErrorCode::InternalProtocol, "read workspace blob", errno));
    }
    if (n == 0) {
      break;
    }
    got += static_cast<std::size_t>(n);
  }
  out.resize(got);
  return out;
}

Result<std::uint64_t> MemoryBlobSource::size(std::uint32_t index) {
  const auto it = blobs_.find(index);
  if (it == blobs_.end()) {
    return blob_mismatch("blob missing");
  }
  return static_cast<std::uint64_t>(it->second.size());
}

Result<std::string> MemoryBlobSource::read(std::uint32_t index, std::uint64_t offset,
                                           std::size_t max_bytes) {
  const auto it = blobs_.find(index);
  if (it == blobs_.end()) {
    return blob_mismatch("blob missing");
  }
  if (offset >= it->second.size()) {
    return std::string{};
  }
  return it->second.substr(static_cast<std::size_t>(offset), max_bytes);
}

// --- Rules ------------------------------------------------------------------------

namespace {

struct RuleInfo {
  std::string_view id;
  Severity severity;
  std::string_view rationale;
  std::string_view remediation;
};

constexpr RuleInfo kZipSlip{
    kRuleZipSlip, Severity::Critical,
    "Archive member paths or symlinks that resolve outside the extraction root let a package "
    "overwrite arbitrary files when it is unpacked (\"Zip Slip\"), or plant links that later "
    "writes follow out of the package's own tree.",
    "Do not install this package. Legitimate packages use plain relative member names and never "
    "extract files through their own symlinks; rebuild it from trusted sources."};
constexpr RuleInfo kShadow{
    kRuleShadow, Severity::Critical,
    "The archive contains the same normalised path more than once. Extraction keeps only the "
    "later copy, so a reviewer or scanner that inspects the first copy is shown different "
    "content from what is installed (tar shadowing).",
    "Do not install this package. Legitimate build tools never emit duplicate members; obtain "
    "the package from its official source and compare checksums."};
constexpr RuleInfo kDevice{
    kRuleDevice, Severity::Critical,
    "Device nodes, FIFOs and sockets are never shipped by legitimate packages, and hardlinks "
    "that do not refer to an earlier member of the same archive can bind package paths to "
    "existing host files such as /etc/shadow.",
    "Do not install this package. Device nodes are created by udev at runtime, and hardlinks "
    "must only point at files contained in the package itself."};
constexpr RuleInfo kPolyglot{
    kRulePolyglot, Severity::High,
    "Executable content is hidden where only data belongs (documentation, icons, locales, "
    "fonts, ...) or embedded inside a file that presents itself as an image or document. This "
    "is a common way to smuggle a payload that a maintainer script later runs.",
    "Inspect the file and any script that references it. Executables belong in bin/ or lib/ "
    "directories under their real type."};
constexpr RuleInfo kMagic{
    kRuleMagic, Severity::High,
    "The file name extension contradicts the content identified by its magic bytes (for "
    "example an ELF executable named like a text, image or configuration file). Mislabelled "
    "files evade reviews and tools that trust extensions.",
    "Inspect the file. If it is not an intentional, documented part of the package, treat the "
    "package as tampered with."};
// 1.0.1 (C5): the same rule, reported as INFO for a configuration file under
// /etc whose "#!" line names a declarative configuration loader.
constexpr RuleInfo kMagicConfigLoader{
    kRuleMagic, Severity::Info,
    "The file is named like configuration and starts with a \"#!\" line, but the interpreter is "
    "a declarative configuration loader (for example `nft -f` for an nftables ruleset), which "
    "reads the file as data rather than running it as a program. Reported for visibility.",
    "Nothing to do if the file is the package's documented configuration; it is loaded by the "
    "named tool."};

// 1.0.1 (C5): interpreters that read a "#!" configuration file as
// declarative data. Closed list; an entry needs evidence from a distribution
// package (nftables ships /etc/nftables.conf with "#!/usr/sbin/nft -f").
// Shells, `env` and every other interpreter run code and stay HIGH.
constexpr std::array<std::string_view, 1> kDeclarativeConfigLoaders = {"nft"};

struct DataTree {
  std::string_view prefix;
  bool scripts_suspicious;  // false: example scripts are common here
};

constexpr std::array<DataTree, 18> kDataTrees{{
    {"usr/share/doc/", false},
    {"usr/include/", false},
    {"usr/share/man/", true},
    {"usr/share/info/", true},
    {"usr/share/locale/", true},
    {"usr/share/icons/", true},
    {"usr/share/pixmaps/", true},
    {"usr/share/fonts/", true},
    {"usr/share/licenses/", true},
    {"usr/share/mime/", true},
    {"usr/share/sounds/", true},
    {"usr/share/backgrounds/", true},
    {"usr/share/wallpapers/", true},
    {"usr/share/themes/", true},
    {"usr/share/metainfo/", true},
    {"usr/share/appdata/", true},
    {"usr/share/help/", true},
    {"usr/share/applications/", true},
}};

std::optional<DataTree> data_tree_of(std::string_view normalized) noexcept {
  for (const DataTree& t : kDataTrees) {
    if (normalized.starts_with(t.prefix)) {
      return t;
    }
  }
  return std::nullopt;
}

std::string clip(std::string_view s, std::size_t max = 1024) {
  if (s.size() <= max) {
    return std::string(s);
  }
  return std::string(s.substr(0, max)) + "...";
}

std::string squote(std::string_view s) {
  return "'" + clip(s) + "'";
}

class Collector {
 public:
  explicit Collector(const ContainerAnalysisOptions& options) : options_(options) {}

  void add(const RuleInfo& rule, Confidence confidence, std::string artifact_path,
           std::string evidence) {
    Finding f;
    f.rule_id = std::string(rule.id);
    f.category = Category::Container;
    f.severity = rule.severity;
    f.confidence = confidence;
    f.score_weight = 1.0;
    f.artifact_path = std::move(artifact_path);
    f.evidence = clip(evidence, kMaxEvidenceLength - 128);
    f.rationale = std::string(rule.rationale);
    f.remediation = std::string(rule.remediation);
    f.artifact_sha256 = options_.artifact_sha256;
    auto& bucket = by_rule_[f.rule_id];
    if (bucket.size() < kMaxFindingsPerRule) {
      bucket.push_back(std::move(f));
    } else {
      ++omitted_[bucket.front().rule_id];
    }
  }

  std::vector<Finding> take() {
    std::vector<Finding> out;
    for (auto& [rule, bucket] : by_rule_) {
      if (const auto it = omitted_.find(rule); it != omitted_.end() && !bucket.empty()) {
        bucket.back().evidence +=
            " [+" + std::to_string(it->second) + " more " + rule + " occurrences omitted]";
      }
      for (Finding& f : bucket) {
        out.push_back(std::move(f));
      }
    }
    return out;
  }

 private:
  const ContainerAnalysisOptions& options_;
  std::map<std::string, std::vector<Finding>> by_rule_;
  std::map<std::string, std::size_t> omitted_;
};

struct StreamState {
  std::unordered_map<std::string, std::vector<std::uint32_t>> seen;  // normalised path -> entries
  std::unordered_map<std::string, std::uint32_t> symlinks;           // normalised path -> entry
};

bool path_within(std::string_view path, std::string_view root) noexcept {
  return path == root ||
         (path.size() > root.size() && path.starts_with(root) && path[root.size()] == '/');
}

// 1.0.1 (C5): the basename of the interpreter named by a "#!" line when it
// is a declarative configuration loader (kDeclarativeConfigLoaders), for a
// regular payload file under etc/ (data/etc/... in a .deb, etc/... in an
// Arch package). The interpreter must be an absolute path whose first token
// is complete within the probed head; anything else is not a loader.
std::optional<std::string_view> declarative_config_loader(const ManifestEntry& e,
                                                          const NormalizedPath& np,
                                                          std::string_view head) noexcept {
  if (e.type != EntryType::Regular || e.content != ContentKind::Script ||
      (e.stream != EntryStream::DebData && e.stream != EntryStream::ArchPackage) || np.escapes ||
      np.absolute || np.has_parent_ref || !np.path.starts_with("etc/") ||
      !head.starts_with("#!")) {
    return std::nullopt;
  }
  std::string_view rest = head.substr(2);
  while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) {
    rest.remove_prefix(1);
  }
  const std::size_t end = rest.find_first_of(" \t\r\n");
  if (end == std::string_view::npos) {
    return std::nullopt;  // the interpreter line does not end within the probe
  }
  const std::string_view interpreter = rest.substr(0, end);
  if (!interpreter.starts_with("/")) {
    return std::nullopt;
  }
  const std::string_view base = interpreter.substr(interpreter.rfind('/') + 1);
  for (const std::string_view loader : kDeclarativeConfigLoaders) {
    if (base == loader) {
      return loader;
    }
  }
  return std::nullopt;
}

class Analyzer {
 public:
  Analyzer(const PackageManifest& m, BlobSource& blobs, const ContainerAnalysisOptions& options)
      : m_(m), blobs_(blobs), options_(options), out_(options) {}

  Result<std::vector<Finding>> run() {
    std::vector<bool> is_metadata(m_.entries.size(), false);
    for (const std::uint32_t i : m_.metadata_files) {
      is_metadata[i] = true;
    }
    for (std::uint32_t i = 0; i < m_.entries.size(); ++i) {
      const ManifestEntry& e = m_.entries[i];
      StreamState& state = streams_[static_cast<std::uint8_t>(e.stream)];
      const NormalizedPath np = ingestion::normalize_member_path(e.path);
      const std::string where = ingestion::display_path(e);

      check_member_name(e, np, where);
      check_write_through(e, np, state, where);
      if (e.type == EntryType::Symlink) {
        check_symlink(e, np, where);
        if (!np.escapes && !np.path.empty()) {
          state.symlinks[np.path] = i;
        }
      }
      check_special(e, np, state, where);
      check_shadowing(i, e, np, state, where);
      if (e.type == EntryType::Regular && !is_metadata[i]) {
        if (auto r = check_content(i, e, np, where); !r) {
          return fail(std::move(r).error());
        }
      } else if (e.type == EntryType::Regular) {
        if (auto r = verify_blob(i, e); !r) {
          return fail(std::move(r).error());
        }
      }
    }
    check_artifact_name();
    return out_.take();
  }

 private:
  void check_member_name(const ManifestEntry& e, const NormalizedPath& np,
                         const std::string& where) {
    if (np.absolute) {
      out_.add(kZipSlip, Confidence::High, where,
               "absolute member name " + squote(e.path) +
                   " is written relative to / instead of the extraction root");
    } else if (np.escapes) {
      out_.add(kZipSlip, Confidence::High, where,
               "member name " + squote(e.path) + " uses '..' to climb above the extraction root");
    } else if (np.has_parent_ref) {
      out_.add(kZipSlip, Confidence::Medium, where,
               "member name " + squote(e.path) + " contains '..' components (resolves to " +
                   squote(np.path) + "); GNU tar and libarchive's secure mode refuse such names");
    }
  }

  void check_write_through(const ManifestEntry& e, const NormalizedPath& np,
                           const StreamState& state, const std::string& where) {
    if (np.escapes || state.symlinks.empty()) {
      return;
    }
    std::size_t pos = 0;
    while ((pos = np.path.find('/', pos)) != std::string::npos) {
      const std::string prefix = np.path.substr(0, pos);
      if (const auto it = state.symlinks.find(prefix); it != state.symlinks.end()) {
        const ManifestEntry& link = m_.entries[it->second];
        out_.add(kZipSlip, Confidence::High, where,
                 "member " + squote(e.path) + " is extracted through the symlink " +
                     squote(link.path) + " -> " + squote(link.link_target) +
                     " created earlier by the same archive");
        return;
      }
      ++pos;
    }
  }

  void check_symlink(const ManifestEntry& e, const NormalizedPath& np, const std::string& where) {
    const NormalizedPath t = ingestion::resolve_link_target(np.path, e.link_target);
    std::optional<std::string> reason;
    switch (e.stream) {
      case EntryStream::DebData:
      case EntryStream::ArchPackage:
        // Absolute targets are normal in packages (Debian policy 10.5); a
        // relative target that climbs above the package root is not.
        if (!t.absolute && t.escapes) {
          reason = "relative symlink target climbs above the package root";
        }
        break;
      case EntryStream::DebControl:
        if (t.absolute || t.escapes) {
          reason = "symlink in the control area points outside it";
        }
        break;
      case EntryStream::BuildDirectory:
        if (t.absolute) {
          const NormalizedPath root = ingestion::normalize_member_path(options_.build_root);
          if (options_.build_root.empty() || !path_within(t.path, root.path)) {
            reason = "symlink points outside the build directory";
          }
        } else if (t.escapes) {
          reason = "relative symlink target climbs above the build directory";
        }
        break;
    }
    if (reason.has_value()) {
      out_.add(kZipSlip, Confidence::High, where,
               *reason + ": " + squote(e.path) + " -> " + squote(e.link_target));
    }
  }

  void check_special(const ManifestEntry& e, const NormalizedPath& np, const StreamState& state,
                     const std::string& where) {
    switch (e.type) {
      case EntryType::CharDevice:
      case EntryType::BlockDevice:
        out_.add(kDevice, Confidence::High, where,
                 std::string(e.type == EntryType::CharDevice ? "character" : "block") +
                     " device node " + squote(e.path) + " (" + std::to_string(e.device_major) +
                     ":" + std::to_string(e.device_minor) + ")");
        return;
      case EntryType::Fifo:
        out_.add(kDevice, Confidence::High, where, "named pipe (FIFO) " + squote(e.path));
        return;
      case EntryType::Socket:
        out_.add(kDevice, Confidence::High, where, "UNIX socket " + squote(e.path));
        return;
      case EntryType::Hardlink:
        break;
      default:
        return;
    }
    static_cast<void>(np);
    const NormalizedPath target = ingestion::normalize_member_path(e.link_target);
    const std::string desc = "hardlink " + squote(e.path) + " => " + squote(e.link_target);
    if (target.absolute) {
      out_.add(kDevice, Confidence::High, where, desc + ": target is an absolute host path");
      return;
    }
    if (target.escapes) {
      out_.add(kDevice, Confidence::High, where,
               desc + ": target uses '..' to climb above the extraction root");
      return;
    }
    if (target.has_parent_ref) {
      out_.add(kDevice, Confidence::Medium, where, desc + ": target contains '..' components");
      return;
    }
    const auto it = state.seen.find(target.path);
    if (it == state.seen.end() || it->second.empty()) {
      out_.add(kDevice, Confidence::High, where,
               desc +
                   ": target is not an earlier member of the archive, so extraction would "
                   "link to a file that already exists on the host");
      return;
    }
    if (m_.entries[it->second.back()].type != EntryType::Regular) {
      out_.add(kDevice, Confidence::Medium, where,
               desc + ": target is a " +
                   std::string(ingestion::to_string(m_.entries[it->second.back()].type)) +
                   ", not a regular file");
    }
  }

  void check_shadowing(std::uint32_t index, const ManifestEntry& e, const NormalizedPath& np,
                       StreamState& state, const std::string& where) {
    if (np.escapes) {
      return;
    }
    auto& prior = state.seen[np.path];
    if (!prior.empty()) {
      const ManifestEntry& p = m_.entries[prior.back()];
      const bool benign_dir = e.type == EntryType::Directory && p.type == EntryType::Directory &&
                              e.mode == p.mode && e.uid == p.uid && e.gid == p.gid;
      if (!benign_dir) {
        out_.add(kShadow, Confidence::High, where,
                 "member " + squote(e.path) + " (" + std::string(ingestion::to_string(e.type)) +
                     ") duplicates earlier member " + squote(p.path) + " (" +
                     std::string(ingestion::to_string(p.type)) + "); both resolve to " +
                     squote(np.path.empty() ? std::string(".") : np.path) +
                     " and extraction keeps only the later one");
      }
    }
    prior.push_back(index);
  }

  Result<std::string> verify_blob(std::uint32_t index, const ManifestEntry& e) {
    auto size = blobs_.size(index);
    if (!size) {
      return fail(std::move(size).error());
    }
    if (*size != e.size) {
      return blob_mismatch("blob size differs from the manifest for " + clip(e.path, 256));
    }
    auto head = blobs_.read(index, 0, ingestion::kMagicProbeBytes);
    if (!head) {
      return fail(std::move(head).error());
    }
    const auto bytes = std::as_bytes(std::span<const char>(head->data(), head->size()));
    if (ingestion::classify_content(bytes, e.size) != e.content) {
      return blob_mismatch("content classification differs from the manifest for " +
                           clip(e.path, 256));
    }
    return head;
  }

  Result<void> check_content(std::uint32_t index, const ManifestEntry& e, const NormalizedPath& np,
                             const std::string& where) {
    auto head = verify_blob(index, e);
    if (!head) {
      return fail(std::move(head).error());
    }
    if (e.stream == EntryStream::DebControl) {
      return ok();  // maintainer scripts are expected to be scripts
    }
    const bool executable_content =
        e.content == ContentKind::Elf || e.content == ContentKind::Script;
    const bool exec_bit = (e.mode & 0111U) != 0;
    const std::string kind = e.content == ContentKind::Elf ? "an ELF executable/shared object"
                                                           : "an interpreter script (#!)";
    bool magic_fired = false;
    if (executable_content && ingestion::extension_implies_data(np.path)) {
      magic_fired = true;
      const Confidence c =
          (e.content == ContentKind::Elf || exec_bit) ? Confidence::High : Confidence::Medium;
      if (const auto loader = declarative_config_loader(e, np, *head); loader.has_value()) {
        out_.add(kMagicConfigLoader, c, where,
                 squote(e.path) + " is named like a data file and is an interpreter script (#!) " +
                     "for the declarative configuration loader '" + std::string(*loader) + "'" +
                     (exec_bit ? " (mode has execute bits)" : ""));
      } else {
        out_.add(kMagic, c, where,
                 squote(e.path) + " is named like a data file but its magic bytes identify " +
                     kind + (exec_bit ? " (mode has execute bits)" : ""));
      }
    }
    if (executable_content && !magic_fired &&
        (e.stream == EntryStream::DebData || e.stream == EntryStream::ArchPackage)) {
      if (const auto tree = data_tree_of(np.path); tree.has_value()) {
        if (e.content == ContentKind::Elf) {
          out_.add(kPolyglot, Confidence::High, where,
                   squote(e.path) + " is " + kind + " stored in the data-only tree " +
                       squote(tree->prefix));
        } else if (tree->scripts_suspicious) {
          out_.add(kPolyglot, exec_bit ? Confidence::High : Confidence::Medium, where,
                   squote(e.path) + " is " + kind + " stored in the data-only tree " +
                       squote(tree->prefix));
        }
      }
    }
    const auto head_bytes = std::as_bytes(std::span<const char>(head->data(), head->size()));
    const ingestion::MagicType magic = ingestion::identify_magic(head_bytes);
    if (ingestion::is_data_format(magic) && e.size > 7) {
      const std::size_t window =
          static_cast<std::size_t>(std::min<std::uint64_t>(e.size, kPolyglotScanBytes));
      auto scan = blobs_.read(index, 0, window);
      if (!scan) {
        return fail(std::move(scan).error());
      }
      const auto scan_bytes = std::as_bytes(std::span<const char>(scan->data(), scan->size()));
      if (const auto offset = ingestion::find_embedded_elf(scan_bytes, 1); offset.has_value()) {
        out_.add(kPolyglot, Confidence::Medium, where,
                 squote(e.path) + " is identified as " + std::string(ingestion::to_string(magic)) +
                     " but embeds an ELF header at offset " + std::to_string(*offset));
      }
    }
    return ok();
  }

  void check_artifact_name() {
    if (m_.format != PackageFormat::Arch) {
      return;
    }
    const auto expected = ingestion::arch_compression_from_name(m_.artifact_name);
    if (expected.has_value() && *expected != m_.compression) {
      out_.add(kMagic, Confidence::Medium, m_.artifact_name,
               "file name promises " + std::string(ingestion::to_string(*expected)) +
                   " compression but the magic bytes identify " +
                   std::string(ingestion::to_string(m_.compression)));
    }
  }

  const PackageManifest& m_;
  BlobSource& blobs_;
  const ContainerAnalysisOptions& options_;
  Collector out_;
  std::map<std::uint8_t, StreamState> streams_;
};

}  // namespace

Result<std::vector<Finding>> analyze_container(const PackageManifest& manifest, BlobSource& blobs,
                                               const ContainerAnalysisOptions& options) {
  Analyzer analyzer(manifest, blobs, options);
  return analyzer.run();
}

}  // namespace packguard::analyzers
