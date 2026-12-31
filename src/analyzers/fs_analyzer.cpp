// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <packguard/analyzers/autorun.hpp>
#include <packguard/analyzers/finding_budget.hpp>
#include <packguard/analyzers/fs_analyzer.hpp>
#include <packguard/analyzers/text_scan.hpp>
#include <packguard/core/sha256.hpp>

namespace packguard::analyzers {

using ingestion::ContentKind;
using ingestion::EntryStream;
using ingestion::EntryType;
using ingestion::ManifestEntry;
using ingestion::PackageFormat;
using ingestion::PackageManifest;

namespace {

// --- Small text helpers -----------------------------------------------------------

std::string lower(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(), [](char c) {
    return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  });
  return out;
}

std::string_view trim(std::string_view s) noexcept {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) {
    s.remove_suffix(1);
  }
  return s;
}

std::string_view basename_of(std::string_view path) noexcept {
  const auto slash = path.rfind('/');
  return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

bool is_sep(char c) noexcept {
  return c == '-' || c == '_' || c == '.' || c == '+';
}

bool is_digit(char c) noexcept {
  return c >= '0' && c <= '9';
}

std::string octal_mode(std::uint32_t mode) {
  char buf[8];
  std::snprintf(buf, sizeof(buf), "%04o", static_cast<unsigned>(mode & 07777U));
  return buf;
}

std::string join(const std::vector<std::string>& parts, std::string_view sep) {
  std::string out;
  for (const std::string& p : parts) {
    if (!out.empty()) {
      out += sep;
    }
    out += p;
  }
  return out;
}

// 1-based line/column of byte offsets.
class Lines {
 public:
  explicit Lines(std::string_view text) {
    starts_.push_back(0);
    for (std::size_t i = 0; i < text.size(); ++i) {
      if (text[i] == '\n') {
        starts_.push_back(i + 1);
      }
    }
  }
  [[nodiscard]] SourceLocation at(std::size_t offset) const {
    const auto it = std::upper_bound(starts_.begin(), starts_.end(), offset);
    const auto line = static_cast<std::size_t>(it - starts_.begin());
    SourceLocation loc;
    loc.line = static_cast<std::uint32_t>(std::min<std::size_t>(line, 0xFFFFFFFFU));
    loc.column = static_cast<std::uint32_t>(
        std::min<std::size_t>(offset - starts_[line - 1] + 1, 0xFFFFFFFFU));
    return loc;
  }

 private:
  std::vector<std::size_t> starts_;
};

// --- Rule texts -------------------------------------------------------------------

struct RuleText {
  std::string_view rationale;
  std::string_view remediation;
};

constexpr RuleText kSetuidText{
    "Setuid and setgid programs run with the privileges of their owner or group for every "
    "user who starts them, so any bug in them is a local privilege escalation. A package "
    "that adds such a program enlarges the attack surface of every system it is installed "
    "on; weakly hardened binaries, writable ones or ones in unusual locations are how "
    "backdoors are planted.",
    "Verify that the program genuinely needs elevated privileges (file capabilities or a "
    "polkit/sudo rule are usually better), that it is built with full hardening, and "
    "allow-list it by its SHA-256 once reviewed."};
constexpr RuleText kWorldWritableText{
    "World-writable files can be modified by every local user, and world-writable "
    "directories without the sticky bit let any user delete or replace other users' files. "
    "If root or a service later reads or executes such a file, any local user can take it "
    "over.",
    "Packages should ship files mode 0644/0755 and shared directories with the sticky bit "
    "(1777). Rebuild the package with correct permissions."};
constexpr RuleText kOwnershipText{
    "Files are installed with the numeric owner and group recorded in the archive. An "
    "executable or configuration file owned by a non-root account - typically the build "
    "user's UID leaking into the package - can be rewritten by whoever has that UID or GID "
    "on the target system, and is then run or read by root.",
    "Build packages with root ownership (fakeroot, dpkg-deb --root-owner-group, makepkg) and "
    "assign service accounts in maintainer scripts or sysusers/tmpfiles configuration."};
constexpr RuleText kSensitivePathText{
    "The package installs a file in a location that grants privileges or persistence: the "
    "dynamic loader preload list, sudo rules, APT or pacman transaction hooks that run as "
    "root, cron jobs, PAM stacks, root's SSH keys or user home directories. Distribution "
    "packages only ship such files for their own services.",
    "Review the file before installing. Unless it belongs to the package's own service and "
    "does what its documentation says, treat the package as a backdoor; legitimate packages "
    "never write to /etc/ld.so.preload, /root/.ssh or /home."};
constexpr RuleText kAutorunText{
    "The system runs this file by itself, or a file that leads to it does: a service or timer, a "
    "D-Bus or desktop activation, a udev or modprobe rule, a cron or logrotate job, a boot, "
    "kernel, network or login hook, or an install script of the package, which may also put it "
    "there. What it does is as dangerous as in an install script, and mostly happens after the "
    "installation, as root and with nobody watching. Code that is downloaded or decoded when it "
    "runs was never part of the reviewed package.",
    "Do not install the package unless its documentation explains the command and you trust its "
    "source. Read the named file. Once reviewed, allow-list the finding by the file's SHA-256: "
    "the entry stops applying when that file changes."};
constexpr RuleText kUnreadText{
    "The system or an install script runs these files, and they are written in a language or with "
    "syntax that PackGuard does not analyse. That is common (many services are Python programs) and "
    "says nothing against the package; it only means that their content was not judged.",
    "If the package does not come from a trusted source, read the listed files before installing "
    "it."};
constexpr RuleText kCapabilityText{
    "The member carries a security.capability extended attribute: extractors that restore "
    "xattrs (pacman, bsdtar -p, GNU tar --xattrs) turn it into a file capability that grants "
    "the listed privileges on every execution, without any setuid bit that a reviewer would "
    "notice. Capabilities such as CAP_SYS_ADMIN, CAP_SETUID or CAP_DAC_OVERRIDE are "
    "equivalent to full root.",
    "Verify that the program needs exactly these capabilities, prefer narrow ones such as "
    "cap_net_raw or cap_net_bind_service, and allow-list the binary by its SHA-256 once "
    "reviewed. dpkg itself ignores xattrs; Debian packages set capabilities in postinst."};
constexpr RuleText kSourceText{
    "makepkg downloads every remote source=() entry and verifies it only against the "
    "checksums in the PKGBUILD. Plaintext http/ftp downloads can be altered in transit, raw "
    "IP addresses and URL shorteners hide or move the real origin at will, and a SKIP "
    "checksum without a PGP signature means whatever the server delivers is built and "
    "installed.",
    "Use https URLs of the upstream project's official host, pin every remote file with a "
    "sha256/b2 checksum (or verify a detached signature with validpgpkeys); SKIP is only "
    "appropriate for VCS sources and signature files."};
constexpr RuleText kMetadataText{
    "Package relationships decide what the package manager may overwrite or remove: "
    "Replaces lets this package overwrite the core package's files (sudo, the C library, "
    "the SSH server ...) without an error, Provides lets it satisfy dependencies on that "
    "package, and Conflicts forces its removal. An unrelated package declaring these over "
    "core system packages is a takeover attempt.",
    "Do not install this package unless it is a deliberate, reviewed replacement of the core "
    "package from a trusted source."};

// --- Static tables ------------------------------------------------------------------

constexpr std::array<std::string_view, 9> kCorePackages = {
    "libc6", "glibc", "sudo", "openssh-server", "systemd", "apt", "pacman", "dpkg", "bash"};

// Init systems and login managers that legitimately conflict with systemd.
constexpr std::array<std::string_view, 7> kSystemdAlternatives = {
    "elogind",      "libelogind0", "libpam-elogind", "sysvinit-core",
    "systemd-shim", "openrc",      "runit-init"};

constexpr std::array<std::string_view, 12> kCronImplementations = {
    "cron",  "cronie",  "cronie-anacron",     "anacron",   "systemd-cron", "bcron", "fcron",
    "dcron", "busybox", "cron-daemon-common", "cronutils", "jobber"};

// PAM stacks every login path includes; owned by the PAM and login packages.
constexpr std::array<std::string_view, 29> kCorePamStacks = {"common-auth",
                                                             "common-account",
                                                             "common-password",
                                                             "common-session",
                                                             "common-session-noninteractive",
                                                             "system-auth",
                                                             "system-login",
                                                             "system-local-login",
                                                             "system-remote-login",
                                                             "system-services",
                                                             "password-auth",
                                                             "postlogin",
                                                             "other",
                                                             "login",
                                                             "su",
                                                             "su-l",
                                                             "sudo",
                                                             "sudo-i",
                                                             "sshd",
                                                             "passwd",
                                                             "chsh",
                                                             "chfn",
                                                             "runuser",
                                                             "runuser-l",
                                                             "polkit-1",
                                                             "chpasswd",
                                                             "newusers",
                                                             "systemd-user",
                                                             "remote"};

constexpr std::array<std::string_view, 21> kPamOwners = {"libpam-runtime",
                                                         "libpam0g",
                                                         "libpam-modules",
                                                         "libpam-modules-bin",
                                                         "pam",
                                                         "pambase",
                                                         "login",
                                                         "util-linux",
                                                         "shadow",
                                                         "passwd",
                                                         "sudo",
                                                         "sudo-ldap",
                                                         "sudo-rs",
                                                         "openssh-server",
                                                         "openssh",
                                                         "polkitd",
                                                         "policykit-1",
                                                         "polkit",
                                                         "systemd",
                                                         "libpam-systemd",
                                                         "base-passwd"};

constexpr std::array<std::string_view, 12> kStandardExecDirs = {
    "bin/",           "sbin/",
    "usr/bin/",       "usr/sbin/",
    "usr/local/bin/", "usr/local/sbin/",
    "usr/games/",     "usr/local/games/",
    "usr/libexec/",   "usr/local/libexec/",
    "opt/",           "usr/local/lib/"};

// Fetchers, raw sockets and decoders. A URL alone is not an indicator: it
// is common in comments (man-db's cron jobs cite a Debian bug URL).
constexpr std::array<std::string_view, 13> kDownloadIndicators = {
    "curl ", "curl\t", "wget ",     "wget\t",          "/dev/tcp/",      "/dev/udp/", "nc -e",
    "ncat ", "socat ", "base64 -d", "base64 --decode", "openssl enc -d", "xxd -r"};

constexpr std::array<std::string_view, 8> kChecksumArrays = {
    "md5sums",    "sha1sums",   "sha224sums", "sha256sums",
    "sha384sums", "sha512sums", "b2sums",     "cksums"};

constexpr std::array<std::string_view, 26> kShorteners = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co",    "goo.gl",      "is.gd",   "v.gd",
    "ow.ly",  "buff.ly",   "rebrand.ly",  "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy",
    "t.ly",   "s.id",      "bl.ink",      "lnkd.in", "git.io",      "tr.im",   "clck.ru",
    "u.to",   "x.co",      "db.tt",       "adf.ly",  "shorte.st"};

template <std::size_t N>
bool in(const std::array<std::string_view, N>& table, std::string_view value) {
  return std::find(table.begin(), table.end(), value) != table.end();
}

bool in_standard_exec_dir(std::string_view path) {
  if (std::any_of(kStandardExecDirs.begin(), kStandardExecDirs.end(),
                  [&](std::string_view d) { return path.starts_with(d); })) {
    return true;
  }
  // lib/, lib32/, lib64/, libx32/, usr/lib*/ trees (helpers such as
  // usr/lib/openssh/ssh-keysign or usr/lib/dbus-1.0/dbus-daemon-launch-helper).
  for (std::string_view root : {std::string_view("lib"), std::string_view("usr/lib")}) {
    if (path.starts_with(root)) {
      const std::string_view rest = path.substr(root.size());
      const auto slash = rest.find('/');
      if (slash != std::string_view::npos) {
        const std::string_view suffix = rest.substr(0, slash);
        if (suffix.empty() || suffix == "32" || suffix == "64" || suffix == "x32") {
          return true;
        }
      }
    }
  }
  return false;
}

// 1.0.1 (C6): directories where a distribution package may install a
// privileged (setuid/setgid) program: the standard program directories
// except /usr/local, which belongs to the administrator (Debian Policy
// 9.1.2; Arch packages never install there either). /opt stays standard
// because third-party packages ship setuid sandboxes there (chrome-sandbox).
// kStandardExecDirs keeps listing usr/local/* for shipped_programs_.
bool in_privileged_program_dir(std::string_view path) {
  return !path.starts_with("usr/local/") && in_standard_exec_dir(path);
}

bool has_hidden_component(std::string_view path) {
  std::size_t at = 0;
  while (at < path.size()) {
    if (path[at] == '.') {
      return true;
    }
    const auto slash = path.find('/', at);
    if (slash == std::string_view::npos) {
      break;
    }
    at = slash + 1;
  }
  return false;
}

bool is_word_char(char c) noexcept {
  return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_' || c == '-' || c == '.';
}

// "| sh", "|bash -s", "| /bin/dash" ... but not "| sha256sum" or "| shuf".
std::optional<std::string> pipe_to_shell(std::string_view text) {
  static constexpr std::array<std::string_view, 5> kShells = {"sh", "bash", "dash", "zsh", "ksh"};
  for (std::size_t i = text.find('|'); i != std::string_view::npos; i = text.find('|', i + 1)) {
    std::size_t j = i + 1;
    if (j < text.size() && text[j] == '|') {
      ++i;  // "||"
      continue;
    }
    while (j < text.size() && (text[j] == ' ' || text[j] == '\t')) {
      ++j;
    }
    std::size_t end = j;
    while (end < text.size() && !std::isspace(static_cast<unsigned char>(text[end])) &&
           text[end] != ';' && text[end] != '|' && text[end] != '&' && text[end] != ')') {
      ++end;
    }
    const std::string_view word = basename_of(text.substr(j, end - j));
    if (std::find(kShells.begin(), kShells.end(), word) != kShells.end() &&
        (end >= text.size() || !is_word_char(text[end]))) {
      return "| " + std::string(word);
    }
  }
  return std::nullopt;
}

// Content without comment lines ('#' and '//' after optional blanks: shell,
// crontab, PAM, pacman hook and APT configuration syntax).
std::string without_comment_lines(std::string_view content) {
  std::string out;
  std::size_t pos = 0;
  while (pos < content.size()) {
    const std::size_t nl = content.find('\n', pos);
    const std::string_view line =
        content.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
    pos = nl == std::string_view::npos ? content.size() : nl + 1;
    const std::string_view t = trim(line);
    if (t.starts_with("#") || t.starts_with("//")) {
      continue;
    }
    out += line;
    out += '\n';
  }
  return out;
}

std::vector<std::string> lines_of(std::string_view text) {
  std::vector<std::string> out;
  std::size_t pos = 0;
  while (pos < text.size()) {
    const std::size_t nl = text.find('\n', pos);
    out.emplace_back(
        text.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos));
    pos = nl == std::string_view::npos ? text.size() : nl + 1;
  }
  return out;
}

std::optional<std::string> download_indicator(std::string_view content) {
  const std::string text = lower(without_comment_lines(content));
  for (const std::string_view needle : kDownloadIndicators) {
    if (text.find(needle) != std::string::npos) {
      return std::string(trim(needle));
    }
  }
  return pipe_to_shell(text);
}

// Absolute paths mentioned in a configuration file or crontab.
std::vector<std::string> absolute_paths_in(std::string_view content) {
  std::vector<std::string> out;
  std::size_t i = 0;
  while (i < content.size() && out.size() < 256) {
    if (content[i] == '/' &&
        (i == 0 ||
         std::string_view(" \t\n;|&()<>'\"`=").find(content[i - 1]) != std::string_view::npos)) {
      std::size_t j = i;
      while (j < content.size() &&
             std::string_view(" \t\r\n;|&()<>'\"`,").find(content[j]) == std::string_view::npos) {
        ++j;
      }
      out.emplace_back(content.substr(i, j - i));
      i = j;
      continue;
    }
    ++i;
  }
  return out;
}

std::string token_of(std::string_view s) {
  std::size_t end = 0;
  while (end < s.size() && !is_sep(s[end])) {
    ++end;
  }
  std::string_view t = s.substr(0, end);
  while (!t.empty() && is_digit(t.back())) {
    t.remove_suffix(1);
  }
  return std::string(t);
}

// --- The analyzer -----------------------------------------------------------------

class FsAnalyzer {
 public:
  FsAnalyzer(const PackageManifest& m, BlobSource& blobs, const FsAnalysisOptions& options)
      : m_(m), blobs_(blobs), options_(options), budget_(kMaxFsFindingsPerRule) {}

  Result<FsAnalysis> run() {
    package_ = m_.metadata.name.value_or(std::string{});
    collect_payload();
    if (auto r = scan_autorun(); !r) {
      return fail(std::move(r).error());
    }
    for (std::size_t i = 0; i < m_.entries.size(); ++i) {
      const ManifestEntry& e = m_.entries[i];
      if (!is_installed_payload(e)) {
        continue;
      }
      const ingestion::NormalizedPath np = ingestion::normalize_member_path(e.path);
      if (np.path.empty()) {
        continue;
      }
      const auto index = static_cast<std::uint32_t>(i);
      check_setuid(e, index, np.path);
      check_world_writable(e, np.path);
      check_ownership(e, np.path);
      if (auto r = check_sensitive_path(e, index, np.path); !r) {
        return fail(std::move(r).error());
      }
      check_capability(e);
    }
    if (auto r = check_supply_chain(); !r) {
      return fail(std::move(r).error());
    }
    FsAnalysis out;
    out.findings = budget_.take();
    return out;
  }

 private:
  void collect_payload() {
    for (const ManifestEntry& e : m_.entries) {
      if (!is_installed_payload(e) || e.type == EntryType::Directory) {
        continue;
      }
      const ingestion::NormalizedPath np = ingestion::normalize_member_path(e.path);
      if (np.path.empty() || np.escapes) {
        continue;
      }
      shipped_.insert("/" + np.path);
      if (in_standard_exec_dir(np.path)) {
        shipped_programs_.insert(std::string(basename_of(np.path)));
      }
    }
  }

  [[nodiscard]] const Sha256Digest& bind(const ManifestEntry& e) const {
    return e.type == EntryType::Regular && e.sha256.has_value() ? *e.sha256 : m_.artifact_sha256;
  }

  void add(std::string_view rule, Category category, Severity severity, Confidence confidence,
           const std::string& path, const Sha256Digest& digest, std::string evidence,
           const RuleText& text, std::optional<SourceLocation> location = std::nullopt,
           const std::string& origin = {}) {
    // Findings are compared without their origin (diff::finding_key): nothing
    // the package wrote may pass for one.
    for (std::size_t at = evidence.find(autorun::kOriginMark); at != std::string::npos;
         at = evidence.find(autorun::kOriginMark, at)) {
      evidence.replace(at, autorun::kOriginMark.size(), " (run by ");
    }
    if (!origin.empty()) {
      evidence += std::string(autorun::kOriginMark) + origin + "]";
    }
    Finding f;
    f.rule_id = std::string(rule);
    f.category = category;
    f.severity = severity;
    f.confidence = confidence;
    f.score_weight = 1.0;
    f.artifact_path = path.substr(0, kMaxArtifactPathLength);
    f.location = location;
    f.evidence = printable_excerpt(evidence, kMaxEvidenceLength);
    f.rationale = std::string(text.rationale);
    f.remediation = std::string(text.remediation);
    f.artifact_sha256 = digest;
    budget_.add(std::move(f));
  }

  void add_fs(std::string_view rule, Severity severity, Confidence confidence,
              const ManifestEntry& e, std::string evidence, const RuleText& text) {
    add(rule, Category::Filesystem, severity, confidence, ingestion::display_path(e), bind(e),
        std::move(evidence), text);
  }

  // --- FS-PATH-001: files the system runs by itself (1.0.4) -----------------------------
  Result<void> scan_autorun() {
    autorun::ScanOptions options;
    options.rules = options_.rules;
    options.package_name = m_.metadata.name;
    options.parse_limits = options_.parse_limits;
    options.model_limits = options_.model_limits;
    options.perl_limits = options_.perl_limits;
    auto result = autorun::scan(
        m_,
        [this](std::uint32_t index) {
          return content_of(m_.entries[index], index, autorun::kMaxAutorunFileBytes);
        },
        options);
    if (!result) {
      return fail(std::move(result).error());
    }
    for (autorun::Issue& issue : result->issues) {
      const ManifestEntry& e = m_.entries[issue.entry];
      if (issue.severity == Severity::Critical) {
        autorun_critical_.insert(issue.entry);
      }
      add(kRuleFsSensitivePath, Category::Filesystem, issue.severity, issue.confidence,
          ingestion::display_path(e), bind(e), std::move(issue.evidence), kAutorunText,
          issue.location, issue.origin);
    }
    if (!result->unread.empty()) {
      static constexpr std::size_t kListed = 5;
      const std::vector<autorun::UnreadFile>& unread = result->unread;
      std::string evidence = std::to_string(unread.size()) +
                             (unread.size() == 1 ? " file that the system runs was not analysed: "
                                                 : " files that the system runs were not analysed: ");
      for (std::size_t i = 0; i < std::min(unread.size(), kListed); ++i) {
        evidence += (i == 0 ? "" : "; ") + ingestion::display_path(m_.entries[unread[i].entry]) +
                    " (" + unread[i].reason + ", " + unread[i].origin + ")";
      }
      if (unread.size() > kListed) {
        evidence += "; and " + std::to_string(unread.size() - kListed) + " more";
      }
      const ManifestEntry& first = m_.entries[unread.front().entry];
      add(kRuleFsSensitivePath, Category::Filesystem, Severity::Info, Confidence::High,
          ingestion::display_path(first), bind(first), std::move(evidence), kUnreadText);
    }
    return ok();
  }

  // --- FS-PERM-001 -------------------------------------------------------------------
  void check_setuid(const ManifestEntry& e, std::uint32_t index, const std::string& path) {
    if (e.type != EntryType::Regular || (e.mode & 06000U) == 0) {
      return;
    }
    std::vector<std::string> what;
    if ((e.mode & 04000U) != 0) {
      what.push_back(e.uid == 0 ? "setuid root" : "setuid uid " + std::to_string(e.uid));
    }
    if ((e.mode & 02000U) != 0) {
      what.push_back("setgid gid " + std::to_string(e.gid));
    }
    std::string evidence = join(what, ", ") + " (mode " + octal_mode(e.mode) + ")";
    std::vector<std::string> critical;
    if (e.content == ContentKind::Elf) {
      if (options_.elf_summaries != nullptr) {
        const auto it = options_.elf_summaries->find(index);
        if (it != options_.elf_summaries->end()) {
          std::vector<std::string> severe;
          for (const std::string& w : it->second.weaknesses) {
            if (w != "no BIND_NOW") {
              severe.push_back(w);
            }
          }
          if (!severe.empty()) {
            critical.push_back("weakly hardened ELF (" + join(severe, ", ") + ")");
          }
        }
      }
    } else {
      evidence += "; not an ELF executable (" + std::string(ingestion::to_string(e.content)) +
                  "): Linux ignores setuid/setgid on scripts";
    }
    if ((e.mode & 0022U) != 0) {
      critical.push_back(
          "writable by group or others: anyone who can write it gains its "
          "privileges");
    }
    if (!in_privileged_program_dir(path)) {
      critical.push_back("unusual location for a privileged program");
    } else if (has_hidden_component(path)) {
      critical.push_back("hidden path component");
    }
    if (e.capability.has_value()) {
      evidence += "; also carries file capabilities";
    }
    if (!critical.empty()) {
      evidence += "; " + join(critical, "; ");
    }
    add_fs(kRuleFsSetuid, critical.empty() ? Severity::High : Severity::Critical, Confidence::High,
           e, std::move(evidence), kSetuidText);
  }

  // --- FS-PERM-002 -------------------------------------------------------------------
  void check_world_writable(const ManifestEntry& e, const std::string& /*path*/) {
    if ((e.mode & 0002U) == 0) {
      return;
    }
    if (e.type == EntryType::Regular) {
      add_fs(kRuleFsWorldWritable, Severity::High, Confidence::High, e,
             "world-writable file (mode " + octal_mode(e.mode) + ")", kWorldWritableText);
    } else if (e.type == EntryType::Directory && (e.mode & 01000U) == 0) {
      add_fs(kRuleFsWorldWritable, Severity::High, Confidence::High, e,
             "world-writable directory without the sticky bit (mode " + octal_mode(e.mode) + ")",
             kWorldWritableText);
    }
  }

  // --- FS-PERM-003 -------------------------------------------------------------------
  void check_ownership(const ManifestEntry& e, const std::string& path) {
    if (e.uid == 0 && e.gid == 0) {
      return;
    }
    const bool under_etc = path.starts_with("etc/");
    const bool executable =
        e.type == EntryType::Regular && ((e.mode & 0111U) != 0 || e.content == ContentKind::Elf ||
                                         e.content == ContentKind::Script);
    const bool relevant =
        executable ||
        (under_etc && (e.type == EntryType::Regular || e.type == EntryType::Directory));
    if (!relevant) {
      return;
    }
    const std::string what =
        executable
            ? "executable"
            : (e.type == EntryType::Directory ? "/etc directory" : "/etc configuration file");
    const bool group_writable = (e.mode & 0020U) != 0;
    if (e.uid != 0) {
      const bool user_account = e.uid >= 1000 && e.uid != 65534;
      add_fs(kRuleFsOwnership, user_account ? Severity::High : Severity::Medium, Confidence::High,
             e,
             what + " owned by uid " + std::to_string(e.uid) +
                 (user_account ? " (a regular user account on most systems)"
                               : " (a non-root system account)") +
                 ", gid " + std::to_string(e.gid) + ", mode " + octal_mode(e.mode),
             kOwnershipText);
      return;
    }
    const bool static_group = e.gid <= 100;
    if (static_group && !group_writable) {
      return;  // root:shadow 2755, root:tty 2755, root:games ... are standard
    }
    std::string why;
    if (static_group) {
      why = "group-writable by static system group gid " + std::to_string(e.gid);
    } else if (e.gid >= 1000 && e.gid != 65534) {
      why = "group gid " + std::to_string(e.gid) + " is a regular user's group on most systems";
    } else {
      why = "group gid " + std::to_string(e.gid) +
            " is allocated dynamically: its members differ from system to system";
    }
    add_fs(kRuleFsOwnership, group_writable ? Severity::High : Severity::Medium, Confidence::High,
           e, what + " owned by root, " + why + ", mode " + octal_mode(e.mode), kOwnershipText);
  }

  // --- FS-CAP-001 --------------------------------------------------------------------
  void check_capability(const ManifestEntry& e) {
    if (!e.capability.has_value()) {
      return;
    }
    const ingestion::FileCapability& cap = *e.capability;
    const std::uint64_t all = cap.permitted | cap.inheritable;
    if (cap.well_formed && all == 0) {
      return;  // an empty record grants nothing
    }
    std::string evidence = "file capabilities " + ingestion::describe_file_capability(cap);
    Severity severity = Severity::High;
    if ((all & kRootEquivalentCapabilities) != 0) {
      severity = Severity::Critical;
      evidence += "; root-equivalent: " +
                  ingestion::describe_capability_mask(all & kRootEquivalentCapabilities);
    }
    if (!cap.well_formed) {
      evidence +=
          "; the record is malformed or conflicting, so what an extractor applies is "
          "undefined";
    }
    if (e.type == EntryType::Hardlink) {
      evidence += "; set through a hard link to '" + e.link_target.substr(0, 256) + "'";
    }
    if (m_.format == PackageFormat::Deb) {
      evidence += "; dpkg does not restore xattrs, other extractors do";
    }
    add_fs(kRuleFsCapability, severity, Confidence::High, e, std::move(evidence), kCapabilityText);
  }

  // --- FS-PATH-001 -------------------------------------------------------------------

  // Verified content of a regular file, nullopt when not inspectable.
  Result<std::optional<std::string>> content_of(
      const ManifestEntry& e, std::uint32_t index,
      std::uint64_t max_bytes = kMaxInspectedConfigBytes) {
    if (e.type != EntryType::Regular || !e.has_blob || !e.sha256.has_value() ||
        e.size > max_bytes) {
      return std::optional<std::string>{};
    }
    auto size = blobs_.size(index);
    if (!size) {
      return fail(std::move(size).error());
    }
    if (*size != e.size) {
      return fail(ErrorCode::InternalProtocol,
                  "workspace does not match the package manifest: blob size differs");
    }
    auto data = blobs_.read(index, 0, static_cast<std::size_t>(e.size));
    if (!data) {
      return fail(std::move(data).error());
    }
    auto digest = sha256_buffer(std::string_view(*data));
    if (!digest) {
      return fail(std::move(digest).error());
    }
    if (data->size() != e.size || *digest != *e.sha256) {
      return fail(ErrorCode::InternalProtocol,
                  "workspace does not match the package manifest: blob digest differs");
    }
    return std::optional<std::string>(std::move(*data));
  }

  [[nodiscard]] bool references_own_program(std::string_view content) const {
    for (const std::string& p : absolute_paths_in(content)) {
      if (shipped_.count(p) != 0) {
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] bool related(std::string_view file_name) const {
    return !package_.empty() && name_relates_to_package(file_name, package_);
  }

  Result<void> check_sensitive_path(const ManifestEntry& e, std::uint32_t index,
                                    const std::string& path) {
    if (e.type == EntryType::Directory) {
      return ok();
    }
    const bool file_like = e.type == EntryType::Regular || e.type == EntryType::Symlink ||
                           e.type == EntryType::Hardlink;
    if (!file_like) {
      return ok();
    }
    const std::string_view name = basename_of(path);
    std::string link_note;
    if (e.type != EntryType::Regular) {
      link_note = " (" + std::string(ingestion::to_string(e.type)) + " to '" +
                  e.link_target.substr(0, 256) + "')";
    }
    const auto report = [&](Severity severity, std::string evidence) {
      add_fs(kRuleFsSensitivePath, severity, Confidence::High, e, evidence + link_note,
             kSensitivePathText);
    };

    if (path == "etc/ld.so.preload") {
      report(Severity::Critical,
             "installs /etc/ld.so.preload: every program on the system loads the listed "
             "libraries");
      return ok();
    }
    if (path == "root/.ssh" || path.starts_with("root/.ssh/")) {
      report(Severity::Critical, "installs /" + path + " into root's SSH configuration");
      return ok();
    }
    if (path.starts_with("home/")) {
      const bool startup = path.find("/.ssh/") != std::string::npos ||
                           path.find("/.config/autostart/") != std::string::npos ||
                           name == ".bashrc" || name == ".bash_profile" || name == ".profile" ||
                           name == ".bash_login" || name == ".zshrc" || name == ".xinitrc" ||
                           name == ".xsession" || name == ".xprofile" || name == ".pam_environment";
      report(startup ? Severity::Critical : Severity::High,
             "installs /" + path + " into a user's home directory" +
                 (startup ? " (login, shell start-up or SSH file)" : ""));
      return ok();
    }
    if (path == "etc/sudoers" || path.starts_with("etc/sudoers.d/")) {
      if (same_package_family(package_, "sudo")) {
        return ok();
      }
      if (path != "etc/sudoers" &&
          (name.find('.') != std::string_view::npos || name.ends_with("~"))) {
        return ok();  // sudo skips drop-ins whose names contain '.' or end in '~'
      }
      report(Severity::Critical, "installs sudo rules in /" + path);
      return ok();
    }
    if (path.starts_with("var/spool/cron/")) {
      report(Severity::Critical, "installs a user crontab /" + path);
      return ok();
    }
    const bool cron = path == "etc/crontab" || path == "etc/anacrontab" ||
                      path == "etc/cron.allow" || path == "etc/cron.deny" ||
                      path.starts_with("etc/cron.d/") || path.starts_with("etc/cron.hourly/") ||
                      path.starts_with("etc/cron.daily/") || path.starts_with("etc/cron.weekly/") ||
                      path.starts_with("etc/cron.monthly/") || path.starts_with("etc/cron.yearly/");
    const bool apt_conf = path.starts_with("etc/apt/apt.conf.d/");
    const bool pacman_hook = path.starts_with("etc/pacman.d/hooks/");
    const bool pam = path.starts_with("etc/pam.d/");
    if (!cron && !apt_conf && !pacman_hook && !pam) {
      return ok();
    }
    if (name.starts_with(".")) {
      return ok();  // placeholders such as /etc/cron.d/.placeholder are never run
    }
    if (!pam && autorun_critical_.count(index) != 0) {
      return ok();  // scan_autorun() reported exactly what the job or hook runs
    }
    auto content = content_of(e, index);
    if (!content) {
      return fail(std::move(content).error());
    }
    const std::optional<std::string>& text = *content;
    const std::optional<std::string> indicator =
        text.has_value() ? download_indicator(*text) : std::nullopt;
    const std::string uninspected =
        e.type == EntryType::Regular && !text.has_value()
            ? " (content not inspected: " + std::to_string(e.size) + " bytes)"
            : std::string{};
    // A link into the package's own files (/etc/cron.daily/x -> /usr/lib/x/cron)
    // is the package's own job as much as a file that runs its programs.
    bool links_to_own = false;
    if (e.type == EntryType::Symlink || e.type == EntryType::Hardlink) {
      const ingestion::NormalizedPath target =
          e.type == EntryType::Symlink ? ingestion::resolve_link_target(path, e.link_target)
                                       : ingestion::normalize_member_path(e.link_target);
      links_to_own = !target.escapes && shipped_.count("/" + target.path) != 0;
    }
    const bool own =
        related(name) || links_to_own || (text.has_value() && references_own_program(*text));

    if (pacman_hook) {
      report(
          indicator.has_value() ? Severity::Critical : Severity::High,
          "installs a pacman hook in the administrator directory /" + path +
              " (packages ship hooks in /usr/share/libalpm/hooks)" +
              (indicator.has_value() ? "; it downloads or pipes code ('" + *indicator + "')" : "") +
              uninspected);
      return ok();
    }
    if (cron) {
      if (in(kCronImplementations, package_)) {
        return ok();
      }
      if (indicator.has_value()) {
        report(Severity::Critical, "cron job /" + path + " downloads or pipes code ('" +
                                       *indicator + "') with root privileges");
      } else if (!own) {
        report(Severity::High, "installs cron job /" + path +
                                   " unrelated to the package's own programs" + uninspected);
      }
      return ok();
    }
    if (apt_conf) {
      if (same_package_family(package_, "apt")) {
        return ok();
      }
      if (!text.has_value()) {
        report(Severity::High,
               "installs APT configuration /" + path + " that cannot be inspected" + uninspected);
        return ok();
      }
      const std::string t = lower(*text);
      const bool hook = t.find("pre-invoke") != std::string::npos ||
                        t.find("post-invoke") != std::string::npos ||
                        t.find("pre-install-pkgs") != std::string::npos;
      if (!hook) {
        return ok();  // plain APT settings
      }
      if (indicator.has_value()) {
        report(Severity::Critical, "APT hook /" + path +
                                       " runs commands as root on every "
                                       "transaction and downloads or pipes "
                                       "code ('" +
                                       *indicator + "')");
      } else if (!own) {
        report(Severity::High, "installs an APT hook /" + path +
                                   " that runs commands as root on every transaction");
      }
      return ok();
    }
    // PAM.
    const std::string service(name);
    const bool core_stack = in(kCorePamStacks, service);
    const bool owner = in(kPamOwners, package_) || (core_stack && related(name));
    std::vector<std::string> bad_modules;
    if (text.has_value()) {
      const std::string t = lower(*text);
      if (t.find("pam_exec") != std::string::npos) {
        bad_modules.push_back("pam_exec runs an external program during authentication");
      }
      for (const std::string& p : absolute_paths_in(*text)) {
        if (p.ends_with(".so") && !(p.starts_with("/lib/") || p.starts_with("/usr/lib/") ||
                                    p.starts_with("/lib64/") || p.starts_with("/usr/lib64/") ||
                                    p.starts_with("/lib32/") || p.starts_with("/usr/lib32/"))) {
          bad_modules.push_back("loads PAM module " + p.substr(0, 256) +
                                " from outside the system library directories");
        }
      }
      if (indicator.has_value()) {
        bad_modules.push_back("contains '" + *indicator + "'");
      }
      // "auth sufficient pam_permit.so": anyone authenticates as anyone.
      for (const std::string& line : lines_of(without_comment_lines(t))) {
        if (line.find("auth") != std::string::npos &&
            line.find("sufficient") != std::string::npos &&
            line.find("pam_permit") != std::string::npos) {
          bad_modules.push_back("'auth sufficient pam_permit.so' lets anyone authenticate");
          break;
        }
      }
    }
    if (!bad_modules.empty()) {
      report(Severity::Critical, "PAM configuration /" + path + ": " + join(bad_modules, "; "));
    } else if (core_stack && !owner) {
      report(Severity::Critical,
             "replaces the core PAM stack /" + path + " used by every login path");
    } else if (!text.has_value() && !core_stack && !owner && !own &&
               shipped_programs_.count(service) == 0) {
      // A package's own service definition with ordinary modules is normal
      // (display managers, screen lockers, daemons); one that cannot be
      // inspected is not.
      report(Severity::High, "installs PAM service /" + path +
                                 " for a program the package does not ship" + uninspected);
    }
    return ok();
  }

  // --- Supply chain -----------------------------------------------------------------

  std::optional<std::uint32_t> find_entry(EntryStream stream, std::string_view normalized) const {
    std::optional<std::uint32_t> found;
    for (std::size_t i = 0; i < m_.entries.size(); ++i) {
      const ManifestEntry& e = m_.entries[i];
      if (e.stream == stream && e.type == EntryType::Regular &&
          ingestion::normalize_member_path(e.path).path == normalized) {
        found = static_cast<std::uint32_t>(i);  // the last occurrence is the one extracted
      }
    }
    return found;
  }

  void report_relations(const std::vector<PackageRelation>& relations,
                        const std::vector<std::string>& declaring, const std::string& path,
                        const std::string& where) {
    for (const PackageRelation& r : relations) {
      if (!in(kCorePackages, r.name) || historical_relation(r)) {
        continue;
      }
      const bool family =
          std::any_of(declaring.begin(), declaring.end(),
                      [&](const std::string& d) { return same_package_family(d, r.name); });
      if (family) {
        continue;
      }
      const bool alternative =
          r.field == "Conflicts" && r.name == "systemd" &&
          std::any_of(declaring.begin(), declaring.end(),
                      [&](const std::string& d) { return in(kSystemdAlternatives, d); });
      if (alternative) {
        continue;
      }
      std::string version = r.op.empty() ? "unversioned" : r.op + " " + r.version;
      const std::string who = declaring.empty() ? std::string("a package without a static name")
                                                : "package '" + join(declaring, "', '") + "'";
      std::optional<SourceLocation> loc;
      if (r.line != 0) {
        loc = SourceLocation{r.line, 0};
      }
      add(kRuleSupplyMetadata, Category::SupplyChain, Severity::High,
          r.field == "Conflicts" ? Confidence::Medium : Confidence::High, path, m_.artifact_sha256,
          where + r.field + ": " + r.name + " (" + version + ") declared by " + who +
              ", which is not part of the " + r.name + " package family",
          kMetadataText, loc);
    }
  }

  Result<void> check_supply_chain() {
    if (m_.format == PackageFormat::Deb || m_.format == PackageFormat::Arch) {
      const bool deb = m_.format == PackageFormat::Deb;
      const auto index = deb ? find_entry(EntryStream::DebControl, "control")
                             : find_entry(EntryStream::ArchPackage, ".PKGINFO");
      if (!index.has_value()) {
        return ok();
      }
      const ManifestEntry& e = m_.entries[*index];
      auto content = content_of(e, *index);
      if (!content) {
        return fail(std::move(content).error());
      }
      if (!content->has_value()) {
        return ok();
      }
      const std::vector<PackageRelation> relations =
          deb ? debian_relations(**content) : pkginfo_relations(**content);
      std::vector<std::string> declaring;
      if (!package_.empty()) {
        declaring.push_back(package_);
      }
      report_relations(relations, declaring, ingestion::display_path(e), "");
      return ok();
    }
    // PKGBUILD artifacts.
    const auto index = find_entry(EntryStream::BuildDirectory, "PKGBUILD");
    if (!index.has_value()) {
      return ok();
    }
    const ManifestEntry& e = m_.entries[*index];
    if (e.size > options_.parse_limits.max_bytes) {
      return ok();  // the script analyzer reports it unanalysable (coverage gate)
    }
    auto content = content_of(e, *index);
    if (!content) {
      return fail(std::move(content).error());
    }
    if (!content->has_value()) {
      return ok();
    }
    check_pkgbuild(**content, e);
    return ok();
  }

  void check_pkgbuild(const std::string& text, const ManifestEntry& e) {
    auto parser = bash::BashParser::create();
    if (!parser) {
      return;  // the script analyzer reports the missing grammar (coverage gate)
    }
    auto parsed = parser->parse(text, options_.parse_limits);
    if (!parsed) {
      return;  // unparsable PKGBUILDs fail closed in the script analyzer
    }
    auto model = shell::build_model(*parsed, shell::ScriptKind::ArchPkgbuild, *parser,
                                    options_.model_limits);
    if (!model) {
      return;
    }
    const Lines lines(text);
    const std::string path = ingestion::display_path(e);
    const Sha256Digest& digest = *e.sha256;

    // Global arrays as makepkg sees them after sourcing the PKGBUILD.
    std::map<std::string, std::vector<shell::Word>> arrays;
    std::map<std::string, std::map<std::string, std::vector<shell::Word>>> per_function;
    for (const shell::Assignment& a : model->assignments) {
      std::vector<shell::Word> values = a.array ? a.elements : std::vector<shell::Word>{a.value};
      auto& target = a.function.empty() ? arrays[a.name] : per_function[a.function][a.name];
      if (a.append) {
        target.insert(target.end(), values.begin(), values.end());
      } else {
        target = std::move(values);
      }
    }

    // SUP-SRC-001.
    const bool pgp = !arrays["validpgpkeys"].empty();
    for (const auto& [name, sources] : arrays) {
      if (name != "source" && !name.starts_with("source_")) {
        continue;
      }
      const std::string suffix = name.substr(6);
      std::set<std::string> file_names;
      std::vector<SourceEntry> parsed_sources;
      for (const shell::Word& w : sources) {
        parsed_sources.push_back(parse_source_entry(w.text));
        file_names.insert(parsed_sources.back().file_name);
      }
      for (std::size_t i = 0; i < sources.size(); ++i) {
        const SourceEntry& s = parsed_sources[i];
        if (s.scheme.empty() || s.vcs) {
          continue;  // local file or VCS checkout
        }
        if (s.scheme != "http" && s.scheme != "https" && s.scheme != "ftp") {
          continue;
        }
        bool integrity = false;
        for (const std::string_view algo : kChecksumArrays) {
          const auto it = arrays.find(std::string(algo) + suffix);
          if (it != arrays.end() && i < it->second.size()) {
            const shell::Word& sum = it->second[i];
            if (!sum.text.empty() && sum.text != "SKIP") {
              integrity = true;
            }
          }
        }
        const bool signature_file = s.file_name.ends_with(".sig") ||
                                    s.file_name.ends_with(".asc") || s.file_name.ends_with(".sign");
        const bool signed_source = pgp && (file_names.count(s.file_name + ".sig") != 0 ||
                                           file_names.count(s.file_name + ".asc") != 0 ||
                                           file_names.count(s.file_name + ".sign") != 0);
        std::vector<std::string> reasons;
        bool high = false;
        const bool plaintext = s.scheme == "http" || s.scheme == "ftp";
        if (plaintext) {
          reasons.push_back("plaintext " + lower(s.scheme) + " download");
        }
        if (!s.host.empty() && is_ip_literal_host(s.host)) {
          reasons.push_back("raw IP address host " + s.host);
          high = true;
        }
        if (!s.host.empty() && is_url_shortener(s.host)) {
          reasons.push_back("URL shortener " + s.host + " hides the real origin");
          high = true;
        }
        if (!integrity && !signature_file && !signed_source) {
          reasons.push_back("checksum is SKIP, so the download is not verified");
          high = high || plaintext;
        }
        if (reasons.empty()) {
          continue;
        }
        add(kRuleSupplySource, Category::SupplyChain, high ? Severity::High : Severity::Medium,
            Confidence::High, path, digest,
            name + "[" + std::to_string(i) + "] '" + sources[i].text.substr(0, 512) +
                "': " + join(reasons, "; "),
            kSourceText, lines.at(sources[i].offset));
      }
    }

    // SUP-META-001: global relations apply to every pkgname, function-level
    // ones (package_foo) to that split package.
    std::vector<std::string> pkgnames;
    for (const shell::Word& w : arrays["pkgname"]) {
      if (w.is_static && !w.text.empty()) {
        pkgnames.push_back(lower(w.text));
      }
    }
    if (pkgnames.empty() && m_.metadata.name.has_value()) {
      pkgnames.push_back(*m_.metadata.name);
    }
    const auto relations_of = [&](const std::map<std::string, std::vector<shell::Word>>& vars) {
      std::vector<PackageRelation> out;
      static constexpr std::array<std::pair<std::string_view, std::string_view>, 3> kFields{
          {{"replaces", "Replaces"}, {"provides", "Provides"}, {"conflicts", "Conflicts"}}};
      for (const auto& [var, field] : kFields) {
        const auto it = vars.find(std::string(var));
        if (it == vars.end()) {
          continue;
        }
        for (const shell::Word& w : it->second) {
          if (!w.is_static) {
            continue;
          }
          PackageRelation r = arch_relation(field, w.text);
          r.line = lines.at(w.offset).line;
          if (!r.name.empty()) {
            out.push_back(std::move(r));
          }
        }
      }
      return out;
    };
    report_relations(relations_of(arrays), pkgnames, path, "");
    for (const auto& [function, vars] : per_function) {
      if (!function.starts_with("package_")) {
        continue;
      }
      report_relations(relations_of(vars), {lower(function.substr(8))}, path, function + "(): ");
    }
  }

  const PackageManifest& m_;
  BlobSource& blobs_;
  const FsAnalysisOptions& options_;
  FindingBudget budget_;
  std::string package_;
  std::set<std::string> shipped_;
  std::set<std::string> shipped_programs_;
  std::set<std::uint32_t> autorun_critical_;  // entries with a critical auto-run finding
};

}  // namespace

// --- Public helpers -----------------------------------------------------------------

std::vector<PackageRelation> debian_relations(std::string_view control) {
  std::vector<PackageRelation> out;
  struct Field {
    std::string name;
    std::string value;
    std::uint32_t line{0};
  };
  std::vector<Field> fields;
  std::size_t pos = 0;
  std::uint32_t line_no = 0;
  while (pos < control.size()) {
    const std::size_t nl = control.find('\n', pos);
    const std::string_view line =
        control.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
    pos = nl == std::string_view::npos ? control.size() : nl + 1;
    ++line_no;
    if (trim(line).empty()) {
      if (!fields.empty()) {
        break;  // end of the first stanza
      }
      continue;
    }
    if (line.front() == '#') {
      continue;
    }
    if (line.front() == ' ' || line.front() == '\t') {
      if (!fields.empty()) {
        fields.back().value += ' ';
        fields.back().value += std::string(trim(line));
      }
      continue;
    }
    const std::size_t colon = line.find(':');
    if (colon == std::string_view::npos) {
      continue;
    }
    fields.push_back(Field{lower(trim(line.substr(0, colon))),
                           std::string(trim(line.substr(colon + 1))), line_no});
  }
  for (const Field& f : fields) {
    std::string field;
    if (f.name == "replaces") {
      field = "Replaces";
    } else if (f.name == "provides") {
      field = "Provides";
    } else if (f.name == "conflicts") {
      field = "Conflicts";
    } else {
      continue;
    }
    std::size_t at = 0;
    const std::string_view value = f.value;
    while (at <= value.size()) {
      const std::size_t sep = value.find_first_of(",|", at);
      std::string_view item =
          trim(value.substr(at, sep == std::string_view::npos ? std::string_view::npos : sep - at));
      at = sep == std::string_view::npos ? value.size() + 1 : sep + 1;
      if (item.empty()) {
        continue;
      }
      PackageRelation r;
      r.field = field;
      r.line = f.line;
      std::size_t n = 0;
      while (n < item.size() && (std::isalnum(static_cast<unsigned char>(item[n])) != 0 ||
                                 item[n] == '+' || item[n] == '-' || item[n] == '.')) {
        ++n;
      }
      r.name = lower(item.substr(0, n));
      const std::size_t open = item.find('(');
      if (open != std::string_view::npos) {
        const std::size_t close = item.find(')', open);
        std::string_view inner = trim(item.substr(
            open + 1, close == std::string_view::npos ? std::string_view::npos : close - open - 1));
        std::size_t o = 0;
        while (o < inner.size() && (inner[o] == '<' || inner[o] == '>' || inner[o] == '=')) {
          ++o;
        }
        r.op = std::string(inner.substr(0, o));
        r.version = std::string(trim(inner.substr(o)));
      }
      if (!r.name.empty()) {
        out.push_back(std::move(r));
      }
    }
  }
  return out;
}

PackageRelation arch_relation(std::string_view field, std::string_view text) {
  PackageRelation r;
  r.field = std::string(field);
  text = trim(text);
  // Optional ": description" (optdepends style) is not used by these fields,
  // but tolerate it.
  const std::size_t colon = text.find(": ");
  if (colon != std::string_view::npos) {
    text = text.substr(0, colon);
  }
  const std::size_t op = text.find_first_of("<>=");
  r.name = lower(trim(text.substr(0, op)));
  if (op != std::string_view::npos) {
    std::size_t end = op;
    while (end < text.size() && (text[end] == '<' || text[end] == '>' || text[end] == '=')) {
      ++end;
    }
    r.op = std::string(text.substr(op, end - op));
    r.version = std::string(trim(text.substr(end)));
  }
  return r;
}

std::vector<PackageRelation> pkginfo_relations(std::string_view pkginfo) {
  std::vector<PackageRelation> out;
  std::size_t pos = 0;
  std::uint32_t line_no = 0;
  while (pos < pkginfo.size()) {
    const std::size_t nl = pkginfo.find('\n', pos);
    const std::string_view line =
        pkginfo.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
    pos = nl == std::string_view::npos ? pkginfo.size() : nl + 1;
    ++line_no;
    const std::size_t eq = line.find(" = ");
    if (eq == std::string_view::npos || line.starts_with("#")) {
      continue;
    }
    const std::string_view key = trim(line.substr(0, eq));
    std::string_view field;
    if (key == "replaces") {
      field = "Replaces";
    } else if (key == "provides") {
      field = "Provides";
    } else if (key == "conflict" || key == "conflicts") {
      field = "Conflicts";
    } else {
      continue;
    }
    PackageRelation r = arch_relation(field, line.substr(eq + 3));
    r.line = line_no;
    if (!r.name.empty()) {
      out.push_back(std::move(r));
    }
  }
  return out;
}

bool same_package_family(std::string_view declaring_in, std::string_view core) {
  const std::string declaring = lower(declaring_in);
  if (declaring.empty() || core.empty()) {
    return false;
  }
  if (declaring == core) {
    return true;
  }
  // sudo-ldap, systemd-git, glibc-eac, libc6.1, bash-static, pacman-git, ...
  return declaring.size() > core.size() && std::string_view(declaring).starts_with(core) &&
         (is_sep(declaring[core.size()]) || is_digit(declaring[core.size()]));
}

bool historical_relation(const PackageRelation& r) noexcept {
  return !r.version.empty() && (r.op == "<<" || r.op == "<" || r.op == "<=");
}

bool name_relates_to_package(std::string_view file_name, std::string_view package_in) {
  std::string n = lower(file_name);
  // Strip ordering prefixes ("20listchanges", "0anacron", "99-needrestart")
  // and extensions ("foo.conf").
  std::size_t lead = 0;
  while (lead < n.size() && (is_digit(n[lead]) || n[lead] == '-' || n[lead] == '_')) {
    ++lead;
  }
  n = n.substr(lead);
  if (const auto dot = n.find('.'); dot != std::string::npos) {
    n.resize(dot);
  }
  const std::string p = lower(package_in);
  if (n.empty() || p.empty()) {
    return false;
  }
  if (n == p) {
    return true;
  }
  if (p.size() > n.size() && p.starts_with(n) && (is_sep(p[n.size()]) || is_digit(p[n.size()]))) {
    return true;  // "php" / "php8.2-common", "apt" / "apt-utils"
  }
  if (n.size() > p.size() && n.starts_with(p) && (is_sep(n[p.size()]) || is_digit(n[p.size()]))) {
    return true;  // "lightdm-autologin" / "lightdm", "apt-compat" / "apt"
  }
  if (p.size() > n.size() && p.ends_with(n) && is_sep(p[p.size() - n.size() - 1])) {
    return true;  // "listchanges" / "apt-listchanges"
  }
  const std::string tn = token_of(n);
  return tn.size() >= 3 && tn == token_of(p);  // "gdm-password" / "gdm3"
}

SourceEntry parse_source_entry(std::string_view text) {
  SourceEntry s;
  s.text = std::string(text);
  std::string_view url = text;
  std::string local;
  if (const auto dc = text.find("::"); dc != std::string_view::npos) {
    local = std::string(text.substr(0, dc));
    url = text.substr(dc + 2);
  }
  const auto scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos) {
    s.file_name = local.empty() ? std::string(basename_of(url)) : local;
    return s;  // local file
  }
  std::string scheme = lower(url.substr(0, scheme_end));
  if (const auto plus = scheme.find('+'); plus != std::string::npos) {
    s.vcs = true;  // git+https, svn+http, hg+..., bzr+..., fossil+...
    scheme = scheme.substr(plus + 1);
  }
  if (scheme == "git" || scheme == "svn" || scheme == "hg" || scheme == "bzr" ||
      scheme == "fossil") {
    s.vcs = true;
  }
  s.scheme = scheme;
  std::string_view rest = url.substr(scheme_end + 3);
  const auto host_end = rest.find_first_of("/?#");
  std::string_view authority = rest.substr(0, host_end);
  if (const auto at = authority.rfind('@'); at != std::string_view::npos) {
    authority = authority.substr(at + 1);
  }
  std::string_view host = authority;
  if (host.starts_with("[")) {
    const auto close = host.find(']');
    host = host.substr(0, close == std::string_view::npos ? host.size() : close + 1);
  } else if (const auto colon = host.rfind(':'); colon != std::string_view::npos) {
    host = host.substr(0, colon);
  }
  s.host = host.find_first_of("${}`") == std::string_view::npos ? lower(host) : std::string{};
  std::string_view path =
      host_end == std::string_view::npos ? std::string_view{} : rest.substr(host_end);
  if (const auto cut = path.find_first_of("?#"); cut != std::string_view::npos) {
    path = path.substr(0, cut);
  }
  s.file_name = local.empty() ? std::string(basename_of(path)) : local;
  return s;
}

bool is_ip_literal_host(std::string_view host) noexcept {
  if (host.empty()) {
    return false;
  }
  if (host.front() == '[') {
    return true;  // IPv6 literal
  }
  if (host.starts_with("0x") && host.size() > 2) {
    return std::all_of(host.begin() + 2, host.end(),
                       [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; });
  }
  return std::all_of(host.begin(), host.end(), [](char c) { return is_digit(c) || c == '.'; }) &&
         std::any_of(host.begin(), host.end(), [](char c) { return is_digit(c); });
}

bool is_url_shortener(std::string_view host) noexcept {
  return std::any_of(kShorteners.begin(), kShorteners.end(), [&](std::string_view s) {
    return host == s ||
           (host.size() > s.size() && host.ends_with(s) && host[host.size() - s.size() - 1] == '.');
  });
}

Result<FsAnalysis> analyze_filesystem(const PackageManifest& manifest, BlobSource& blobs,
                                      const FsAnalysisOptions& options) {
  FsAnalyzer analyzer(manifest, blobs, options);
  return analyzer.run();
}

}  // namespace packguard::analyzers
