// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Analysis of the files the system runs by itself, and of the scripts of the
// same package they lead to (autorun.hpp).

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <packguard/analyzers/autorun.hpp>
#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/analyzers/perl_analyzer.hpp>
#include <packguard/analyzers/text_scan.hpp>

namespace packguard::analyzers::autorun {

using ingestion::ContentKind;
using ingestion::EntryType;
using ingestion::ManifestEntry;
using ingestion::PackageManifest;
using shell::Command;
using shell::ScriptModel;
using shell::Word;

namespace {

// --- Rules ------------------------------------------------------------------------------

constexpr std::array<std::string_view, 13> kSystemChangeRules = {
    "AST-SEC-001",      // sudo rules
    "AST-SEC-002",      // account databases
    "AST-SEC-003",      // accounts with UID 0
    "AST-SEC-007",      // insecure SSH daemon options
    "AST-SEC-009",      // AppArmor / SELinux switched off
    "AST-SEC-010",      // SELinux configuration
    "AST-SEC-013",      // setuid programs
    "AST-PERSIST-001",  // ld.so.preload
    "AST-PERSIST-004",  // udev rules that run programs
    "AST-PERSIST-006",  // PAM
    "AST-PERSIST-009",  // SSH keys
    "AST-PERSIST-010",  // users' shell startup files
    "AST-PERSIST-014",  // modprobe install commands
};

// A script of /etc/profile.d that edits its user's ~/.bashrc already runs at
// every login: it gains nothing over that user, so it is medium there.
constexpr std::string_view kUserStartupRule = "AST-PERSIST-010";

// Issues kept per package. A critical one always finds room.
constexpr std::size_t kMaxIssues = 1024;
// Nested scripts per file: the commands of a configuration file are analysed
// as one text, and each may be an "sh -c".
constexpr std::size_t kMaxNestedScripts = 1024;
constexpr std::size_t kMaxPathTokens = 8192;
constexpr std::size_t kMaxLinkSteps = 64;
constexpr std::size_t kMaxSuffixMatches = 16;
constexpr std::size_t kMaxExcerptBytes = 300;

constexpr std::array<std::string_view, 5> kProgramDirs = {"usr/local/sbin/", "usr/local/bin/",
                                                          "usr/sbin/", "usr/bin/", "usr/games/"};

// Programs that print what is already on the system. A shell that runs their
// output runs computed code, like eval, which daemons' scripts do a lot;
// anything else in front of "| sh" can bring the code from outside.
constexpr std::array<std::string_view, 34> kLocalText = {
    "cat",   "echo",  "printf", "sed",  "awk",  "gawk",  "mawk", "nawk", "grep",
    "egrep", "fgrep", "tr",     "cut",  "sort", "uniq",  "head", "tail", "find",
    "ls",    "tee",   "rev",    "fold", "fmt",  "paste", "join", "seq",  "stat",
    "wc",    "test",  "[",      "[[",   "true", "read",  ":"};

// Interpreters of init scripts that are themselves shell frameworks.
constexpr std::array<std::string_view, 3> kShellFrameworks = {"init-d-script", "openrc-run",
                                                              "runscript"};

// --- Text helpers -------------------------------------------------------------------------

std::string_view basename_of(std::string_view path) noexcept {
  const auto slash = path.rfind('/');
  return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

std::string_view dirname_of(std::string_view path) noexcept {
  const auto slash = path.rfind('/');
  return slash == std::string_view::npos ? std::string_view{} : path.substr(0, slash);
}

bool is_blank(char c) noexcept {
  return c == ' ' || c == '\t';
}

bool is_name_char(char c) noexcept {
  return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_' || c == '-';
}

bool contains(std::string_view text, std::string_view needle) noexcept {
  return text.find(needle) != std::string_view::npos;
}

template <std::size_t N>
bool contains_any(std::string_view text, const std::array<std::string_view, N>& needles) {
  return std::any_of(needles.begin(), needles.end(),
                     [&](std::string_view n) { return contains(text, n); });
}

// The code lines of a script in any language with '#' or '//' comments,
// continued lines joined, lower case, without quotes and backslashes:
// c""ur\l and "curl" both read curl.
std::vector<std::string> plain_code_lines(std::string_view text) {
  std::vector<std::string> out;
  std::string line;
  bool continued = false;
  bool comment = false;
  std::size_t start = 0;
  while (start <= text.size()) {
    const std::size_t nl = std::min(text.find('\n', start), text.size());
    std::string_view raw = text.substr(start, nl - start);
    start = nl + 1;
    if (!continued) {
      line.clear();
      std::string_view t = raw;
      while (!t.empty() && is_blank(t.front())) {
        t.remove_prefix(1);
      }
      comment = t.starts_with("#") || t.starts_with("//");
    }
    continued = !comment && raw.ends_with('\\');  // a comment ends with its line
    if (!comment) {
      for (const char c : raw) {
        if (c != '\'' && c != '"' && c != '\\') {
          line.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
      }
    }
    if (continued && start <= text.size()) {
      line.push_back(' ');
      continue;
    }
    if (!comment && !line.empty()) {
      out.push_back(std::move(line));
      line.clear();
    }
    continued = false;
  }
  return out;
}

// Position of `name` used as a command word: no name character before it
// ("/usr/bin/curl" counts), a blank after it.
std::size_t find_command_word(std::string_view line, std::string_view name, std::size_t from = 0) {
  for (std::size_t i = line.find(name, from); i != std::string_view::npos;
       i = line.find(name, i + 1)) {
    const bool left = i == 0 || (!is_name_char(line[i - 1]) && line[i - 1] != '.');
    const std::size_t end = i + name.size();
    if (left && end < line.size() && is_blank(line[end])) {
      return i;
    }
  }
  return std::string_view::npos;
}

constexpr std::array<std::string_view, 6> kFetchers = {"curl",   "wget", "wget2",
                                                       "aria2c", "axel", "lwp-request"};

std::size_t find_fetcher(std::string_view line, std::size_t from = 0) {
  std::size_t best = std::string_view::npos;
  for (const std::string_view f : kFetchers) {
    best = std::min(best, find_command_word(line, f, from));
  }
  return best;
}

// Offset of a pipe into a shell: "| sh", "|bash -s", "| sudo /bin/dash".
std::size_t find_pipe_to_shell(std::string_view line, std::size_t from = 0) {
  for (std::size_t i = line.find('|', from); i != std::string_view::npos;
       i = line.find('|', i + 1)) {
    if (i + 1 < line.size() && line[i + 1] == '|') {
      ++i;  // "||"
      continue;
    }
    std::size_t j = i + 1;
    for (;;) {
      while (j < line.size() && (is_blank(line[j]) || line[j] == '&')) {
        ++j;
      }
      std::size_t end = j;
      while (end < line.size() && !is_blank(line[end]) &&
             std::string_view(";|&()<>`,]}").find(line[end]) == std::string_view::npos) {
        ++end;
      }
      const std::string_view word = basename_of(line.substr(j, end - j));
      if (shell::is_shell(word)) {
        return i;
      }
      if ((word == "sudo" || word == "env" || word == "exec" || word == "nohup") && end > j) {
        j = end;
        continue;
      }
      break;
    }
  }
  return std::string_view::npos;
}

std::string excerpt(std::string_view text) {
  while (!text.empty() && is_blank(text.front())) {
    text.remove_prefix(1);
  }
  return printable_excerpt(text, kMaxExcerptBytes);
}

// Scripts that run inside the initramfs, where /etc is not the system's:
// everything below scripts/ of initramfs-tools, the runtime hooks of
// mkinitcpio, and dracut's modules except the module-setup.sh that builds
// the image on the running system.
bool runs_in_initramfs(std::string_view path) noexcept {
  static constexpr std::array<std::string_view, 5> kTrees = {
      "usr/share/initramfs-tools/scripts/", "etc/initramfs-tools/scripts/",
      "usr/lib/initcpio/hooks/", "etc/initcpio/hooks/", "usr/lib/dracut/modules.d/"};
  if (path == "usr/share/initramfs-tools/init") {
    return true;
  }
  return std::any_of(kTrees.begin(), kTrees.end(),
                     [&](std::string_view t) { return path.starts_with(t); }) &&
         basename_of(path) != "module-setup.sh";
}

// Files that run in the session of the user who logs in, with that user's
// rights.
bool in_user_session(std::string_view label, std::string_view root) noexcept {
  return label == "shell startup" || label == "desktop autostart" ||
         root.starts_with("/etc/X11/") || root.starts_with("/etc/xdg/") ||
         contains(root, "/systemd/user/") || contains(root, "/dbus-1/services/");
}

// "<operation> -> <target>": the target is below the home directory of
// whoever runs the script.
bool changes_own_home(std::string_view evidence) noexcept {
  const std::size_t arrow = evidence.find(" -> ");
  if (arrow == std::string_view::npos) {
    return false;
  }
  const std::string_view target = evidence.substr(arrow + 4);
  return target.starts_with("~/") || target.starts_with("${HOME}/") || target.starts_with("$HOME/");
}

// Compressed or compiled data, for files nothing says are code.
bool looks_binary(std::string_view text) noexcept {
  const std::string_view head = text.substr(0, 8192);
  const auto control = std::count_if(head.begin(), head.end(), [](char c) {
    const auto b = static_cast<unsigned char>(c);
    return b < 0x20 && (b < 0x09 || b > 0x0d) && b != 0x1b;
  });
  return head.find('\0') != std::string_view::npos ||
         static_cast<std::size_t>(control) * 50 > head.size();
}

// Both a network primitive and a way to run what it returns, in the code of
// an inline interpreter: python3 -c 'exec(urlopen("http://...").read())'.
bool fetches_and_executes(std::string_view code) {
  static constexpr std::array<std::string_view, 17> kFetch = {"urlopen",
                                                              "urllib",
                                                              "urlretrieve",
                                                              "requests.get",
                                                              "http.client",
                                                              "socket",
                                                              "lwp::",
                                                              "http::tiny",
                                                              "net::http",
                                                              "net/http",
                                                              "open-uri",
                                                              "fsockopen",
                                                              "curl_exec",
                                                              "child_process.exec(curl",
                                                              "/dev/tcp/",
                                                              "http.get(",
                                                              "file_get_contents(http"};
  static constexpr std::array<std::string_view, 18> kExecute = {
      "exec(",   "exec ",      "eval(",     "eval ",      "os.system", "os.popen",
      "os.exec", "subprocess", "pty.spawn", "system(",    "system ",   "popen",
      "`",       "qx",         "os.dup2",   "shell_exec", "passthru",  "proc_open"};
  std::string plain;
  for (const char c : code) {
    if (c != '\'' && c != '"') {
      plain.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
  }
  return contains_any(plain, kFetch) && contains_any(plain, kExecute);
}

// Replaces the line numbers an analyzer wrote into its evidence, which count
// the lines of extracted text, by those of the file.
std::string with_source_lines(std::string evidence, const std::vector<std::uint32_t>& lines) {
  static constexpr std::string_view kMark = "(line ";
  std::size_t at = 0;
  while ((at = evidence.find(kMark, at)) != std::string::npos) {
    at += kMark.size();
    std::size_t end = at;
    std::size_t n = 0;
    while (end < evidence.size() && std::isdigit(static_cast<unsigned char>(evidence[end])) != 0 &&
           end - at < 9) {
      n = n * 10 + static_cast<std::size_t>(evidence[end] - '0');
      ++end;
    }
    if (end > at && end < evidence.size() && evidence[end] == ')' && n >= 1 && n <= lines.size()) {
      evidence.replace(at, end - at, std::to_string(lines[n - 1]));
    }
  }
  return evidence;
}

// Pathname expansion of one component: '*', '?' and bracket expressions, which
// match any character here. Linear backtracking, unlike fnmatch(3) on hostile
// patterns; '*' does not match hidden names.
bool glob_matches(std::string_view pattern, std::string_view name) noexcept {
  if (name.starts_with('.') && !pattern.starts_with('.')) {
    return false;
  }
  std::size_t p = 0;
  std::size_t n = 0;
  std::size_t star = std::string_view::npos;
  std::size_t resume = 0;
  while (n < name.size()) {
    if (p < pattern.size() && pattern[p] == '*') {
      star = p++;
      resume = n;
      continue;
    }
    std::size_t next = p + 1;
    bool one = p < pattern.size() && (pattern[p] == '?' || pattern[p] == name[n]);
    if (p < pattern.size() && pattern[p] == '[') {
      if (const std::size_t close = pattern.find(']', p + 2); close != std::string_view::npos) {
        one = true;
        next = close + 1;
      }
    }
    if (one) {
      p = next;
      ++n;
    } else if (star != std::string_view::npos) {
      p = star + 1;
      n = ++resume;
    } else {
      return false;
    }
  }
  while (p < pattern.size() && pattern[p] == '*') {
    ++p;
  }
  return p == pattern.size();
}

// --- Payload index --------------------------------------------------------------------------

// The installed files of the package by path (usr-merged), by name and by
// directory. Paths resolve through the links the package ships.
class PayloadIndex {
 public:
  explicit PayloadIndex(const PackageManifest& m) : m_(m) {
    for (std::size_t i = 0; i < m.entries.size(); ++i) {
      const ManifestEntry& e = m.entries[i];
      if (!is_installed_payload(e) ||
          (e.type != EntryType::Regular && e.type != EntryType::Symlink &&
           e.type != EntryType::Hardlink)) {
        continue;
      }
      const ingestion::NormalizedPath np = ingestion::normalize_member_path(e.path);
      if (np.path.empty() || np.escapes) {
        continue;
      }
      const auto index = static_cast<std::uint32_t>(i);
      std::string path = usr_merged(np.path);
      by_name_[std::string(basename_of(path))].push_back(index);
      by_directory_[std::string(dirname_of(path))].push_back(index);
      if (e.type == EntryType::Symlink) {
        symlinks_.insert(path);
      }
      paths_.emplace(index, path);
      by_path_[std::move(path)].push_back(index);
    }
  }

  // "usr/lib/x/run": the install path of an entry.
  [[nodiscard]] const std::string& path(std::uint32_t entry) const { return paths_.at(entry); }

  // The regular members a path leads to: normally one; both files when the
  // package ships /bin/x and /usr/bin/x.
  [[nodiscard]] std::vector<std::uint32_t> resolve(std::string_view path) const {
    std::vector<std::uint32_t> out;
    std::vector<std::string> pending{usr_merged(ingestion::normalize_member_path(path).path)};
    std::set<std::string> seen;
    while (!pending.empty() && seen.size() < kMaxLinkSteps) {
      const std::string p = std::move(pending.back());
      pending.pop_back();
      if (p.empty() || !seen.insert(p).second) {
        continue;
      }
      if (const auto it = by_path_.find(p); it != by_path_.end()) {
        for (const std::uint32_t index : it->second) {
          const ManifestEntry& e = m_.entries[index];
          if (e.type == EntryType::Regular) {
            if (std::find(out.begin(), out.end(), index) == out.end()) {
              out.push_back(index);
            }
          } else if (e.type == EntryType::Symlink) {
            pending.push_back(usr_merged(ingestion::resolve_link_target(p, e.link_target).path));
          } else {
            pending.push_back(usr_merged(ingestion::normalize_member_path(e.link_target).path));
          }
        }
        continue;
      }
      // A directory of the path may be a link the package ships.
      if (symlinks_.empty()) {
        continue;
      }
      for (std::size_t slash = p.find('/'); slash != std::string::npos;
           slash = p.find('/', slash + 1)) {
        const std::string prefix = p.substr(0, slash);
        if (symlinks_.count(prefix) == 0) {
          continue;
        }
        for (const std::uint32_t index : by_path_.at(prefix)) {
          const ManifestEntry& e = m_.entries[index];
          if (e.type == EntryType::Symlink) {
            pending.push_back(usr_merged(
                ingestion::resolve_link_target(prefix, e.link_target).path + p.substr(slash)));
          }
        }
      }
    }
    return out;
  }

  // Members whose path ends in `suffix` ("/helpers/run"), at most a few.
  [[nodiscard]] std::vector<std::uint32_t> ending_in(std::string_view suffix) const {
    std::vector<std::uint32_t> out;
    const auto it = by_name_.find(std::string(basename_of(suffix)));
    if (it == by_name_.end()) {
      return out;
    }
    for (const std::uint32_t index : it->second) {
      if (("/" + path(index)).ends_with(suffix)) {
        add_resolved(index, out);
        if (out.size() >= kMaxSuffixMatches) {
          break;
        }
      }
    }
    return out;
  }

  // Members directly in `directory` whose name matches the glob `pattern`.
  [[nodiscard]] std::vector<std::uint32_t> matching(std::string_view directory,
                                                    std::string_view pattern) const {
    std::vector<std::uint32_t> out;
    const auto it =
        by_directory_.find(usr_merged(ingestion::normalize_member_path(directory).path));
    if (it == by_directory_.end()) {
      return out;
    }
    for (const std::uint32_t index : it->second) {
      if (glob_matches(pattern, basename_of(path(index)))) {
        add_resolved(index, out);
      }
    }
    return out;
  }

 private:
  void add_resolved(std::uint32_t index, std::vector<std::uint32_t>& out) const {
    if (m_.entries[index].type == EntryType::Regular) {
      out.push_back(index);
      return;
    }
    for (const std::uint32_t target : resolve(path(index))) {
      out.push_back(target);
    }
  }

  const PackageManifest& m_;
  std::map<std::string, std::vector<std::uint32_t>> by_path_;
  std::map<std::string, std::vector<std::uint32_t>> by_name_;
  std::map<std::string, std::vector<std::uint32_t>> by_directory_;
  std::map<std::uint32_t, std::string> paths_;
  std::set<std::string> symlinks_;
};

// --- The scan ---------------------------------------------------------------------------------

enum class Language : std::uint8_t { ByShebang, Shell, Perl, Other };

class Scanner {
 public:
  Scanner(const PackageManifest& manifest, const ContentReader& read, const ScanOptions& options)
      : m_(manifest), read_(read), options_(options), index_(manifest) {
    analysis_.package_name = options.package_name;
    analysis_.shipped_paths = shipped_paths(manifest);
    analysis_.parse_limits = options.parse_limits;
    analysis_.model_limits = options.model_limits;
    analysis_.model_limits.max_nested_scripts =
        std::max(analysis_.model_limits.max_nested_scripts, kMaxNestedScripts);
    analysis_.perl_limits = options.perl_limits;
    analysis_.only_rules = system_change_rules();
    analysis_.keep_model = true;
  }

  Result<ScanResult> run() {
    seed();
    if (queue_.empty()) {
      return std::move(out_);
    }
    auto parser = bash::BashParser::create();
    if (!parser) {
      return fail(std::move(parser).error());  // a broken build, not a property of the package
    }
    parser_.emplace(std::move(*parser));
    while (!queue_.empty() && !failure_.has_value() && !exhausted_) {
      const Item item = std::move(queue_.front());
      queue_.pop_front();
      process(item);
    }
    if (failure_.has_value()) {
      return fail(std::move(*failure_));
    }
    drop_repeated();
    // In path order, so that two versions of a package list the same files alike.
    std::sort(out_.unread.begin(), out_.unread.end(),
              [this](const UnreadFile& a, const UnreadFile& b) {
                return index_.path(a.entry) < index_.path(b.entry);
              });
    return std::move(out_);
  }

 private:
  struct Item {
    std::uint32_t entry{0};
    Format format{Format::Executable};  // a command list, or Executable for code
    Language language{Language::ByShebang};
    std::string interpreter;  // Language::Other
    std::string label;        // of the auto-run file the chain starts at
    std::string root;         // its install path
    std::string via;          // the script that leads here, when it is not the root
    bool is_root{false};
    // False when the file is only a guess (a glob, a computed directory, the
    // input of a pipe): nothing is said about what cannot be read in it.
    bool certain{true};
    // Changes to /etc and the like concern the boot image, not the system.
    bool in_initramfs{false};
  };

  // Text handed to the shell analyzer, and where it comes from.
  struct Code {
    std::string_view text;
    const std::vector<std::uint32_t>* lines{nullptr};  // extracted text: line map
    bool commands{false};                              // from a configuration file
  };

  // --- queue ------------------------------------------------------------------------------

  // Files first: a link in an auto-run directory to another file there (a unit
  // alias) adds nothing.
  void seed() {
    seed(false);
    seed(true);
  }

  void seed(bool links) {
    for (std::size_t i = 0; i < m_.entries.size(); ++i) {
      const ManifestEntry& e = m_.entries[i];
      const bool link = e.type == EntryType::Symlink || e.type == EntryType::Hardlink;
      if (!is_installed_payload(e) || link != links || (!link && e.type != EntryType::Regular)) {
        continue;
      }
      const ingestion::NormalizedPath np = ingestion::normalize_member_path(e.path);
      if (np.path.empty() || np.escapes) {
        continue;
      }
      const std::optional<FileClass> found = classify(np.path);
      if (!found.has_value()) {
        continue;
      }
      std::vector<std::uint32_t> targets{static_cast<std::uint32_t>(i)};
      if (e.type != EntryType::Regular) {
        targets = index_.resolve(np.path);
      }
      for (const std::uint32_t target : targets) {
        Item item;
        item.entry = target;
        item.format = found->format;
        item.label = std::string(found->label);
        item.root = "/" + usr_merged(np.path);  // the same before and after the merge
        item.is_root = target == i;
        item.in_initramfs = runs_in_initramfs(index_.path(target));
        item.language = found->format == Format::Sourced  ? Language::Shell
                        : found->format == Format::CShell ? Language::Other
                                                          : Language::ByShebang;
        if (found->format == Format::CShell) {
          item.interpreter = "csh";
        }
        if (!is_command_list(found->format)) {
          // run-parts and friends only run executables: a README without a
          // "#!" line and without the executable bit is documentation.
          const ManifestEntry& t = m_.entries[target];
          if (found->format == Format::Executable && t.content != ContentKind::Script &&
              (t.mode & 0111U) == 0) {
            continue;
          }
          item.format = Format::Executable;
        }
        enqueue(std::move(item));
      }
    }
  }

  void enqueue(Item item) {
    const ManifestEntry& e = m_.entries[item.entry];
    if (e.type != EntryType::Regular || e.content == ContentKind::Elf || e.size == 0) {
      return;
    }
    const int key = is_command_list(item.format) ? 100 + static_cast<int>(item.format)
                                                 : key_of(item.language, item);
    if (visited_.insert({item.entry, key}).second) {
      queue_.push_back(std::move(item));
    }
  }

  static int key_of(Language language, const Item& item) noexcept {
    return 2 * static_cast<int>(language) + (item.in_initramfs ? 1 : 0);
  }

  // --- results ------------------------------------------------------------------------------

  static std::string origin_of(const Item& item) {
    if (item.is_root) {
      return {};
    }
    static constexpr std::size_t kMaxPath = 512;  // evidence stays below its limit
    return item.label + " " + item.root.substr(0, kMaxPath) +
           (item.via.empty() ? "" : " via /" + item.via.substr(0, kMaxPath));
  }

  void report(const Item& item, IssueKind kind, Severity severity, Confidence confidence,
              std::string evidence, std::optional<SourceLocation> location) {
    evidence.insert(0, item.is_root ? item.label + " " : std::string("script "));
    const std::string key = std::to_string(item.entry) + '\x1f' + evidence + '\x1f' +
                            std::to_string(location.has_value() ? location->line : 0U);
    if (!reported_.insert(key).second) {
      return;
    }
    Issue issue{item.entry,      kind,    severity, confidence, std::move(evidence),
                origin_of(item), location};
    if (out_.issues.size() < kMaxIssues) {
      out_.issues.push_back(std::move(issue));
      return;
    }
    if (severity == Severity::Critical) {
      const auto weaker = std::find_if(out_.issues.begin(), out_.issues.end(), [](const Issue& i) {
        return i.severity != Severity::Critical;
      });
      if (weaker != out_.issues.end()) {
        *weaker = std::move(issue);
      }
    }
  }

  // A download found in the text of a file adds nothing to one the analyzer
  // located in the same file (a script read both as sh and by its "#!" line).
  void drop_repeated() {
    const auto download = [](const Issue& i) {
      return i.kind == IssueKind::CodeExecution && i.severity == Severity::Critical;
    };
    std::set<std::uint32_t> located;
    for (const Issue& i : out_.issues) {
      if (download(i) && i.location.has_value()) {
        located.insert(i.entry);
      }
    }
    std::erase_if(out_.issues, [&](const Issue& i) {
      return download(i) && !i.location.has_value() && located.count(i.entry) != 0;
    });
  }

  void report_limit(const Item& item, const std::string& what,
                    std::optional<SourceLocation> at = std::nullopt) {
    report(item, IssueKind::TooMuch, Severity::High, Confidence::High,
           "cannot be analysed: " + what, at);
  }

  void unread(const Item& item, std::string reason) {
    if (!item.certain || !unread_.insert(item.entry).second) {
      return;
    }
    out_.unread.push_back(UnreadFile{item.entry, std::move(reason),
                                     item.is_root ? item.label : "run by " + origin_of(item)});
  }

  static std::optional<SourceLocation> locate(const std::optional<SourceLocation>& at,
                                              const Code& code) {
    if (!at.has_value() || code.lines == nullptr) {
      return at;
    }
    if (at->line == 0 || at->line > code.lines->size()) {
      return std::nullopt;
    }
    return SourceLocation{(*code.lines)[at->line - 1], 0};
  }

  // --- one file -------------------------------------------------------------------------------

  void process(const Item& item) {
    const ManifestEntry& e = m_.entries[item.entry];
    if (out_.files >= options_.max_files || e.size > options_.max_bytes - out_.bytes) {
      report_limit(item, "the package makes the system run more than " +
                             std::to_string(options_.max_files) + " files or " +
                             std::to_string(options_.max_bytes) +
                             " bytes of scripts; the rest was not read");
      exhausted_ = true;
      return;
    }
    if (e.size > kMaxAutorunFileBytes) {
      if (item.is_root) {
        report_limit(item, std::to_string(e.size) + " bytes, more than the " +
                               std::to_string(kMaxAutorunFileBytes) + " that are read");
      } else {
        unread(item, "larger than " + std::to_string(kMaxAutorunFileBytes) + " bytes");
      }
      return;
    }
    auto content = read_(item.entry);
    if (!content) {
      failure_ = std::move(content).error();
      return;
    }
    if (!content->has_value()) {
      return;
    }
    const std::string& text = **content;
    if (read_entries_.insert(item.entry).second) {
      ++out_.files;
      out_.bytes += text.size();
    }
    if (!item.certain && looks_binary(text)) {
      return;
    }
    if (is_command_list(item.format)) {
      process_commands(item, text);
    } else {
      process_script(item, text);
    }
  }

  void process_commands(const Item& item, const std::string& text) {
    const Extraction found = extract_commands(
        item.format, text, [&](std::string_view path) { return environment_file(path); });
    if (failure_.has_value()) {
      return;
    }
    if (found.truncated) {
      report_limit(item, "its commands expand to more than " + std::to_string(kMaxExtractedBytes) +
                             " bytes");
    }
    if (found.commands.empty()) {
      return;
    }
    // All commands of a file together: one may download what the next runs.
    CommandText all;
    for (const CommandText& c : found.commands) {
      if (!all.text.empty()) {
        all.text.push_back('\n');
      }
      all.text += c.text;
      all.lines.insert(all.lines.end(), c.lines.begin(), c.lines.end());
    }
    Code code{all.text, &all.lines, true};
    const Outcome whole = analyse_shell(item, code);
    if (whole.analysed) {
      return;
    }
    if (whole.limit || found.commands.size() == 1) {
      judge_unparsed(item, code, whole);
      return;
    }
    for (const CommandText& c : found.commands) {
      const Code one{c.text, &c.lines, true};
      if (const Outcome part = analyse_shell(item, one); !part.analysed) {
        judge_unparsed(item, one, part);
      }
    }
  }

  std::optional<std::string> environment_file(std::string_view path) {
    for (const std::uint32_t entry : index_.resolve(path)) {
      const ManifestEntry& e = m_.entries[entry];
      if (e.content == ContentKind::Elf || e.size > kMaxArgumentBytes ||
          e.size > options_.max_bytes - out_.bytes) {
        continue;
      }
      auto content = read_(entry);
      if (!content) {
        failure_ = std::move(content).error();
        return std::nullopt;
      }
      if (content->has_value()) {
        out_.bytes += (*content)->size();
        return std::move(**content);
      }
    }
    return std::nullopt;
  }

  void process_script(const Item& item, const std::string& text) {
    // The program named by the "#!" line runs too, when the package ships it.
    if (item.language != Language::Shell && text.starts_with("#!")) {
      const std::size_t end = std::min(text.find('\n'), text.size());
      follow_paths(item, std::string_view(text).substr(2, end - 2), false);
    }
    Language language = item.language;
    std::string interpreter = item.interpreter;
    if (language == Language::ByShebang) {
      const Interpreter found = detect_interpreter(text);
      if (is_perl_script(text)) {
        language = Language::Perl;
      } else if (found.kind != InterpreterKind::Other || found.name == "zsh" ||
                 std::find(kShellFrameworks.begin(), kShellFrameworks.end(), found.name) !=
                     kShellFrameworks.end()) {
        language = Language::Shell;
      } else {
        language = Language::Other;
        interpreter = found.name.empty() ? "unknown" : found.name;
      }
      // The same file may already have been read as that language.
      if (!visited_.insert({item.entry, key_of(language, item)}).second) {
        return;
      }
    }
    const Code code{text, nullptr, false};
    if (language == Language::Shell) {
      if (const Outcome r = analyse_shell(item, code); !r.analysed) {
        judge_unparsed(item, code, r);
      }
      return;
    }
    if (language == Language::Perl) {
      analyse_perl(item, text);
    } else {
      if (const auto line = download_to_shell(text); line.has_value()) {
        report_download(item, *line);
      }
      unread(item, printable_excerpt(interpreter, 64) + " script");
    }
    follow_paths(item, text, false);
  }

  // --- shell ------------------------------------------------------------------------------------

  struct Outcome {
    bool analysed{false};
    bool limit{false};
    std::string detail;
  };

  [[nodiscard]] const CompiledRulePack& rules() const {
    static const CompiledRulePack kNoRules;
    return options_.rules != nullptr ? *options_.rules : kNoRules;
  }

  ScriptInput input_for(const Item& item, std::string_view text) const {
    ScriptInput input;
    input.source = text;
    input.kind = shell::ScriptKind::DebianMaintainer;  // plain sh semantics
    input.artifact_path = "/" + index_.path(item.entry);
    return input;
  }

  Outcome analyse_shell(const Item& item, const Code& code) {
    ScriptResult r = analyze_script_text(input_for(item, code.text), rules(), analysis_, &*parser_);
    std::set<std::uint32_t> critical;  // lines already reported as critical
    if (r.model.has_value()) {
      check_inline_code(item, code, *r.model, critical);
    }
    for (const Finding& f : r.findings) {
      judge(item, code, f, critical);
    }
    if (r.status != CoverageStatus::Analyzed || !r.model.has_value()) {
      return Outcome{false, r.limit_exceeded, std::move(r.detail)};
    }
    check_opaque(item, code, *r.model);
    check_piped_shell(item, code, *r.model, critical);
    follow_model(item, *r.model);
    follow_paths(item, code.text, true);
    return Outcome{true, false, {}};
  }

  // Which results of the shell and Perl analyzers mean the same in a file
  // that runs after the installation as in an install script.
  void judge(const Item& item, const Code& code, const Finding& f,
             std::set<std::uint32_t>& critical) {
    const std::uint32_t line = f.location.has_value() ? f.location->line : 0;
    const std::string evidence =
        "(" + f.rule_id +
        "): " + (code.lines != nullptr ? with_source_lines(f.evidence, *code.lines) : f.evidence);
    const auto at = locate(f.location, code);
    if (f.rule_id == kRuleNetwork) {
      if (f.severity == Severity::Critical) {
        const bool socket = contains(f.evidence, "shell to a network connection") ||
                            contains(f.evidence, "/dev/tcp") || contains(f.evidence, "/dev/udp");
        report(item, IssueKind::CodeExecution, Severity::Critical, f.confidence,
               (socket ? "opens a remote shell " : "executes what it downloads ") + evidence, at);
        critical.insert(line);
      }
    } else if (f.rule_id == kRuleDecodeExec) {
      report(item, IssueKind::CodeExecution, f.severity, f.confidence,
             "executes encoded data " + evidence, at);
      critical.insert(line);
    } else if (f.rule_id == kRuleInvisibleUnicode) {
      if (item.certain) {
        report(item, IssueKind::SystemChange, Severity::High, f.confidence,
               "contains hidden characters " + evidence, at);
      }
    } else if (f.rule_id == kRuleInlineInterpreter) {
      if (code.commands && f.severity >= Severity::High && critical.count(line) == 0) {
        report(item, IssueKind::InlineCode, Severity::High, f.confidence,
               "embeds a program " + evidence, at);
      }
    } else if (!item.in_initramfs && std::find(kSystemChangeRules.begin(), kSystemChangeRules.end(),
                                               f.rule_id) != kSystemChangeRules.end()) {
      const bool own = f.rule_id == kUserStartupRule && changes_own_home(f.evidence) &&
                       in_user_session(item.label, item.root);
      report(item, IssueKind::SystemChange, own ? Severity::Medium : Severity::High, f.confidence,
             (own ? "changes the user's startup files " : "changes the security of the system ") +
                 evidence,
             at);
    }
  }

  std::uint32_t line_of(const Code& code, const ScriptModel& model, const Command& c) const {
    const std::uint32_t offset =
        c.origin == shell::kNone ? c.offset : model.origins[c.origin].offset;
    return static_cast<std::uint32_t>(
        1 + std::count(code.text.begin(),
                       code.text.begin() + static_cast<std::ptrdiff_t>(
                                               std::min<std::size_t>(offset, code.text.size())),
                       '\n'));
  }

  // python3 -c 'exec(urlopen(...).read())', also behind a wrapper the shell
  // model does not know (setpriv, systemd-run, start-stop-daemon --exec).
  void check_inline_code(const Item& item, const Code& code, const ScriptModel& model,
                         std::set<std::uint32_t>& critical) {
    for (const Command& c : model.commands) {
      std::optional<std::string> program = inline_interpreter_code(c);
      std::string name = c.base;
      if (!program.has_value()) {
        for (std::size_t i = 0; i < c.args.size() && !program.has_value(); ++i) {
          name = std::string(basename_of(c.args[i].text));
          if (!shell::is_interpreter(name)) {
            continue;
          }
          for (std::size_t j = i + 1; j + 1 < c.args.size(); ++j) {
            const std::string& flag = c.args[j].text;
            if (flag == "-c" || flag == "-e" || flag == "-E" || flag == "-r") {
              program = c.args[j + 1].text;
              break;
            }
          }
        }
      }
      if (!program.has_value() || !fetches_and_executes(*program)) {
        continue;
      }
      const std::uint32_t line = line_of(code, model, c);
      critical.insert(line);
      report(item, IssueKind::CodeExecution, Severity::Critical, Confidence::High,
             "executes what it downloads (AST-OBF-003): inline " + printable_excerpt(name, 32) +
                 " code: " + excerpt(*program),
             locate(SourceLocation{line, 0}, code));
    }
  }

  // A shell that executes the output of a program which is not known to print
  // local data: "$x | sh", "/u*/b?n/c?rl ... | sh", "bash <(tool)". Known
  // fetchers and decoders are critical (judge()); static text was analysed as
  // nested code.
  void check_piped_shell(const Item& item, const Code& code, const ScriptModel& model,
                         const std::set<std::uint32_t>& critical) {
    const auto brings_code = [&](const Command& producer) {
      return !producer.name.text.empty() &&
             (!producer.name.is_static ||
              std::find(kLocalText.begin(), kLocalText.end(), producer.base) == kLocalText.end());
    };
    for (std::uint32_t i = 0; i < model.commands.size(); ++i) {
      const Command& c = model.commands[i];
      const bool sources = (c.base == "." || c.base == "source") && !c.args.empty();
      if (!sources && !shell::is_shell(c.base)) {
        continue;
      }
      std::vector<std::uint32_t> producers;
      const bool runs_input =
          shell::shell_reads_stdin(c) ||
          (sources && (c.args[0].text == "-" || c.args[0].text == "/dev/stdin"));
      const bool xargs = std::find(c.wrappers.begin(), c.wrappers.end(), "xargs") !=
                         c.wrappers.end();  // file names, not code
      if (runs_input && !xargs && c.pipeline != shell::kNone && !c.stdin_text.has_value()) {
        const auto& stages = model.pipelines[c.pipeline].stages;
        for (std::size_t s = 0; s < c.stage && s < stages.size(); ++s) {
          producers.insert(producers.end(), stages[s].begin(), stages[s].end());
        }
      }
      for (const Word& w : c.args) {
        for (const std::uint32_t sub : w.substitutions) {
          if (model.substitutions[sub].process) {
            const auto& inside = model.substitutions[sub].commands;
            producers.insert(producers.end(), inside.begin(), inside.end());
          }
        }
      }
      const auto source = std::find_if(producers.begin(), producers.end(), [&](std::uint32_t p) {
        return brings_code(model.commands[p]);
      });
      const std::uint32_t line = line_of(code, model, c);
      if (source == producers.end() || critical.count(line) != 0) {
        continue;
      }
      std::string text = model.commands[*source].name.text;
      for (const Word& w : model.commands[*source].args) {
        text += " " + w.text;
      }
      report(item, IssueKind::CodeExecution, Severity::High, Confidence::Medium,
             "makes " + c.base + " execute the output of another program: " + excerpt(text),
             locate(SourceLocation{line, 0}, code));
    }
  }

  // Code given to eval or sh -c that the grammar does not accept.
  void check_opaque(const Item& item, const Code& code, const ScriptModel& model) {
    for (const shell::OpaqueCode& o : model.opaque) {
      if (o.decoded || o.command == shell::kNone) {
        continue;  // decoded code is AST-OBF-001
      }
      const Command& c = model.commands[o.command];
      std::string text = c.stdin_text.value_or(std::string{});
      for (const Word& w : c.args) {
        text += (text.empty() ? "" : " ") + w.text;
      }
      const auto at = locate(SourceLocation{line_of(code, model, c), 0}, code);
      const bool syntax = o.reason.starts_with(bash::to_string(bash::ParseFailure::SyntaxError)) ||
                          o.reason.starts_with(bash::to_string(bash::ParseFailure::Inconsistent));
      if (const auto line = download_to_shell(text); line.has_value()) {
        report_download(item, *line, at);
      } else if (!syntax) {
        report_limit(item, o.reason, at);
      } else if (const auto what = download_mention(text); what.has_value()) {
        report(
            item, IssueKind::Unparsable, Severity::Medium, Confidence::Medium,
            "has shell code that cannot be analysed and mentions '" + *what + "': " + excerpt(text),
            at);
      } else if (code.commands) {
        unread(item, "shell syntax not supported");
      }
    }
  }

  void report_download(const Item& item, const std::string& line,
                       std::optional<SourceLocation> at = std::nullopt) {
    report(item, IssueKind::CodeExecution, Severity::Critical, Confidence::Medium,
           "executes what it downloads: " + line, at);
  }

  // A shell script or command the parser did not accept.
  void judge_unparsed(const Item& item, const Code& code, const Outcome& why) {
    if (const auto line = download_to_shell(code.text); line.has_value()) {
      report_download(item, *line);
    } else if (why.limit) {
      if (item.certain) {
        report_limit(item, why.detail);
      }
    } else if (const auto what = download_mention(code.text); what.has_value() && item.certain) {
      report(item, IssueKind::Unparsable, Severity::Medium, Confidence::Medium,
             "has shell syntax that cannot be analysed and mentions '" + *what + "'", std::nullopt);
    } else {
      unread(item, "shell syntax not supported");
    }
    follow_paths(item, code.text, true);
  }

  // --- Perl
  // ---------------------------------------------------------------------------------------

  void analyse_perl(const Item& item, const std::string& text) {
    const Code code{text, nullptr, false};
    const ScriptResult r = analyze_perl_text(input_for(item, text), rules(), analysis_, &*parser_);
    std::set<std::uint32_t> critical;
    for (const Finding& f : r.findings) {
      judge(item, code, f, critical);
    }
    if (r.status != CoverageStatus::Analyzed) {
      if (const auto line = download_to_shell(text); line.has_value()) {
        report_download(item, *line);
      }
      unread(item, "Perl script that cannot be verified");
    }
  }

  // --- following the package's own scripts
  // ----------------------------------------------------------

  enum class How : std::uint8_t {
    Run,     // executed by name or path
    Shell,   // read as shell code
    Script,  // operand of another interpreter
    Named,   // mentioned: followed only when it starts with "#!"
  };

  void follow_entry(const Item& from, std::uint32_t entry, How how, std::string_view interpreter,
                    bool certain) {
    const ManifestEntry& e = m_.entries[entry];
    if (entry == from.entry && how != How::Shell && how != How::Script) {
      return;
    }
    Item item;
    item.entry = entry;
    item.label = from.label;
    item.root = from.root;
    item.via = from.is_root ? std::string{} : index_.path(from.entry);
    item.certain = certain;
    // What a script runs or sources shares its context; what it only names
    // (inst_hook ... "$moddir/x.sh") runs where that file belongs.
    item.in_initramfs = from.in_initramfs;
    switch (how) {
      case How::Named:
        if (e.content != ContentKind::Script) {
          return;
        }
        item.in_initramfs = item.in_initramfs || runs_in_initramfs(index_.path(entry));
        break;
      case How::Run:
        // execve() refuses a file without "#!"; shells then read it themselves.
        item.language = e.content == ContentKind::Script ? Language::ByShebang : Language::Shell;
        break;
      case How::Shell:
        item.language = Language::Shell;
        break;
      case How::Script:
        item.language = interpreter.starts_with("perl") ? Language::Perl : Language::Other;
        item.interpreter = std::string(interpreter);
        break;
    }
    enqueue(std::move(item));
  }

  // A word of a command, as the shell model evaluated it.
  void follow_word(const Item& from, const Word& word, How how, std::string_view interpreter = {},
                   bool certain = true) {
    const std::string& t = word.text;
    if (t.empty() || t.size() > ingestion::kMaxEntryPathBytes) {
      return;
    }
    const std::size_t unknown = t.find_last_of("})");
    const bool computed = contains(t, "${") || contains(t, "$(");
    std::vector<std::uint32_t> found;
    if (computed) {
      // "${dir}/helper": any member with that ending can be meant.
      const std::string tail = unknown == std::string::npos ? std::string{} : t.substr(unknown + 1);
      if (tail.size() > 1 && tail[0] == '/' && !tail.ends_with('/')) {
        found = index_.ending_in(tail);
        certain = certain && how != How::Named;
      }
    } else if (t[0] == '/') {
      found = index_.resolve(t);
      if (found.empty() && t.find_first_of("*?[") != std::string::npos) {
        follow_glob(from, t, true);
        return;
      }
    } else if (contains(t, "/")) {
      if (how != How::Named) {
        found = index_.ending_in("/" + ingestion::normalize_member_path(t).path);
      }
    } else if (how == How::Run) {
      for (const std::string_view dir : kProgramDirs) {
        found = index_.resolve(std::string(dir) + t);
        if (!found.empty()) {
          break;
        }
      }
    }
    for (const std::uint32_t entry : found) {
      follow_entry(from, entry, how, interpreter, certain);
    }
  }

  void follow_glob(const Item& from, std::string_view pattern, bool shell_code) {
    const std::string_view directory = dirname_of(pattern);
    if (directory.empty() || directory.find_first_of("*?[$") != std::string_view::npos) {
      return;
    }
    for (const std::uint32_t entry : index_.matching(directory, basename_of(pattern))) {
      // for f in /usr/lib/x/hooks/*; do . "$f"; done
      const bool script = m_.entries[entry].content == ContentKind::Script;
      if (script || shell_code) {
        follow_entry(from, entry, script ? How::Named : How::Shell, {}, script);
      }
    }
  }

  void follow_model(const Item& item, const ScriptModel& model) {
    for (const Command& c : model.commands) {
      follow_command(item, model, c);
      follow_wrapped(item, c);
    }
    for (const shell::Assignment& a : model.assignments) {
      if (a.elements.empty()) {
        follow_word(item, a.value, How::Named);
      }
      for (const Word& w : a.elements) {
        follow_word(item, w, How::Named);
      }
    }
  }

  // Index of the script operand of a shell or interpreter.
  static std::optional<std::size_t> operand(const Command& c, std::size_t from = 0) {
    for (std::size_t i = from; i < c.args.size(); ++i) {
      const std::string& a = c.args[i].text;
      if (a == "--") {
        return i + 1 < c.args.size() ? std::optional(i + 1) : std::nullopt;
      }
      if (a.size() > 1 && (a[0] == '-' || a[0] == '+')) {
        if (a == "-o" || a == "+o" || a == "-O" || a == "+O" || a == "--rcfile" ||
            a == "--init-file" || a == "-W" || a == "-X" || a == "-I" || a == "-M") {
          ++i;
        }
        continue;
      }
      return i;
    }
    return std::nullopt;
  }

  void follow_command(const Item& item, const ScriptModel& model, const Command& c) {
    follow_word(item, c.name, How::Run);
    for (const Word& w : c.args) {
      follow_word(item, w, How::Named);
    }
    if (c.base == "." || c.base == "source") {
      if (!c.args.empty()) {
        follow_word(item, c.args[0], How::Shell);
      }
    } else if (shell::is_shell(c.base)) {
      if (shell::shell_command_string(c) == nullptr) {
        if (const auto i = operand(c); i.has_value()) {
          follow_word(item, c.args[*i], How::Shell);
        }
      }
      if (shell::shell_reads_stdin(c)) {
        for (const shell::Redirect& r : c.redirects) {
          if (r.kind == shell::RedirectKind::Read) {
            follow_word(item, r.target, How::Shell);
          }
        }
        follow_producers(item, model, c);
      }
    } else if (shell::is_interpreter(c.base)) {
      if (!inline_interpreter_code(c).has_value()) {
        if (const auto i = operand(c); i.has_value()) {
          follow_word(item, c.args[*i], How::Script, c.base);
        }
      }
    } else if (c.base == "run-parts") {
      for (const Word& w : c.args) {
        if (w.is_static && w.text.starts_with('/')) {
          for (const std::uint32_t entry : index_.matching(w.text, "*")) {
            follow_entry(item, entry, How::Run, {}, true);
          }
        }
      }
    }
    // Text another command prints is code when eval, source or a shell runs it.
    if (c.in_substitution && c.substitution_owner != shell::kNone) {
      const Command& owner = model.commands[c.substitution_owner];
      if (owner.base == "eval" || owner.base == "." || owner.base == "source" ||
          shell::is_shell(owner.base)) {
        for (const Word& w : c.args) {
          follow_word(item, w, How::Shell, {}, false);
        }
      }
    }
  }

  // cat /usr/share/x/code | sh
  void follow_producers(const Item& item, const ScriptModel& model, const Command& sink) {
    if (sink.pipeline == shell::kNone) {
      return;
    }
    const shell::Pipeline& p = model.pipelines[sink.pipeline];
    for (std::size_t s = 0; s < sink.stage && s < p.stages.size(); ++s) {
      for (const std::uint32_t i : p.stages[s]) {
        for (const Word& w : model.commands[i].args) {
          follow_word(item, w, How::Shell, {}, false);
        }
      }
    }
  }

  // The script operand of a shell or interpreter another command starts:
  // setpriv --reuid x bash -e /usr/lib/x/run. (Its -c code is in the model.)
  void follow_wrapped(const Item& item, const Command& c) {
    if (shell::is_shell(c.base) || shell::is_interpreter(c.base)) {
      return;
    }
    for (std::size_t i = 0; i < c.args.size(); ++i) {
      const std::string name(basename_of(c.args[i].text));
      const bool shell = shell::is_shell(name);
      if (!shell && !shell::is_interpreter(name)) {
        continue;
      }
      if (const auto file = operand(c, i + 1); file.has_value()) {
        follow_word(item, c.args[*file], shell ? How::Shell : How::Script, name, !shell);
      }
      if (shell) {
        return;
      }
    }
  }

  // Absolute paths anywhere in the text, outside comment lines: variables,
  // here-documents, languages without a parser. Only files that start with
  // "#!" are followed, and the members a glob matches in shell code.
  void follow_paths(const Item& item, std::string_view text, bool shell_code) {
    std::size_t tokens = 0;
    std::size_t start = 0;
    while (start < text.size() && tokens < kMaxPathTokens) {
      const std::size_t nl = std::min(text.find('\n', start), text.size());
      const std::string_view line = text.substr(start, nl - start);
      start = nl + 1;
      std::size_t i = line.find_first_not_of(" \t");
      if (i == std::string_view::npos || line[i] == '#') {
        continue;
      }
      while (i < line.size() && tokens < kMaxPathTokens) {
        const bool begins =
            line[i] == '/' &&
            (i == 0 ||
             std::string_view(" \t;|&()<>'\"`=:,{[!@").find(line[i - 1]) != std::string_view::npos);
        if (!begins) {
          ++i;
          continue;
        }
        const std::size_t end =
            std::min(line.find_first_of(" \t;|&()<>'\"`,$}:\\", i), line.size());
        const std::string_view path = line.substr(i, end - i);
        i = std::max(end, i + 1);
        if (path.size() < 3 || path.size() > ingestion::kMaxEntryPathBytes) {
          continue;
        }
        ++tokens;
        if (path.find_first_of("*?[") != std::string_view::npos) {
          follow_glob(item, path, shell_code);
          continue;
        }
        for (const std::uint32_t entry : index_.resolve(path)) {
          follow_entry(item, entry, How::Named, {}, true);
        }
      }
    }
  }

  const PackageManifest& m_;
  const ContentReader& read_;
  const ScanOptions& options_;
  PayloadIndex index_;
  ScriptAnalysisOptions analysis_;
  std::optional<bash::BashParser> parser_;
  std::deque<Item> queue_;
  std::set<std::pair<std::uint32_t, int>> visited_;
  std::set<std::uint32_t> read_entries_;
  std::set<std::string> reported_;
  std::set<std::uint32_t> unread_;
  bool exhausted_{false};
  std::optional<Error> failure_;
  ScanResult out_;
};

}  // namespace

// --- Public interface ----------------------------------------------------------------------------

std::span<const std::string_view> system_change_rules() noexcept {
  return kSystemChangeRules;
}

std::optional<std::string> download_to_shell(std::string_view text) {
  static constexpr std::array<std::string_view, 12> kRunners = {
      "sh -c",  "bash -c", "dash -c", "zsh -c", "ksh -c", "eval ",
      "bash <", "sh <",    "source ", "zsh <",  ". <",    "su -c"};
  for (const std::string& line : plain_code_lines(text)) {
    for (std::size_t at = find_fetcher(line); at != std::string::npos;
         at = find_fetcher(line, at + 1)) {
      if (find_pipe_to_shell(line, at) != std::string_view::npos) {
        return excerpt(line);
      }
      // bash -c "$(curl ...)", eval `wget ...`, bash <(curl ...)
      std::size_t word = at;
      while (word > 0 && (is_name_char(line[word - 1]) || line[word - 1] == '/')) {
        --word;
      }
      while (word > 0 && is_blank(line[word - 1])) {
        --word;
      }
      const std::string_view before = std::string_view(line).substr(0, word);
      if ((before.ends_with("$(") || before.ends_with("<(") || before.ends_with("`")) &&
          contains_any(before, kRunners)) {
        return excerpt(line);
      }
    }
  }
  return std::nullopt;
}

std::optional<std::string> download_mention(std::string_view text) {
  for (const std::string& line : plain_code_lines(text)) {
    for (const std::string_view f : kFetchers) {
      if (find_command_word(line, f) != std::string_view::npos) {
        return std::string(f);
      }
    }
    for (const std::string_view device : {"/dev/tcp/", "/dev/udp/"}) {
      if (contains(line, device)) {
        return std::string(device);
      }
    }
    for (const std::string_view tool : {"nc", "ncat", "netcat"}) {
      const std::size_t at = find_command_word(line, tool);
      if (at != std::string_view::npos && contains(std::string_view(line).substr(at), " -e ")) {
        return std::string(tool) + " -e";
      }
    }
    if (find_command_word(line, "socat") != std::string_view::npos) {
      return "socat";
    }
    for (const std::string_view decoder :
         {"base64 -d", "base64 --decode", "openssl enc -d", "xxd -r"}) {
      if (contains(line, decoder)) {
        return std::string(decoder);
      }
    }
    if (find_pipe_to_shell(line) != std::string_view::npos) {
      return "| sh";
    }
  }
  return std::nullopt;
}

Result<ScanResult> scan(const PackageManifest& manifest, const ContentReader& read,
                        const ScanOptions& options) {
  return Scanner(manifest, read, options).run();
}

}  // namespace packguard::analyzers::autorun
