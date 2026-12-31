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
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <packguard/analyzers/autorun.hpp>
#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/analyzers/perl_analyzer.hpp>
#include <packguard/analyzers/shell_flow.hpp>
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
constexpr std::string_view kAccountsRule = "AST-SEC-002";

// Issues kept per package. A critical one always finds room.
constexpr std::size_t kMaxIssues = 1024;
// Nested scripts per file: the commands of a configuration file are analysed
// as one text, and each may be an "sh -c".
constexpr std::size_t kMaxNestedScripts = 1024;
constexpr std::size_t kMaxPathTokens = 8192;
constexpr std::size_t kMaxLinkSteps = 1024;
constexpr std::size_t kMaxSuffixMatches = 16;
constexpr std::size_t kMaxExcerptBytes = 300;
// Files that scripts of the package put somewhere, and the names in its
// scripts that such a file may have.
constexpr std::size_t kMaxPlaces = 200'000;
constexpr std::size_t kMaxCopies = 100'000;
constexpr std::size_t kMaxWanted = 200'000;
constexpr std::string_view kInstallScript = "install script";  // Item::label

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

bool contains(std::string_view text, std::string_view needle) noexcept {
  return text.find(needle) != std::string_view::npos;
}

template <std::size_t N>
bool contains_any(std::string_view text, const std::array<std::string_view, N>& needles) {
  return std::any_of(needles.begin(), needles.end(),
                     [&](std::string_view n) { return contains(text, n); });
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

// --- Payload index --------------------------------------------------------------------------

// What a script of the package does with a file or directory of the package:
// it copies or links it to another place.
struct Copy {
  std::string source;  // usr-merged, as PayloadIndex::path()
  std::uint32_t writer{0};
  std::shared_ptr<const std::string> note;  // " that control/postinst installs"
  bool certain{true};                       // PayloadIndex::Placed::certain
};

// The installed files of the package by path (usr-merged), by name and by
// directory. Paths resolve through the links the package ships, and through
// the copies its scripts make.
//
// Files are known by number: a member of the package by its index in the
// manifest; behind those, files that a script writes and members under the
// name of a copy.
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
      if (e.type == EntryType::Symlink) {
        symlinks_.insert(path);
      }
      paths_.emplace(index, path);
      add(std::move(path), index);
    }
  }

  // "/usr/lib/x/../y/run" -> "usr/lib/y/run"
  [[nodiscard]] static std::string normalized(std::string_view path) {
    return usr_merged(ingestion::normalize_member_path(path).path);
  }
  // "/etc/x/${name}", "/etc/x/*": not one path.
  [[nodiscard]] static bool is_pattern(std::string_view path) noexcept {
    return path.find_first_of("*?[$") != std::string_view::npos;
  }

  // --- files that scripts put somewhere

  // A file with the text that the script `writer` writes at `line`. It is
  // found by its path unless that has unknown parts.
  std::uint32_t write(std::string path, std::string text, std::uint32_t writer, std::uint32_t line,
                      std::shared_ptr<const std::string> note) {
    const std::uint32_t number = next();
    if (!is_pattern(path)) {
      add(path, number);
    }
    placed_.push_back(Placed{std::move(path), member(writer),
                             std::make_shared<const std::string>(std::move(text)), line, writer,
                             std::move(note), number, true});
    return number;
  }
  // False when the same copy is known.
  bool copy(const std::string& target, Copy c) {
    std::vector<Copy>& sources = copies_[target];
    if (std::any_of(sources.begin(), sources.end(),
                    [&](const Copy& known) { return known.source == c.source; })) {
      return false;
    }
    if (sources.empty()) {
      copy_names_[std::string(basename_of(target))].push_back(target);
      copy_directories_[std::string(dirname_of(target))].push_back(target);
    }
    sources.push_back(std::move(c));
    ++copy_count_;
    return true;
  }
  // The number of a file under the name that a copy gives it.
  std::uint32_t copied(const std::string& path, std::uint32_t file, const Copy& c) {
    const std::uint32_t source = identity(file);
    if (this->path(source) == path) {
      return source;
    }
    const auto [known, added] = numbers_.try_emplace({path, source}, next());
    if (added) {
      const Placed* text = placed(source);
      placed_.push_back(Placed{path, member(source), text == nullptr ? nullptr : text->text,
                               text == nullptr ? 0 : text->line, c.writer, c.note, source,
                               c.certain});
    }
    return known->second;
  }
  [[nodiscard]] std::size_t copies() const noexcept { return copy_count_; }
  // A path has more names than are followed.
  [[nodiscard]] bool overflow() const noexcept { return overflow_; }

  // --- what a number stands for

  struct Placed {
    std::string path;
    std::uint32_t member{0};                  // the regular member that holds the code
    std::shared_ptr<const std::string> text;  // what the script `member` writes; null: a member
    std::uint32_t line{0};                    // where the script writes it
    std::uint32_t writer{0};                  // the script that puts it at `path`
    std::shared_ptr<const std::string> note;  // " that control/postinst writes"
    std::uint32_t identity{0};                // the same for every name of the file
    bool certain{true};                       // false: perhaps the script copies another file
  };
  // Null for a member under its own name.
  [[nodiscard]] const Placed* placed(std::uint32_t file) const {
    return file < m_.entries.size() ? nullptr : &placed_[file - m_.entries.size()];
  }
  [[nodiscard]] std::uint32_t member(std::uint32_t file) const {
    const Placed* p = placed(file);
    return p == nullptr ? file : p->member;
  }
  [[nodiscard]] std::uint32_t identity(std::uint32_t file) const {
    const Placed* p = placed(file);
    return p == nullptr ? file : p->identity;
  }
  // What a script writes; null for a member.
  [[nodiscard]] std::shared_ptr<const std::string> text(std::uint32_t file) const {
    const Placed* p = placed(file);
    return p == nullptr ? nullptr : p->text;
  }
  [[nodiscard]] ContentKind content(std::uint32_t file) const {
    const auto written = text(file);
    return written == nullptr           ? m_.entries[member(file)].content
           : written->starts_with("#!") ? ContentKind::Script
                                        : ContentKind::Data;
  }
  [[nodiscard]] std::uint64_t size(std::uint32_t file) const {
    const auto written = text(file);
    return written == nullptr ? m_.entries[member(file)].size : written->size();
  }
  // "usr/lib/x/run": the install path.
  [[nodiscard]] const std::string& path(std::uint32_t file) const {
    const Placed* p = placed(file);
    return p == nullptr ? paths_.at(file) : p->path;
  }

  // --- names

  // The files a path leads to: normally one; both when the package ships
  // /bin/x and /usr/bin/x. `tried` gets every path on the way.
  std::vector<std::uint32_t> resolve(std::string_view path,
                                     std::set<std::string>* tried = nullptr) {
    std::vector<std::uint32_t> out;
    const std::string wanted = normalized(path);
    for (const Alias& alias : aliases(wanted, tried)) {
      if (const auto it = by_path_.find(alias.path); it != by_path_.end()) {
        for (const std::uint32_t file : it->second) {
          add_regular(alias, wanted, file, out);
        }
      }
    }
    return out;
  }

  // Files whose path ends in `suffix` ("/helpers/run"), at most a few.
  std::vector<std::uint32_t> ending_in(std::string_view suffix) {
    std::vector<std::uint32_t> out;
    const std::string name(basename_of(suffix));
    if (const auto it = by_name_.find(name); it != by_name_.end()) {
      for (const std::uint32_t file : it->second) {
        if (("/" + path(file)).ends_with(suffix)) {
          add_resolved(file, out);
          if (out.size() >= kMaxSuffixMatches) {
            return out;
          }
        }
      }
    }
    if (const auto it = copy_names_.find(name); it != copy_names_.end()) {
      for (const std::string& target : it->second) {
        if (("/" + target).ends_with(suffix) && out.size() < kMaxSuffixMatches) {
          add_all(resolve(target), out);
        }
      }
    }
    return out;
  }

  // Files directly in `directory` whose name matches the glob `pattern`.
  std::vector<std::uint32_t> matching(std::string_view directory, std::string_view pattern,
                                      std::set<std::string>* tried = nullptr) {
    std::vector<std::uint32_t> out;
    const std::string wanted = normalized(directory);
    for (const Alias& alias : aliases(wanted, tried)) {
      if (const auto it = by_directory_.find(alias.path); it != by_directory_.end()) {
        for (const std::uint32_t file : it->second) {
          const std::string name(basename_of(path(file)));
          if (shell::glob_matches(pattern, name)) {
            for (const std::uint32_t target : regular(file)) {
              add_regular(alias, wanted + "/" + name, target, out);
            }
          }
        }
      }
      if (const auto it = copy_directories_.find(alias.path); it != copy_directories_.end()) {
        for (const std::string& target : it->second) {
          if (shell::glob_matches(pattern, basename_of(target))) {
            add_all(resolve(target), out);
          }
        }
      }
    }
    return out;
  }

  // The files that a script means by `name`, a file, a directory or a
  // pattern, each with the path that "cp -r name /target" gives it below the
  // target ("" for a file: the target itself).
  struct Named {
    std::uint32_t entry{0};
    std::string below;
  };
  // Without the files that the script `by` writes itself.
  std::vector<Named> named(std::string_view name, std::uint32_t by) {
    std::vector<Named> out;
    each_named(name, [&](std::uint32_t file, std::string_view below) {
      for (const std::uint32_t target : regular(file)) {
        if (!writes(by, target)) {
          out.push_back(Named{target, std::string(below)});
        }
      }
      return true;
    });
    return out;
  }
  // Every file of the package below a directory; "" is "/".
  [[nodiscard]] std::vector<std::uint32_t> below(const std::string& directory) const {
    std::vector<std::uint32_t> out;
    const std::string prefix = directory.empty() ? directory : directory + "/";
    for (auto it = by_path_.lower_bound(prefix);
         it != by_path_.end() && it->first.starts_with(prefix); ++it) {
      std::copy_if(it->second.begin(), it->second.end(), std::back_inserter(out),
                   [this](std::uint32_t file) { return is_regular(file); });
    }
    return out;
  }
  bool has(std::string_view name, std::uint32_t by) {
    bool found = false;
    each_named(name, [&](std::uint32_t file, std::string_view) {
      found = !writes(by, file);
      return !found;
    });
    return found;
  }

 private:
  // Another path of the same file or directory.
  struct Alias {
    std::string path;
    std::optional<Copy> copy;  // the first; unset when only links of the package lead here
    int copies{0};
  };
  // Copies of copies; "mv x x.old; mkdir x; mv x.old x/x" could go on for ever.
  static constexpr int kMaxDepth = 4;

  [[nodiscard]] bool writes(std::uint32_t script, std::uint32_t file) const {
    const Placed* p = placed(file);
    return p != nullptr && p->text != nullptr && p->writer == script;
  }

  [[nodiscard]] std::uint32_t next() const {
    return static_cast<std::uint32_t>(m_.entries.size() + placed_.size());
  }

  void add(std::string path, std::uint32_t file) {
    by_name_[std::string(basename_of(path))].push_back(file);
    by_directory_[std::string(dirname_of(path))].push_back(file);
    by_path_[std::move(path)].push_back(file);
  }

  // The path and all others it leads to.
  std::vector<Alias> aliases(const std::string& path, std::set<std::string>* tried) {
    std::vector<Alias> out;
    std::vector<Alias> pending{Alias{path, std::nullopt, 0}};
    const auto copied_from = [&](const Alias& a, const Copy& c, const std::string& rest) {
      if (a.copies < kMaxDepth) {
        pending.push_back(Alias{c.source + rest, a.copy.has_value() ? a.copy : c, a.copies + 1});
      }
    };
    std::set<std::string> own;
    std::set<std::string>& seen = tried == nullptr ? own : *tried;
    while (!pending.empty()) {
      if (seen.size() >= kMaxLinkSteps) {
        overflow_ = overflow_ || !copies_.empty();
        break;
      }
      Alias a = std::move(pending.back());
      pending.pop_back();
      if (a.path.empty() || !seen.insert(a.path).second) {
        continue;
      }
      // The path itself, then the directories above it.
      for (std::size_t end = a.path.size(); end != std::string::npos && end != 0;
           end = a.path.rfind('/', end - 1)) {
        const std::string prefix = a.path.substr(0, end);
        const std::string rest = a.path.substr(end);
        if (const auto it = copies_.find(prefix); it != copies_.end()) {
          for (const Copy& c : it->second) {
            copied_from(a, c, rest);
          }
        }
        if (rest.empty() || symlinks_.count(prefix) != 0) {
          add_links(a, prefix, rest, pending);
        }
      }
      if (const auto it = copies_.find(std::string{}); it != copies_.end()) {  // cp -a tree/. /
        for (const Copy& c : it->second) {
          copied_from(a, c, "/" + a.path);
        }
      }
      out.push_back(std::move(a));
    }
    return out;
  }

  // Where the links that the package ships at `prefix` point.
  void add_links(const Alias& a, const std::string& prefix, const std::string& rest,
                 std::vector<Alias>& pending) const {
    const auto it = by_path_.find(prefix);
    if (it == by_path_.end()) {
      return;
    }
    for (const std::uint32_t file : it->second) {
      if (placed(file) != nullptr) {
        continue;
      }
      const ManifestEntry& e = m_.entries[file];
      if (e.type == EntryType::Symlink) {
        pending.push_back(
            Alias{usr_merged(ingestion::resolve_link_target(prefix, e.link_target).path + rest),
                  a.copy, a.copies});
      } else if (e.type == EntryType::Hardlink && rest.empty()) {
        pending.push_back(Alias{normalized(e.link_target), a.copy, a.copies});
      }
    }
  }

  [[nodiscard]] bool is_regular(std::uint32_t file) const {
    return placed(file) != nullptr || m_.entries[file].type == EntryType::Regular;
  }

  // Adds `file`, found at `alias`, for those who asked for `wanted`.
  void add_regular(const Alias& alias, const std::string& wanted, std::uint32_t file,
                   std::vector<std::uint32_t>& out) {
    if (is_regular(file)) {
      add_all({alias.copy.has_value() ? copied(wanted, file, *alias.copy) : file}, out);
    }
  }
  static void add_all(const std::vector<std::uint32_t>& files, std::vector<std::uint32_t>& out) {
    for (const std::uint32_t file : files) {
      if (std::find(out.begin(), out.end(), file) == out.end()) {
        out.push_back(file);
      }
    }
  }

  // The file, or what a link of the package leads to.
  std::vector<std::uint32_t> regular(std::uint32_t file) {
    return is_regular(file) ? std::vector<std::uint32_t>{file} : resolve(path(file));
  }
  void add_resolved(std::uint32_t file, std::vector<std::uint32_t>& out) {
    add_all(regular(file), out);
  }

  // Calls f(file, path below the target) until it returns false.
  template <typename F>
  void each_named(std::string_view name, F&& f) {
    const std::string path = normalized(name);
    if (path.empty()) {
      return;
    }
    const std::size_t wild = path.find_first_of("*?[");
    if (wild == std::string::npos) {
      const std::vector<std::uint32_t> files = resolve(path);
      for (const std::uint32_t file : files) {
        if (!f(file, std::string_view{})) {
          return;
        }
      }
      if (!files.empty()) {
        return;
      }
    }
    // The files below a directory; with a pattern, those whose first
    // components it matches.
    const std::size_t slash = wild == std::string::npos ? path.size() : path.rfind('/', wild);
    const std::string directory =
        slash == std::string::npos ? std::string{} : path.substr(0, slash) + "/";
    const std::string_view pattern = wild == std::string::npos
                                         ? std::string_view{}
                                         : std::string_view(path).substr(directory.size());
    for (auto it = by_path_.lower_bound(directory);
         it != by_path_.end() && it->first.starts_with(directory); ++it) {
      const auto below =
          below_pattern(std::string_view(it->first).substr(directory.size()), pattern);
      if (!below.has_value()) {
        continue;
      }
      for (const std::uint32_t file : it->second) {
        if (!f(file, *below)) {
          return;
        }
      }
    }
  }

  // Of "a/hooks/x" for the pattern "*/hooks": "hooks/x", from the last
  // component that the pattern matches.
  static std::optional<std::string_view> below_pattern(std::string_view path,
                                                       std::string_view pattern) {
    while (!pattern.empty()) {
      const std::size_t p = std::min(pattern.find('/'), pattern.size());
      const std::size_t n = std::min(path.find('/'), path.size());
      if (!shell::glob_matches(pattern.substr(0, p), path.substr(0, n))) {
        return std::nullopt;
      }
      if (p == pattern.size()) {
        return path;
      }
      if (n == path.size()) {
        return std::nullopt;
      }
      pattern.remove_prefix(p + 1);
      path.remove_prefix(n + 1);
    }
    return path;
  }

  const PackageManifest& m_;
  std::map<std::string, std::vector<std::uint32_t>> by_path_;
  std::map<std::string, std::vector<std::uint32_t>> by_name_;
  std::map<std::string, std::vector<std::uint32_t>> by_directory_;
  std::map<std::uint32_t, std::string> paths_;
  std::set<std::string> symlinks_;
  std::deque<Placed> placed_;                                               // references stay valid
  std::map<std::pair<std::string, std::uint32_t>, std::uint32_t> numbers_;  // of copied files
  std::unordered_map<std::string, std::vector<Copy>> copies_;               // by target
  std::unordered_map<std::string, std::vector<std::string>> copy_names_;    // targets
  std::unordered_map<std::string, std::vector<std::string>> copy_directories_;  // targets
  std::size_t copy_count_{0};
  bool overflow_{false};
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
    analysis_.system_runs = [](std::string_view path) { return classify(path).has_value(); };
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
      current_ = std::make_shared<const Item>(std::move(queue_.front()));
      queue_.pop_front();
      waiting_.erase(current_->entry);
      process(*current_);
    }
    if (!exhausted_ && !failure_.has_value()) {
      judge_unclear_copies();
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
    // An install script: the script analyzer judges it; here it only leads to
    // the scripts of the package it runs, and to the files it writes or copies.
    bool install{false};
    // When a script of the package puts the file at `root`: Placed::note.
    std::string placed_by;
    bool again{false};  // read before, see again()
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
    seed_install_scripts();
  }

  // "postinst" runs /usr/lib/x/setup: what setup does happens during the
  // installation.
  void seed_install_scripts() {
    if (m_.format != ingestion::PackageFormat::Deb && m_.format != ingestion::PackageFormat::Arch) {
      return;
    }
    // In the order in which dpkg runs them, more or less.
    std::vector<std::uint32_t> scripts(m_.script_entries.begin(), m_.script_entries.end());
    std::stable_partition(scripts.begin(), scripts.end(), [&](std::uint32_t entry) {
      const std::string_view name = basename_of(m_.entries[entry].path);
      return name == "config" || name == "preinst";
    });
    for (const std::uint32_t entry : scripts) {
      Item item;
      item.entry = entry;
      item.label = std::string(kInstallScript);
      item.root = ingestion::display_path(m_.entries[entry]);
      item.is_root = true;
      item.install = true;
      item.language =
          m_.format == ingestion::PackageFormat::Deb ? Language::ByShebang : Language::Shell;
      enqueue(std::move(item));
    }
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
        std::set<std::string> tried;
        targets = index_.resolve(np.path, &tried);
        Item root = item_at(np.path, *found);
        root.entry = static_cast<std::uint32_t>(i);
        const auto link_item = std::make_shared<const Item>(std::move(root));
        for (const std::string& path : tried) {
          remember(link_item, "=" + path, {}, How::Linked, {}, true);
        }
      }
      for (const std::uint32_t target : targets) {
        Item item = item_at(np.path, *found);
        item.entry = target;
        item.is_root = target == i;
        item.in_initramfs = runs_in_initramfs(index_.path(target));
        // run-parts and friends only run executables: a README without a
        // "#!" line and without the executable bit is documentation.
        const ManifestEntry& t = m_.entries[target];
        if (found->format == Format::Executable && t.content != ContentKind::Script &&
            (t.mode & 0111U) == 0) {
          continue;
        }
        enqueue(std::move(item));
      }
    }
  }

  // A file at an install path that classify() knows.
  static Item item_at(std::string_view path, const FileClass& found) {
    Item item;
    item.format = is_command_list(found.format) ? found.format : Format::Executable;
    item.label = std::string(found.label);
    item.root = "/" + usr_merged(path);  // the same before and after the merge
    item.in_initramfs = runs_in_initramfs(usr_merged(path));
    item.language = found.format == Format::Sourced      ? Language::Shell
                    : found.format == Format::OtherShell ? Language::Other
                                                         : Language::ByShebang;
    if (found.format == Format::OtherShell) {
      item.interpreter = path.ends_with(".fish") ? "fish" : "csh";
    }
    return item;
  }

  void enqueue(Item item) {
    if (m_.entries[index_.member(item.entry)].type != EntryType::Regular ||
        index_.content(item.entry) == ContentKind::Elf || index_.size(item.entry) == 0) {
      return;
    }
    const int key = is_command_list(item.format) ? 100 + static_cast<int>(item.format)
                                                 : key_of(item.language, item);
    if (visited_.insert({index_.identity(item.entry), key}).second) {
      queue_.push_back(std::move(item));
    }
  }

  static int key_of(Language language, const Item& item) noexcept {
    return 2 * static_cast<int>(language) + (item.in_initramfs ? 1 : 0);
  }

  // --- results ------------------------------------------------------------------------------

  std::string origin_of(const Item& item) const {
    if (item.is_root && item.placed_by.empty()) {
      return {};
    }
    static constexpr std::size_t kMaxPath = 512;  // evidence stays below its limit
    std::string out = item.label + " " + item.root.substr(0, kMaxPath) + item.placed_by;
    if (!item.via.empty()) {
      out += " via /" + item.via.substr(0, kMaxPath);
    }
    if (const PayloadIndex::Placed* file = index_.placed(item.entry);
        file != nullptr && "/" + file->path != item.root) {
      out += " as /" + file->path.substr(0, kMaxPath) + *file->note;
    }
    return out;
  }

  void report(const Item& item, IssueKind kind, Severity severity, Confidence confidence,
              std::string evidence, std::optional<SourceLocation> location) {
    if (item.install && kind != IssueKind::TooMuch && kind != IssueKind::HiddenCode) {
      return;  // the script analyzer judges the script
    }
    if (index_.text(item.entry) != nullptr) {
      const std::uint32_t written_at = index_.placed(item.entry)->line;
      location = written_at != 0 ? std::optional(SourceLocation{written_at, 0}) : std::nullopt;
    }
    const std::uint32_t member = index_.member(item.entry);
    evidence.insert(0, item.is_root ? item.label + " " : std::string("script "));
    // A limit says the same about every line where it is reached.
    const std::uint32_t line =
        location.has_value() && kind != IssueKind::TooMuch ? location->line : 0;
    const std::string key =
        std::to_string(member) + '\x1f' + evidence + '\x1f' + std::to_string(line);
    if (!reported_.insert(key).second) {
      return;
    }
    Issue issue{member, kind, severity, confidence, std::move(evidence), origin_of(item), location};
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
    const std::uint32_t member = index_.member(item.entry);
    if (item.install || index_.text(item.entry) != nullptr || !item.certain ||
        !unread_.insert(member).second) {
      return;
    }
    out_.unread.push_back(UnreadFile{member, std::move(reason),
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
    const std::uint64_t size = index_.size(item.entry);
    if (out_.files >= options_.max_files || size > options_.max_bytes - out_.bytes) {
      report_limit(item, "the package makes the system run more than " +
                             std::to_string(options_.max_files) + " files or " +
                             std::to_string(options_.max_bytes) +
                             " bytes of scripts; the rest was not read");
      exhausted_ = true;
      return;
    }
    if (size > kMaxAutorunFileBytes) {
      if (item.is_root) {
        report_limit(item, std::to_string(size) + " bytes, more than the " +
                               std::to_string(kMaxAutorunFileBytes) + " that are read");
      } else {
        unread(item, "larger than " + std::to_string(kMaxAutorunFileBytes) + " bytes");
      }
      return;
    }
    const std::shared_ptr<const std::string> content = content_of(item.entry);
    if (content == nullptr) {
      return;
    }
    const std::string& text = *content;
    if (read_entries_.insert(index_.identity(item.entry)).second) {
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

  // Null when it is not stored, or when reading it failed.
  std::shared_ptr<const std::string> content_of(std::uint32_t entry) {
    if (auto text = index_.text(entry); text != nullptr) {
      return text;
    }
    auto content = read_(index_.member(entry));
    if (!content) {
      failure_ = std::move(content).error();
      return nullptr;
    }
    return content->has_value() ? std::make_shared<const std::string>(std::move(**content))
                                : nullptr;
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
      const std::uint64_t size = index_.size(entry);
      if (index_.content(entry) == ContentKind::Elf || size > kMaxArgumentBytes ||
          size > options_.max_bytes - out_.bytes) {
        continue;
      }
      if (const auto content = content_of(entry); content != nullptr) {
        out_.bytes += content->size();
        return *content;
      }
      if (failure_.has_value()) {
        break;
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
      if (!visited_.insert({index_.identity(item.entry), key_of(language, item)}).second &&
          !item.again) {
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

  // The scripts of the package that an install script runs.
  Outcome follow_install_script(const Item& item, const Code& code) {
    const auto parsed = parser_->parse(code.text, analysis_.parse_limits);
    std::vector<shell::Alternative> models(1);
    for (std::size_t k = 0; parsed.has_value() && k < models.size(); ++k) {
      const auto model = shell::build_complete_model(*parsed, shell::ScriptKind::DebianMaintainer,
                                                     *parser_, analysis_.model_limits, models[k]);
      if (!model) {
        break;  // the script analyzer refuses the script, and the package with it
      }
      if (k == 0) {
        const std::vector<shell::Alternative> further = shell::further_models(*model);
        models.insert(models.end(), further.begin(), further.end());
      }
      follow_model(item, *model);
      follow_written(item, code, *model);
      follow_installed(item, *model);
      check_stored_data(item, code, *model);
      find_unclear_copies(item, *model);
    }
    return Outcome{true, false, {}};
  }

  // How the evidence names a script that puts files somewhere.
  std::string name_of(const Item& script) const {
    return script.install ? script.root : "/" + index_.path(script.entry);
  }

  // cat > /etc/cron.d/x <<EOF: what a script of the package writes is as much
  // part of the package as a file it ships. It is read when the system looks
  // for it there, or when another file of the package uses its name.
  void follow_written(const Item& script, const Code& code, const ScriptModel& model) {
    shell::StoredTexts texts = shell::stored_texts(
        model,
        [&](std::string_view path) {
          const std::string name = PayloadIndex::normalized(path);
          return classify(name).has_value() ? shell::Interest::All
                                            : used_by_others(name, script.entry);
        },
        analysis_.model_limits);
    for (const shell::StoredTexts::Other& file : texts.others) {
      expect(file.path, file.program);
    }
    std::shared_ptr<const std::string> note;
    for (shell::WrittenCode& w : texts.files) {
      const std::string path = PayloadIndex::normalized(w.file);
      if (path.empty() || !written_.insert(path + '\x1f' + w.text).second) {
        continue;
      }
      written_bytes_ += w.text.size();
      if (w.cut || written_bytes_ > options_.max_bytes) {
        report_limit(script, "it writes more text to files than is read");
        return;
      }
      if (note == nullptr) {
        note = std::make_shared<const std::string>(" that " + name_of(script) + " writes");
      }
      // The line of a script that writes the script that writes the file.
      const auto at =
          index_.text(script.entry) != nullptr
              ? std::optional(SourceLocation{index_.placed(script.entry)->line, 0})
              : locate(SourceLocation{line_of(code, model, model.commands[w.command]), 0}, code);
      const std::uint32_t file =
          index_.write(path, std::move(w.text), script.entry, at.has_value() ? at->line : 0, note);
      if (const std::optional<FileClass> found = classify(path); found.has_value()) {
        Item item = item_at(path, *found);
        item.entry = file;
        item.is_root = true;
        item.placed_by = *note;
        enqueue(std::move(item));
      }
      announce(path, {file});
    }
  }

  // A command of the script names the file and where it goes. Otherwise a
  // variable with several values may have mixed up unrelated files.
  class Certainty {
   public:
    explicit Certainty(const ScriptModel& model) {
      for (std::uint32_t i = 0; i < model.commands.size(); ++i) {
        for (const Word& w : model.commands[i].args) {
          add(w, i);
        }
        for (const shell::Redirect& r : model.commands[i].redirects) {
          add(r.target, i);
        }
      }
    }
    [[nodiscard]] bool names_both(const std::string& name, const std::string& target) const {
      const auto from = commands_.find(name);
      if (from == commands_.end()) {
        return false;
      }
      const auto to = [&](const std::string& path) {
        const auto found = commands_.find(path);
        return found != commands_.end() &&
               std::any_of(found->second.begin(), found->second.end(),
                           [&](std::uint32_t c) { return from->second.count(c) != 0; });
      };
      return to(target) || to(std::string(dirname_of(target)));
    }

   private:
    void add(const Word& w, std::uint32_t command) {
      if (w.is_static && w.text.starts_with('/')) {
        commands_[shell::normalize_target(w.text, shell::ScriptKind::DebianMaintainer).path].insert(
            command);
      }
    }
    std::unordered_map<std::string, std::set<std::uint32_t>> commands_;  // that name a path
  };

  // cp /usr/share/x/hook /etc/kernel/postinst.d/: files of the package that a
  // script copies or links to another place, or runs after copying them.
  void follow_installed(const Item& script, const ScriptModel& model) {
    const shell::ShippedUses uses = shell::follow_shipped(model, [&](std::string_view path) {
      if (index_.has(path, script.entry)) {
        return true;
      }
      if (const std::string name = PayloadIndex::normalized(path); !name.empty()) {
        remember(current_, "=" + name, {}, How::Copied, {}, true);
      }
      return false;
    });
    bool complete = uses.complete;
    std::optional<Certainty> certainty;
    for (const shell::ShippedUse& use : uses.files) {
      if (use.executed.has_value() && use.executed->use == shell::Use::Runs) {
        for (const PayloadIndex::Named& file : index_.named(use.name, script.entry)) {
          if (file.below.empty()) {
            follow_entry(script, file.entry, How::Run, {}, false);
          }
        }
      }
      if (!use.copies.empty() && !certainty.has_value()) {
        certainty.emplace(model);
      }
      complete = follow_copies(script, use, certainty) && complete;
    }
    announce_copies();
    if (!complete || index_.overflow() || too_many_names_) {
      report_limit(script, "it copies files of the package in a way that is too complex to follow");
    }
  }

  // The places to which `script` copies a file, a directory or a pattern.
  // False when there are too many.
  bool follow_copies(const Item& script, const shell::ShippedUse& use,
                     const std::optional<Certainty>& certainty) {
    const std::vector<PayloadIndex::Named> files = index_.named(use.name, script.entry);
    Copy copy;
    copy.writer = script.entry;
    copy.note = std::make_shared<const std::string>(" that " + name_of(script) + " installs");
    bool complete = true;
    for (const std::string& name : use.copies) {
      std::string target = PayloadIndex::normalized(name);
      if (PayloadIndex::is_pattern(basename_of(target))) {
        // for f in /usr/share/x/*; do ln -s "$f" "/usr/bin/$(basename "$f")"; done
        if (dirname_of(target).empty()) {
          continue;
        }
        const std::string_view source = basename_of(use.name);
        target = std::string(dirname_of(target)) +
                 (PayloadIndex::is_pattern(source) ? "" : "/" + std::string(source));
      }
      copy.certain = !certainty.has_value() || certainty->names_both(use.name, name);
      // Where the system looks for it.
      for (const PayloadIndex::Named& file : files) {
        if (++places_ > kMaxPlaces) {
          return false;
        }
        const std::string path =
            file.below.empty() ? target : PayloadIndex::normalized(target + "/" + file.below);
        if (const std::optional<FileClass> found = classify(path); found.has_value()) {
          Item item = item_at(path, *found);
          item.entry = index_.copied(path, file.entry, copy);
          item.is_root = index_.text(file.entry) != nullptr;
          item.placed_by = *copy.note;
          item.certain = copy.certain;
          enqueue(std::move(item));
        }
      }
      if (!PayloadIndex::is_pattern(target)) {
        complete = add_copy(use.name, files, target, copy) && complete;
      }
    }
    return complete;
  }

  // Elsewhere, the copies of `name` run when a script or a service uses them.
  bool add_copy(std::string_view name, const std::vector<PayloadIndex::Named>& files,
                const std::string& target, Copy& copy) {
    static constexpr std::size_t kMaxListed = 1024;
    copy.source = PayloadIndex::normalized(name);
    const std::size_t wild = copy.source.find_first_of("*?[");
    if (wild == std::string::npos || copy.source.find('/', wild) == std::string::npos) {
      if (wild != std::string::npos) {
        copy.source = std::string(dirname_of(copy.source));  // cp /usr/share/x/* target
      }
      if (copy.source != target && index_.copy(target, copy)) {
        new_copies_.insert(target);
      }
      return index_.copies() <= kMaxCopies;
    }
    if (files.size() > kMaxListed) {
      return false;
    }
    for (const PayloadIndex::Named& file : files) {
      const std::string path =
          file.below.empty() ? target : PayloadIndex::normalized(target + "/" + file.below);
      copy.source = index_.path(file.entry);
      if (index_.copy(path, copy)) {
        new_copies_.insert(path);
      }
    }
    return index_.copies() <= kMaxCopies;
  }

  // curl -o /usr/lib/x/run http://..., base64 -d /usr/share/x/data >
  // /usr/lib/x/run, tar -xf /usr/share/x/y.tar -C /etc/kernel: nobody has
  // reviewed what another file of the package, or the system, runs there.
  void check_stored_data(const Item& script, const Code& code, const ScriptModel& model) {
    const std::vector<shell::StoredData> stored = shell::stored_data(
        model, [&](std::string_view path) { return index_.has(path, script.entry); },
        [&](std::string_view path) {
          if (is_place(path, script.entry) ||
              (path.ends_with('/') && holds_places(PayloadIndex::normalized(path)))) {
            return true;
          }
          expect(path, true);
          return false;
        });
    std::set<std::uint32_t> reported;  // one place per command: also in "x", "x/y"
    for (const shell::StoredData& s : stored) {
      if (reported.count(s.command) != 0) {
        continue;
      }
      const Command& c = model.commands[s.command];
      const bool downloaded = s.content == shell::Content::Downloaded;
      if ((downloaded && !is_place(s.place, script.entry)) ||
          (!script.install && classify(PayloadIndex::normalized(s.place)).has_value())) {
        continue;  // unpacked in "/"; or reported by judge()
      }
      if (s.content == shell::Content::Unpacked && copies_text(script, c, s.place)) {
        announce_copies();
        continue;
      }
      reported.insert(s.command);
      std::string command = c.base.empty() ? c.name.text : c.base;
      for (const Word& w : c.args) {
        command += " " + w.text;
      }
      report(script, IssueKind::HiddenCode,
             s.content == shell::Content::Unpacked ? Severity::High : Severity::Critical,
             Confidence::High,
             (downloaded ? "downloads what runs later (AST-NET-001): "
              : s.content == shell::Content::Decoded
                  ? "puts decoded data where it runs (AST-OBF-001): "
                  : "unpacks a file of the package where it runs, which was not analysed: ") +
                 excerpt(command) + " -> " + excerpt(s.place),
             locate(SourceLocation{line_of(code, model, c), 0}, code));
    }
  }

  // "zcat -f x" of a file that is not compressed copies it.
  bool copies_text(const Item& script, const Command& c, const std::string& place) {
    bool found = false;
    for (const Word& w : c.args) {
      for (const PayloadIndex::Named& file : shell::is_compressor(c.base) && w.text.starts_with('/')
                                                 ? index_.named(w.text, script.entry)
                                                 : std::vector<PayloadIndex::Named>{}) {
        const auto content = content_of(file.entry);
        if (content == nullptr || looks_binary(*content)) {
          return false;
        }
        found =
            follow_copies(script, shell::ShippedUse{w.text, std::nullopt, {place}}, std::nullopt) ||
            found;
      }
    }
    return found;
  }

  // Directories that the system looks for files to run in are below it.
  static bool holds_places(const std::string& directory) {
    const auto rules = path_rules();
    return directory.empty() || std::any_of(rules.begin(), rules.end(), [&](const PathRule& r) {
             return r.path.starts_with(directory + "/");
           });
  }

  // --- files that an install script names

  // find ... -exec cp, tar | tar, sed 'w FILE', a line of Perl: there are more
  // ways to copy a file than are followed. When an install script seems to put
  // something where it runs and it is not clear what, the files of the package
  // that the script names are read, to see whether one downloads code.
  struct UnclearCopies {
    std::uint32_t script{0};
    std::string name;
    std::set<std::string> places;  // that the commands name
    std::set<std::string> files;   // that the script names
  };

  // Programs that do not copy a file: most only write to their standard output.
  static bool only_prints(std::string_view program) {
    static constexpr std::array<std::string_view, 65> kNames = {
        "test",      "[",           "[[",          "rm",         "rmdir",     "unlink",
        "chmod",     "chown",       "chgrp",       "mkdir",      "touch",     "echo",
        "printf",    "stat",        "readlink",    "realpath",   "basename",  "dirname",
        "ls",        "cmp",         "diff",        "grep",       "egrep",     "fgrep",
        "head",      "tail",        "wc",          "md5sum",     "sha1sum",   "sha256sum",
        "sha512sum", "which",       "command",     "type",       "true",      ":",
        "exit",      "return",      "export",      "local",      ".",         "source",
        "cat",       "su",          "runuser",     "logger",     "pidof",     "getent",
        "adduser",   "addgroup",    "useradd",     "usermod",    "deluser",   "sysctl",
        "udevadm",   "setcap",      "restorecon",  "ucfr",       "service",   "systemctl",
        "initctl",   "update-rc.d", "invoke-rc.d", "rc-service", "dpkg-query"};
    // The last six compile Python files where they are, or delete the result.
    static constexpr std::array<std::string_view, 11> kDebianTools = {"dpkg-statoverride",
                                                                      "start-stop-daemon",
                                                                      "deb-systemd-helper",
                                                                      "deb-systemd-invoke",
                                                                      "dpkg-maintscript-helper",
                                                                      "py3compile",
                                                                      "pypy3compile",
                                                                      "pycompile",
                                                                      "py3clean",
                                                                      "pypy3clean",
                                                                      "pyclean"};
    return std::find(kNames.begin(), kNames.end(), program) != kNames.end() ||
           std::find(kDebianTools.begin(), kDebianTools.end(), program) != kDebianTools.end();
  }

  void find_unclear_copies(const Item& script, const ScriptModel& model) {
    // Programs whose operands follow_installed() follows, when it knows them.
    static constexpr std::array<std::string_view, 10> kFollowed = {
        "cp",         "mv", "ln", "install", "rsync", "ucf", "tee", "dd", "update-alternatives",
        "dpkg-divert"};
    // Commands that give names to variables, or change what a name means.
    static constexpr std::array<std::string_view, 4> kNaming = {"set", "read", "cd", "pushd"};
    UnclearCopies found;
    found.script = script.entry;
    found.name = name_of(script);
    const auto place = [&](std::string_view path) {
      found.places.insert(PayloadIndex::normalized(path.substr(0, path.find_first_of("$*?["))));
    };
    struct Variable {
      bool known{true};
      bool used{false};
      std::vector<const Word*> values;
    };
    std::map<std::string, Variable, std::less<>> variables;
    const auto value = [&](const std::string& name, const Word& w) {
      Variable& v = variables[name];
      v.known = v.known && w.is_static;
      v.values.push_back(&w);
    };
    for (const shell::Assignment& a : model.assignments) {
      value(a.name, a.value);
    }
    for (const shell::LoopVariable& l : model.loops) {
      std::for_each(l.words.begin(), l.words.end(), [&](const Word& w) { value(l.name, w); });
    }
    const std::set<std::string, std::less<>> functions(model.functions.begin(),
                                                       model.functions.end());
    // Whether the value of a word is known; `use` marks its variables.
    const auto is_known = [&](const Command& c, const Word& w, bool use) {
      bool known = !contains(w.text, "$(");
      for (std::size_t at = w.text.find("${"); at != std::string::npos;
           at = w.text.find("${", at + 2)) {
        const auto v = variables.find(
            std::string_view(w.text).substr(at + 2, w.text.find_first_of("}:%#/", at) - at - 2));
        if (v == variables.end()) {
          known = known && !c.function.empty();  // "$1"
        } else {
          known = known && v->second.known;
          v->second.used = v->second.used || use;
        }
      }
      return known;
    };
    bool unclear = false;
    std::vector<const Command*> naming;
    for (const Command& c : model.commands) {
      const bool prints = c.base.empty() || only_prints(c.base);
      if (!prints && std::find(kNaming.begin(), kNaming.end(), c.base) != kNaming.end()) {
        naming.push_back(&c);
        continue;
      }
      const bool followed =
          prints || (std::find(c.wrappers.begin(), c.wrappers.end(), "xargs") == c.wrappers.end() &&
                     (functions.find(c.base) != functions.end() ||
                      std::find(kFollowed.begin(), kFollowed.end(), c.base) != kFollowed.end()));
      if (followed && std::all_of(c.args.begin(), c.args.end(),
                                  [&](const Word& w) { return is_known(c, w, false); })) {
        continue;
      }
      for (const shell::Redirect& r : c.redirects) {
        if (r.kind != shell::RedirectKind::Read) {
          each_path(r.target.text, place);
        }
      }
      if (prints) {
        continue;
      }
      unclear = true;
      for (const Word& w : c.args) {
        each_path(w.text, place);
        static_cast<void>(is_known(c, w, true));
      }
      each_path(c.stdin_text.value_or(std::string{}), place);
    }
    if (unclear) {
      for (const Command* c : naming) {
        for (const Word& w : c->args) {
          each_path(w.text, place);
        }
        each_path(c->stdin_text.value_or(std::string{}), place);
      }
      for (const shell::Block& b : model.blocks) {
        for (const shell::Redirect& r : b.redirects) {
          each_path(r.content.text, place);  // while read a b; do ...; done <<EOF
        }
      }
      for (const auto& [name, v] : variables) {
        for (const Word* w : v.used ? v.values : std::vector<const Word*>{}) {
          each_path(w->text, place);
        }
      }
    }
    if (found.places.empty()) {
      return;
    }
    // "/usr/share/x/${file}": any file there.
    const auto file = [&](std::string_view path) {
      const std::size_t unknown = path.find('$');
      found.files.insert(PayloadIndex::normalized(path.substr(
          0, unknown == std::string_view::npos ? path.size() : path.rfind('/', unknown))));
    };
    for (const Command& c : model.commands) {
      for (const Word& w : c.args) {
        each_path(w.text, file);
      }
      if (c.base.starts_with("dpkg") && !c.args.empty() &&
          (c.args[0].text == "-L" || c.args[0].text == "--listfiles")) {
        found.files.insert(std::string{});
      }
    }
    for (const auto& [name, v] : variables) {
      for (const Word* w : v.values) {
        each_path(w->text, file);
      }
    }
    unclear_copies_.push_back(std::move(found));
  }

  // The system, or another file of the package, runs what is at `path` or in
  // that directory.
  bool is_place(std::string_view path, std::uint32_t script) const {
    const std::string name = PayloadIndex::normalized(path.substr(0, path.find_first_of("$*?[")));
    if (name.empty()) {
      return false;
    }
    if (classify(name).has_value() || classify(name + "/x").has_value() ||
        classify(name + "/x.service").has_value()) {
      return true;
    }
    const auto run = [&](const std::vector<Wanted>& users) {
      return std::any_of(users.begin(), users.end(),
                         [&](const Wanted& w) { return w.from->entry != script && runs(w); });
    };
    const std::string key = "=" + name;
    for (auto users = wanted_.lower_bound(key);
         users != wanted_.end() && users->first.starts_with(key); ++users) {
      if ((users->first.size() == key.size() || users->first[key.size()] == '/') &&
          run(users->second)) {
        return true;
      }
    }
    return false;
  }

  // The absolute paths in a text: "/usr/x", "copy('/usr/x', '/etc/y')".
  template <typename F>
  static void each_path(std::string_view text, const F& f) {
    std::size_t end = 0;
    for (std::size_t at = text.find('/'); at != std::string_view::npos; at = text.find('/', end)) {
      end = std::min(text.find_first_of(" \t\n;|&<>'\"`,()", at), text.size());
      if (at == 0 || contains(" \t\n;|&<>'\"`,()=:", text.substr(at - 1, 1))) {
        f(text.substr(at, end - at));
      }
    }
  }

  // At the end, when it is known which names the other files use.
  void judge_unclear_copies() {
    std::map<std::uint32_t, std::string> files;  // and the script that names it
    for (const UnclearCopies& c : unclear_copies_) {
      if (std::none_of(c.places.begin(), c.places.end(),
                       [&](const std::string& place) { return is_place(place, c.script); })) {
        continue;
      }
      for (const std::string& name : c.files) {
        for (const PayloadIndex::Named& file : index_.named(name, c.script)) {
          files.try_emplace(index_.identity(file.entry), c.name);
        }
        if (name.empty()) {
          for (const std::uint32_t file : index_.below(name)) {
            files.try_emplace(index_.identity(file), c.name);
          }
        }
      }
    }
    judge_named(files);
  }

  void judge_named(const std::map<std::uint32_t, std::string>& files) {
    static constexpr std::size_t kMaxNamedBytes = std::size_t{256} * 1024U * 1024U;
    ScriptAnalysisOptions options;
    options.parse_limits = analysis_.parse_limits;
    options.model_limits = analysis_.model_limits;
    options.only_rules = std::span<const std::string_view>{};
    options.nested = true;
    std::size_t bytes = 0;
    std::set<std::uint32_t> reported;
    for (const Issue& i : out_.issues) {
      if (i.severity == Severity::Critical) {
        reported.insert(i.entry);
      }
    }
    for (const auto& [file, script] : files) {
      if (index_.content(file) == ContentKind::Elf || index_.size(file) > kMaxAutorunFileBytes ||
          reported.count(index_.member(file)) != 0) {
        continue;
      }
      const auto content = content_of(file);
      if (failure_.has_value()) {
        return;
      }
      if (content == nullptr || looks_binary(*content)) {
        continue;
      }
      Item item;
      item.entry = file;
      item.is_root = true;
      item.label = "file that " + script + " uses";
      bytes += content->size();
      if (bytes > kMaxNamedBytes) {
        report_limit(item, "the script uses more text than is read");
        return;
      }
      if (!download_mention(*content).has_value()) {
        continue;
      }
      // Documentation mentions such commands: a shell stops at the first line
      // that is no shell code, as "<html>".
      auto what = is_markup(*content) ? std::nullopt : download_to_shell(*content);
      if (what.has_value()) {
        what->insert(0, "executes what it downloads: ");
      } else {
        ScriptInput input;
        input.source = *content;
        const ScriptResult r = analyze_script_text(input, rules(), options, &*parser_);
        for (const Finding& f : r.findings) {
          if (f.severity == Severity::Critical && !what.has_value() &&
              (f.rule_id == kRuleNetwork || f.rule_id == kRuleDecodeExec)) {
            what = (f.rule_id == kRuleNetwork ? "executes what it downloads ("
                                              : "executes encoded data (") +
                   f.rule_id + "): " + f.evidence;
          }
        }
      }
      if (what.has_value()) {
        report(item, IssueKind::CodeExecution, Severity::High, Confidence::Medium, *what,
               std::nullopt);
      }
    }
  }

  static bool is_markup(std::string_view text) {
    const std::size_t at = text.find_first_not_of(" \t\r\n");
    return at != std::string_view::npos && text[at] == '<';
  }

  Outcome analyse_shell(const Item& item, const Code& code) {
    if (item.install) {
      return follow_install_script(item, code);
    }
    ScriptResult r = analyze_script_text(input_for(item, code.text), rules(), analysis_, &*parser_);
    std::set<std::uint32_t> critical;  // lines already reported as critical
    for (const ScriptModel& model : r.models) {
      check_inline_code(item, code, model, critical);
    }
    for (const Finding& f : r.findings) {
      judge(item, code, f, critical);
    }
    if (r.status != CoverageStatus::Analyzed || r.models.empty()) {
      return Outcome{false, r.limit_exceeded, std::move(r.detail)};
    }
    check_opaque(item, code, r.models.front());
    for (const ScriptModel& model : r.models) {
      check_piped_shell(item, code, model, critical);
      follow_model(item, model);
      follow_written(item, code, model);
      follow_installed(item, model);
      check_stored_data(item, code, model);
      if (item.label == kInstallScript) {
        find_unclear_copies(item, model);
      }
    }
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
      } else if (f.evidence.starts_with(kTextWithDownload) && critical.count(line) == 0) {
        report(item, IssueKind::CodeExecution, Severity::High, f.confidence,
               "may run a command that downloads code " + evidence, at);
      }
    } else if (f.evidence.starts_with(kOwnTextRuns)) {
      report(item, IssueKind::CodeExecution, Severity::High, f.confidence,
             "executes code that it hides in its own text " + evidence, at);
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
    } else if (f.rule_id == kAccountsRule && owns_accounts()) {
      return;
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

  // /etc/passwd and /etc/shadow are the business of these packages: the
  // postinst of passwd runs its own shadowconfig.
  bool owns_accounts() const {
    static constexpr std::array<std::string_view, 4> kOwners = {"passwd", "base-passwd", "login",
                                                                "shadow"};
    return std::find(kOwners.begin(), kOwners.end(), m_.metadata.name) != kOwners.end();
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
    const auto check = [&](const std::string& program, const std::string& name, const Command& c,
                           std::string_view kind) {
      if (!fetches_and_executes(program) && !download_to_shell(program).has_value()) {
        return;
      }
      const std::uint32_t line = line_of(code, model, c);
      critical.insert(line);
      report(item, IssueKind::CodeExecution, Severity::Critical, Confidence::High,
             "executes what it downloads (AST-OBF-003): " + std::string(kind) + " " +
                 printable_excerpt(name, 32) + " code: " + excerpt(program),
             locate(SourceLocation{line, 0}, code));
    };
    for (const shell::WrittenCode& w : model.programs) {
      const Command& c = model.commands[w.command];
      check(w.text, c.base, c, "it writes a file with");
    }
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
      if (!program.has_value() && c.base.ends_with("awk")) {
        name = c.base;
        const auto first = shell::first_operand_index(c);
        program = first.has_value() ? std::optional(c.args[*first].text) : std::nullopt;
      }
      if (program.has_value()) {
        check(*program, name, c, "inline");
      }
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
      if (runs_input && !xargs && !c.stdin_text.has_value()) {
        producers = shell::feeding_commands(model, c);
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
      if (o.reason == shell::kKeptTooComplex && item.certain) {
        report_limit(item, o.how + ": " + o.reason);
      }
      if (o.decoded || o.command == shell::kNone || o.reason.ends_with(shell::kChangedText)) {
        continue;  // decoded code is AST-OBF-001; computed code is not reported here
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

  // --- Perl ------------------------------------------------------------------------------------

  void analyse_perl(const Item& item, const std::string& text) {
    if (item.install) {
      return;  // judged by the script analyzer; process_script() follows its paths
    }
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

  // --- following the package's own scripts -----------------------------------------------------

  enum class How : std::uint8_t {
    Run,      // executed by name or path
    Shell,    // read as shell code
    Script,   // operand of another interpreter
    Named,    // mentioned: followed only when it starts with "#!"
    Matched,  // by a pattern in shell code: as Named, or perhaps read as shell code
    Linked,   // where a link in one of the locations points
    Copied,   // used by a script that may copy it: that script is read again
  };

  // A name in a script: a path, the ending of one ("${dir}/helper"), or a
  // pattern for the files of a directory.
  struct Query {
    enum class Kind : std::uint8_t { Path, Ending, Pattern };
    Kind kind{Kind::Path};
    std::string name;     // the path, "/helper" or the directory
    std::string pattern;  // of the names in the directory
  };

  // Who uses a name. A script of the package that is read later may give a
  // file that name.
  struct Wanted {
    std::shared_ptr<const Item> from;
    std::string rest;  // the ending or the pattern
    How how{How::Run};
    std::string interpreter;
    bool certain{true};
  };

  // Follows the files that `item`, the current one, means. True when there
  // are any.
  bool follow(const Item& item, const Query& q, How how, std::string_view interpreter = {},
              bool certain = true) {
    std::vector<std::uint32_t> found;
    switch (q.kind) {
      case Query::Kind::Path: {
        std::set<std::string> tried;
        found = index_.resolve(q.name, &tried);
        for (const std::string& path : tried) {
          remember(current_, "=" + path, {}, how, interpreter, certain);
        }
        break;
      }
      case Query::Kind::Ending:
        found = index_.ending_in(q.name);
        remember(current_, "/" + std::string(basename_of(q.name)), q.name, how, interpreter,
                 certain);
        break;
      case Query::Kind::Pattern: {
        std::set<std::string> tried;
        found = index_.matching(q.name, q.pattern, &tried);
        for (const std::string& path : tried) {
          remember(current_, "*" + path, q.pattern, how, interpreter, certain);
        }
        break;
      }
    }
    for (const std::uint32_t entry : found) {
      follow_entry(item, entry, how, interpreter, certain);
    }
    return !found.empty();
  }

  void remember(const std::shared_ptr<const Item>& from, const std::string& key,
                std::string_view rest, How how, std::string_view interpreter, bool certain) {
    std::string request = key;
    for (const std::string_view part : {rest, interpreter}) {
      request.push_back('\x1f');
      request += part;
    }
    request.push_back(static_cast<char>('0' + static_cast<int>(how)));
    request.push_back(certain ? 'c' : 'u');
    request.push_back(from->in_initramfs ? 'i' : 's');
    // Two scripts that use a name are enough: one of them did not write it.
    const auto [asked, first] = asked_.try_emplace(std::move(request), from->entry);
    if (!first && (asked->second == from->entry || asked->second == kSeveral)) {
      return;
    }
    if (!first) {
      asked->second = kSeveral;
    }
    if (asked_.size() > kMaxWanted) {
      too_many_names_ = true;
      return;
    }
    Wanted user{from, std::string(rest), how, std::string(interpreter), certain};
    // Scripts read before, which write such a file.
    if (const auto files = expected_.find(key); files != expected_.end()) {
      for (const Expected& file : files->second) {
        if (file.writer->entry != from->entry && means(key, user, file.path) &&
            (file.program || interest(user) == shell::Interest::All)) {
          again(file.writer);
        }
      }
    }
    // A directory in which an archive is unpacked.
    for (std::size_t end = key.rfind('/');
         key.front() == '=' && runs(user) && end != std::string::npos;
         end = key.rfind('/', end - 1)) {
      if (const auto files = expected_.find(key.substr(0, end + 1)); files != expected_.end()) {
        for (const Expected& file : files->second) {
          again(file.writer);
        }
      }
    }
    if (how == How::Copied) {  // cp -r DIRECTORY
      for (auto files = expected_.lower_bound(key + "/");
           files != expected_.end() && files->first.starts_with(key + "/"); ++files) {
        for (const Expected& file : files->second) {
          again(file.writer);
        }
      }
    }
    wanted_[key].push_back(std::move(user));
  }

  // The key under which a file at `path` is wanted or expected.
  static std::array<std::string, 3> keys_of(const std::string& path) {
    return {"=" + path, "/" + std::string(basename_of(path)), "*" + std::string(dirname_of(path))};
  }
  static bool means(const std::string& key, const Wanted& w, const std::string& path) {
    return key.front() == '=' ||
           (key.front() == '/' ? ("/" + path).ends_with(w.rest)
                               : shell::glob_matches(w.rest, basename_of(path)));
  }
  template <typename F>
  void each_user(const std::string& path, F&& f) const {
    for (const std::string& key : keys_of(path)) {
      if (const auto users = wanted_.find(key); users != wanted_.end()) {
        for (const Wanted& w : users->second) {
          if (means(key, w, path)) {
            f(w);
          }
        }
      }
    }
    for (std::size_t end = path.rfind('/'); end != std::string::npos && end != 0;
         end = path.rfind('/', end - 1)) {
      if (const auto users = wanted_.find("=" + path.substr(0, end)); users != wanted_.end()) {
        for (const Wanted& w : users->second) {
          if (w.how == How::Copied) {
            f(w);
          }
        }
      }
    }
  }
  shell::Interest used_by_others(const std::string& path, std::uint32_t script) const {
    shell::Interest used = shell::Interest::None;
    if (!path.starts_with("dev/")) {
      each_user(path, [&](const Wanted& w) {
        used = w.from->entry == script ? used : std::max(used, interest(w));
      });
    }
    return used;
  }
  static bool runs(const Wanted& w) {
    return w.how == How::Run || w.how == How::Shell || w.how == How::Script;
  }
  // follow_entry() follows a file that is only mentioned when it is a program.
  static shell::Interest interest(const Wanted& w) {
    return w.how == How::Named ? shell::Interest::Programs : shell::Interest::All;
  }

  // The current script writes a file, or unpacks an archive in a directory
  // ("/usr/lib/x/"), that nobody has asked for yet.
  void expect(std::string_view written, bool program) {
    const std::string path = PayloadIndex::normalized(written);
    if (path.empty() || path.starts_with("dev/") || PayloadIndex::is_pattern(path) ||
        !expecting_.insert({current_->entry, path}).second) {
      return;
    }
    if (expecting_.size() > kMaxWanted) {
      too_many_names_ = true;
      return;
    }
    if (written.ends_with('/')) {
      expected_["=" + path + "/"].push_back(Expected{current_, path, program});
      return;
    }
    for (const std::string& key : keys_of(path)) {
      expected_[key].push_back(Expected{current_, path, program});
    }
  }

  // Reads a script again, now that more is known about the others.
  void again(const std::shared_ptr<const Item>& script) {
    static constexpr int kMaxTimes = 8;
    if (script->entry == current_->entry || !waiting_.insert(script->entry).second) {
      return;
    }
    if (++times_[script->entry] > kMaxTimes) {
      report_limit(*script, "its files are used in a way that is too complex to follow");
      return;
    }
    queue_.push_back(*script);
    queue_.back().again = true;
  }

  // Follows files that a script has put at `path` for those who use that name.
  void announce(const std::string& path, const std::vector<std::uint32_t>& files) {
    each_user(path, [&](const Wanted& w) { follow_all(w, files); });
  }

  void follow_all(const Wanted& w, const std::vector<std::uint32_t>& files) {
    for (const std::uint32_t file : files) {
      const PayloadIndex::Placed* const placed = index_.placed(file);
      if (w.how != How::Copied) {
        follow_entry(*w.from, file, w.how, w.interpreter, w.certain);
      } else if (placed != nullptr && placed->writer != w.from->entry) {
        again(w.from);
      }
    }
  }

  void announce_copies() {
    const std::set<std::string> targets = std::move(new_copies_);
    new_copies_.clear();
    std::for_each(targets.begin(), targets.end(),
                  [this](const std::string& target) { announce_copy(target); });
  }

  // The same for a file or directory that a script copies to `target`.
  void announce_copy(const std::string& target) {
    announce(target, index_.resolve(target));
    for (const char kind : {'=', '*'}) {
      const std::string below = kind + (target.empty() ? target : target + "/");
      for (auto users = wanted_.lower_bound(below);
           users != wanted_.end() && users->first.starts_with(below); ++users) {
        const std::string name = users->first.substr(1);
        for (const Wanted& w : users->second) {
          follow_all(w, kind == '=' ? index_.resolve(name) : index_.matching(name, w.rest));
        }
      }
    }
    if (const auto users = wanted_.find("*" + target); users != wanted_.end()) {
      for (const Wanted& w : users->second) {
        follow_all(w, index_.matching(target, w.rest));
      }
    }
  }

  struct Expected {
    std::shared_ptr<const Item> writer;
    std::string path;
    bool program{false};
  };

  void follow_entry(const Item& from, std::uint32_t entry, How how, std::string_view interpreter,
                    bool certain) {
    const bool script = index_.content(entry) == ContentKind::Script;
    if (how == How::Matched) {
      // for f in /usr/lib/x/hooks/*; do . "$f"; done
      how = script ? How::Named : How::Shell;
      certain = certain && script;
    }
    const std::uint32_t file = index_.identity(entry);
    if (file == index_.identity(from.entry) && how != How::Shell && how != How::Script) {
      return;
    }
    const PayloadIndex::Placed* const placed = index_.placed(entry);
    certain = certain && (placed == nullptr || placed->certain);
    if (placed != nullptr && placed->text != nullptr && placed->writer == from.entry &&
        how != How::Linked) {
      return;  // the script runs what it writes: part of its own model
    }
    Item item;
    if (how == How::Linked) {
      item = from;
      item.entry = entry;
      item.in_initramfs = item.in_initramfs || runs_in_initramfs(index_.path(entry));
      enqueue(std::move(item));
      return;
    }
    item.entry = entry;
    item.label = from.label;
    item.root = from.root;
    item.placed_by = from.placed_by;
    if (!from.is_root) {
      // The file as the package ships it, when the root is a copy.
      const std::string& through = index_.path(index_.identity(from.entry));
      item.via = "/" + through == from.root ? std::string{} : through;
    }
    item.certain = certain;
    // What a script runs or sources shares its context; what it only names
    // (inst_hook ... "$moddir/x.sh") runs where that file belongs.
    item.in_initramfs = from.in_initramfs;
    switch (how) {
      case How::Named:
        if (!script) {
          return;
        }
        item.in_initramfs = item.in_initramfs || runs_in_initramfs(index_.path(entry));
        break;
      case How::Run:
        // execve() refuses a file without "#!"; shells then read it themselves.
        item.language = script ? Language::ByShebang : Language::Shell;
        break;
      case How::Matched:
      case How::Linked:
      case How::Copied:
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
    if (contains(t, "${") || contains(t, "$(")) {
      // "${dir}/helper": any member with that ending can be meant.
      const std::string tail = unknown == std::string::npos ? std::string{} : t.substr(unknown + 1);
      if (tail.size() > 1 && tail[0] == '/' && !tail.ends_with('/')) {
        follow(from, Query{Query::Kind::Ending, tail, {}}, how, interpreter,
               certain && how != How::Named);
      }
    } else if (t[0] == '/') {
      if (!follow(from, Query{Query::Kind::Path, t, {}}, how, interpreter, certain) &&
          t.find_first_of("*?[") != std::string::npos) {
        follow_glob(from, t, true);
      }
    } else if (contains(t, "/")) {
      if (how != How::Named) {
        follow(from, Query{Query::Kind::Ending, "/" + ingestion::normalize_member_path(t).path, {}},
               how, interpreter, certain);
      }
    } else if (how == How::Run) {
      for (const std::string_view dir : kProgramDirs) {
        if (follow(from, Query{Query::Kind::Path, std::string(dir) + t, {}}, how, interpreter,
                   certain)) {
          break;
        }
      }
    }
  }

  void follow_glob(const Item& from, std::string_view pattern, bool shell_code) {
    const std::string_view directory = dirname_of(pattern);
    if (directory.empty() || directory.find_first_of("*?[$") != std::string_view::npos) {
      return;
    }
    follow(from,
           Query{Query::Kind::Pattern, std::string(directory), std::string(basename_of(pattern))},
           shell_code ? How::Matched : How::Named);
  }

  void follow_model(const Item& item, const ScriptModel& model) {
    for (const Command& c : model.commands) {
      follow_command(item, model, c);
      follow_wrapped(item, c);
    }
    follow_loops(item, model);
    if (item.install) {
      return;  // it names many files that it does not run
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

  // for f in /usr/share/x/*.sh; do . "$f"; done
  void follow_loops(const Item& item, const ScriptModel& model) {
    if (model.loops.empty()) {
      return;
    }
    std::map<std::string_view, How> run;  // "${f}": how the script runs it
    for (const Command& c : model.commands) {
      if (c.name.text.starts_with("${")) {
        run.insert_or_assign(c.name.text, How::Run);
      } else if (c.base == "." || c.base == "source" || shell::is_shell(c.base)) {
        if (const auto file = operand(c); file.has_value()) {
          run.insert_or_assign(c.args[*file].text, How::Shell);
        }
      }
    }
    for (const shell::LoopVariable& loop : model.loops) {
      if (const auto how = run.find("${" + loop.name + "}"); how != run.end()) {
        for (const Word& w : loop.words) {
          follow_word(item, w, how->second);
        }
      }
    }
  }

  // Programs that start the program among their arguments.
  static bool is_launcher(std::string_view base) {
    static constexpr std::array<std::string_view, 9> kLaunchers = {
        "start-stop-daemon", "systemd-run", "setpriv", "find", "script",
        "unshare",           "nsenter",     "daemon",  "at"};
    return std::find(kLaunchers.begin(), kLaunchers.end(), base) != kLaunchers.end();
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
    if (!item.install || is_launcher(c.base)) {
      for (const Word& w : c.args) {
        follow_word(item, w, How::Named);
      }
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
          follow(item, Query{Query::Kind::Pattern, w.text, "*"}, How::Run);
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
    for (const std::uint32_t i : shell::feeding_commands(model, sink)) {
      for (const Word& w : model.commands[i].args) {
        follow_word(item, w, How::Shell, {}, false);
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
        follow(item, Query{Query::Kind::Path, std::string(path), {}}, How::Named);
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
  std::shared_ptr<const Item> current_;  // the item that is processed
  std::set<std::pair<std::uint32_t, int>> visited_;
  std::set<std::uint32_t> read_entries_;
  std::set<std::string> reported_;
  std::set<std::string> written_;  // by scripts: path and text
  std::size_t written_bytes_{0};
  // "=path", "/name" or "*directory": who uses such a name, and which files
  // that scripts write have it.
  std::size_t places_{0};
  std::set<std::string> new_copies_;  // targets, until announce_copies()
  std::map<std::string, std::vector<Wanted>> wanted_;
  std::map<std::string, std::vector<Expected>> expected_;
  static constexpr std::uint32_t kSeveral = shell::kNone;
  std::unordered_map<std::string, std::uint32_t> asked_;  // what wanted_ holds; by whom
  std::set<std::pair<std::uint32_t, std::string>> expecting_;
  std::set<std::uint32_t> waiting_;  // scripts to read again
  std::map<std::uint32_t, int> times_;
  bool too_many_names_{false};
  std::vector<UnclearCopies> unclear_copies_;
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

Result<ScanResult> scan(const PackageManifest& manifest, const ContentReader& read,
                        const ScanOptions& options) {
  return Scanner(manifest, read, options).run();
}

}  // namespace packguard::analyzers::autorun
