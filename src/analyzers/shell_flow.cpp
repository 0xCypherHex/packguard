// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <fnmatch.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <iterator>
#include <map>
#include <numeric>
#include <set>
#include <span>
#include <unordered_map>
#include <utility>

#include <packguard/analyzers/shell_flow.hpp>

namespace packguard::analyzers::shell {

namespace {

template <std::size_t N>
bool in(const std::array<std::string_view, N>& set, std::string_view value) noexcept {
  return std::find(set.begin(), set.end(), value) != set.end();
}

std::string_view basename_of(std::string_view path) noexcept {
  while (path.size() > 1 && path.back() == '/') {
    path.remove_suffix(1);
  }
  const std::size_t slash = path.rfind('/');
  return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

bool is_name_char(char c) noexcept {
  return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

// --- network commands -----------------------------------------------------------------------

constexpr std::array<std::string_view, 19> kFetchTools = {
    "curl",        "wget",       "wget2", "fetch", "aria2c", "axel", "lwp-download",
    "lwp-request", "lwp-mirror", "GET",   "POST",  "HEAD",   "http", "https",
    "xh",          "tftp",       "ftp",   "scp",   "sftp"};
// Text browsers render local files too; they count only when given a URL.
constexpr std::array<std::string_view, 4> kBrowsers = {"lynx", "links", "elinks", "w3m"};
constexpr std::array<std::string_view, 7> kSocketTools = {"nc",     "ncat",     "netcat", "socat",
                                                          "telnet", "cryptcat", "pwncat"};
constexpr std::array<std::string_view, 7> kDnsTools = {"dig",  "nslookup", "host",      "drill",
                                                       "kdig", "delv",     "resolvectl"};

bool has_url_argument(const Command& c) {
  return std::any_of(c.args.begin(), c.args.end(), [](const Word& w) {
    const std::size_t scheme = w.text.find("://");
    return scheme != std::string::npos && scheme > 0 && scheme < 10;
  });
}

bool rsync_remote(const Command& c) {
  return std::any_of(c.args.begin(), c.args.end(), [](const Word& w) {
    if (w.text.starts_with("rsync://") || w.text.find("::") != std::string::npos) {
      return true;
    }
    const std::size_t colon = w.text.find(':');
    const std::size_t slash = w.text.find('/');
    return !w.text.starts_with("-") && colon != std::string::npos && colon > 0 &&
           (slash == std::string::npos || colon < slash);
  });
}

// The operands of "git clone URL [DIRECTORY]" and its like in other version
// control systems, when URL is not a local path.
std::vector<const Word*> repository_operands(const Command& c) {
  static constexpr std::array<std::string_view, 4> kTools = {"git", "svn", "hg", "bzr"};
  static constexpr std::array<std::string_view, 5> kVerbs = {"clone", "checkout", "co", "export",
                                                             "branch"};
  std::vector<const Word*> out;
  if (!in(kTools, c.base)) {
    return out;
  }
  bool verb = false;
  for (std::size_t i = 0; i < c.args.size(); ++i) {
    const std::string& a = c.args[i].text;
    if (a.size() > 1 && a[0] == '-') {
      if (a == "-C" || a == "-c" || a == "-b" || a == "--branch" || a == "--depth" || a == "-r" ||
          a == "-o" || a == "--origin" || a == "-j" || a == "--reference" || a == "--config" ||
          a == "--revision" || a == "--username" || a == "--password") {
        ++i;
      }
      continue;
    }
    if (!verb) {
      if (!in(kVerbs, a) || (c.base == "git" && a != "clone") ||
          (c.base == "bzr" && a != "branch" && a != "checkout" && a != "export")) {
        return {};
      }
      verb = true;
      continue;
    }
    out.push_back(&c.args[i]);
  }
  if (out.empty() || out[0]->text.starts_with('/') || out[0]->text.starts_with('.') ||
      out[0]->text.starts_with("file:") ||
      (c.base != "git" && out[0]->is_static && out[0]->text.find("://") == std::string::npos)) {
    return {};
  }
  return out;
}

// --- where a download is stored -------------------------------------------------------------

struct Destinations {
  std::vector<std::string> files;
  std::vector<std::string> directories;
  bool output{false};  // standard output
};

// The file name in a URL: "http://h/a/x.sh?v=1" -> "x.sh".
std::string name_in_url(std::string_view url) {
  if (const std::size_t scheme = url.find("://"); scheme != std::string_view::npos) {
    url.remove_prefix(scheme + 3);
  }
  // A placeholder may hold any of these characters.
  if (url.find("${") == std::string_view::npos) {
    url = url.substr(0, url.find_first_of("?#"));
  }
  const std::size_t slash = url.rfind('/');
  return slash == std::string_view::npos ? std::string{} : std::string(url.substr(slash + 1));
}

std::string joined(std::string_view directory, std::string_view name) {
  std::string out(directory);
  if (!out.empty() && out.back() != '/') {
    out.push_back('/');
  }
  return out += name;
}

// Values of the short and long options a downloader uses, its operands, and
// the flags without a value.
struct Parsed {
  std::vector<std::string> outputs;
  std::vector<std::string> directories;
  std::vector<std::string> operands;
  bool remote_name{false};
};

Parsed parse_downloader(const Command& c, std::string_view with_value, char output, char directory,
                        std::initializer_list<std::string_view> long_output,
                        std::initializer_list<std::string_view> long_directory) {
  Parsed p;
  const auto is = [](std::initializer_list<std::string_view> names, std::string_view a) {
    return std::find(names.begin(), names.end(), a) != names.end();
  };
  for (std::size_t i = 0; i < c.args.size(); ++i) {
    const std::string& a = c.args[i].text;
    if (a.size() < 2 || a[0] != '-') {
      p.operands.push_back(a);
      continue;
    }
    const auto next = [&]() -> std::string {
      return i + 1 < c.args.size() ? c.args[++i].text : std::string{};
    };
    if (a[1] == '-') {
      const std::size_t eq = a.find('=');
      const std::string_view name = std::string_view(a).substr(0, eq);
      if (is(long_output, name)) {
        p.outputs.push_back(eq == std::string::npos ? next() : a.substr(eq + 1));
      } else if (is(long_directory, name)) {
        p.directories.push_back(eq == std::string::npos ? next() : a.substr(eq + 1));
      } else if (name == "--remote-name" || name == "--remote-name-all") {
        p.remote_name = true;
      }
      continue;
    }
    for (std::size_t k = 1; k < a.size(); ++k) {
      if (c.base == "curl" && a[k] == 'O') {
        p.remote_name = true;
      }
      if (with_value.find(a[k]) == std::string_view::npos) {
        continue;
      }
      const std::string value = k + 1 < a.size() ? a.substr(k + 1) : next();
      if (a[k] == output) {
        p.outputs.push_back(value);
      } else if (a[k] == directory) {
        p.directories.push_back(value);
      }
      break;
    }
  }
  return p;
}

// The file that a decoder writes by itself: openssl enc -d -out x.
Parsed decoder_output(const Command& c) {
  Parsed p;
  std::vector<std::string> operands;
  for (std::size_t i = 0; i < c.args.size(); ++i) {
    const std::string& a = c.args[i].text;
    const bool named = a == "-o" || a == "--output" || (a == "-out" && c.base == "openssl");
    if (named && i + 1 < c.args.size()) {
      p.outputs.push_back(c.args[++i].text);
    } else if (a.starts_with("--output=")) {
      p.outputs.push_back(a.substr(9));
    } else if (!a.starts_with('-')) {
      operands.push_back(a);
    }
  }
  if (c.base == "xxd" && operands.size() == 2) {  // xxd -r IN OUT
    p.outputs.push_back(operands.back());
  }
  if (is_compressor(c.base) && p.outputs.empty()) {  // gunzip x.gz
    for (const std::string& file : operands) {
      if (const std::size_t dot = file.rfind('.'); dot != std::string::npos && dot != 0) {
        p.outputs.push_back(file.substr(0, dot));
      }
    }
    if (!operands.empty()) {
      p.outputs.push_back("-");  // or with -c
    }
  }
  return p;
}

Destinations destinations(const Command& c) {
  Destinations d;
  const std::string& b = c.base;
  if (brings_data(c) && classify_network(c) == NetKind::None) {
    // $FETCH -O file URL: a downloader, whichever it is.
    Command as = c;
    as.name.is_static = true;
    for (const char* tool : {"curl", "wget"}) {
      as.base = tool;
      const Destinations one = destinations(as);
      d.files.insert(d.files.end(), one.files.begin(), one.files.end());
      d.output = d.output || one.output;
    }
    return d;
  }
  if (const auto repository = repository_operands(c); !repository.empty()) {
    if (repository.size() > 1) {
      d.directories.push_back(repository.back()->text);
    } else {
      std::string name = name_in_url(repository[0]->text);
      if (name.ends_with(".git")) {
        name.resize(name.size() - 4);
      }
      d.directories.push_back(std::move(name));
    }
    return d;
  }
  if (b == "scp" || b == "sftp" || b == "rsync") {
    const auto last = std::find_if(c.args.rbegin(), c.args.rend(),
                                   [](const Word& w) { return !w.text.starts_with('-'); });
    if (last != c.args.rend()) {
      d.files.push_back(last->text);
      d.directories.push_back(last->text);
    }
    return d;
  }
  Parsed p;
  bool named_after_url = false;
  if (b == "curl") {
    p = parse_downloader(c, "AbcCdDeEFHKmoPQrtTuUwxXyYz", 'o', '\0', {"--output"},
                         {"--output-dir"});
    named_after_url = p.remote_name;
  } else if (b == "wget" || b == "wget2") {
    p = parse_downloader(c, "aeioBtOTwQPUlARDIX", 'O', 'P', {"--output-document"},
                         {"--directory-prefix"});
    named_after_url = p.outputs.empty();
  } else if (b == "aria2c" || b == "axel" || b == "fetch") {
    p = parse_downloader(c, "odsxkjniUHTNAw", 'o', 'd', {"--out", "--output"}, {"--dir"});
    named_after_url = p.outputs.empty();
  } else if (b == "http" || b == "https" || b == "xh") {
    p = parse_downloader(c, "oapA", 'o', '\0', {"--output"}, {});
  } else if (b == "lwp-download" || b == "lwp-mirror") {
    for (const Word& w : c.args) {
      if (!w.text.starts_with('-')) {
        p.operands.push_back(w.text);
      }
    }
    if (p.operands.size() > 1) {
      p.outputs.push_back(p.operands.back());
    }
    named_after_url = p.outputs.empty();
  } else if (b == "tftp") {
    p = parse_downloader(c, "lrbc", 'l', '\0', {}, {});
  } else if (is_decoder(c)) {
    p = decoder_output(c);
    d.output = p.outputs.empty();
  }
  for (const std::string& o : p.outputs) {
    if (o == "-" || o == "/dev/stdout" || o == "/dev/fd/1") {
      d.output = true;
    } else if (!o.empty()) {
      d.files.push_back(o);
      for (const std::string& directory : p.directories) {
        d.files.push_back(joined(directory, o));
      }
    }
  }
  if (named_after_url) {
    for (const std::string& url : p.operands) {
      std::string name = name_in_url(url);
      if (name.empty()) {
        continue;
      }
      for (const std::string& directory : p.directories) {
        d.files.push_back(joined(directory, name));
      }
      if (p.directories.empty()) {
        d.files.push_back(std::move(name));
      }
    }
  }
  // A function of the script can have the name of a tool: "fetch URL | sh".
  d.output = d.output || (d.files.empty() && b != "wget" && b != "wget2") || b == "fetch";
  return d;
}

// --- programs --------------------------------------------------------------------------------

// Their output says something about their input; it is not the input.
constexpr std::array<std::string_view, 44> kDescribe = {
    "[",         "[[",        "test",      "true",      "false",  ":",        "md5sum",  "sha1sum",
    "sha224sum", "sha256sum", "sha384sum", "sha512sum", "b2sum",  "cksum",    "sum",     "wc",
    "stat",      "file",      "du",        "df",        "ls",     "basename", "dirname", "realpath",
    "readlink",  "mktemp",    "touch",     "mkdir",     "rm",     "chmod",    "chown",   "chgrp",
    "logger",    "systemctl", "cmp",       "gpgv",      "mkfifo", "sleep",    "kill",    "date",
    "id",        "hostname",  "which",     "cd"};
constexpr std::array<std::string_view, 5> kPrinters = {"echo", "printf", "print", "expr", "yes"};
constexpr std::array<std::string_view, 6> kProgramDirs = {"/usr/local/sbin/", "/usr/local/bin/",
                                                          "/usr/sbin/",       "/usr/bin/",
                                                          "/usr/games/",      "/usr/libexec/"};

// The program of the "#!" line and the like have no place here: only what
// the command itself says.
bool has_operand(const Command& c, std::initializer_list<std::string_view> verbs) {
  return std::any_of(c.args.begin(), c.args.end(), [&](const Word& w) {
    return std::find(verbs.begin(), verbs.end(), w.text) != verbs.end();
  });
}

// tar -xf x.tar, cpio -i, unzip x.zip; not tar -cf x.tar.
bool unpacks_archive(const Command& c) {
  const std::string& b = c.base;
  if (b == "unzip" || b == "unsquashfs") {
    return true;
  }
  if (b == "dpkg-deb") {
    return has_operand(c, {"-x", "-X", "-R", "--extract", "--vextract", "--raw-extract"});
  }
  if (b == "7z" || b == "7za") {
    return has_operand(c, {"x", "e"});
  }
  const bool cpio = b == "cpio" || b == "bsdcpio";
  if (!cpio && b != "tar" && b != "bsdtar" && b != "ar") {
    return false;
  }
  for (std::size_t i = 0; i < c.args.size(); ++i) {
    const std::string& a = c.args[i].text;
    const bool flags = a.size() > 1 && a[0] == '-' && a[1] != '-';
    if (a == "--extract" || a == "--get" ||
        ((flags || (i == 0 && !cpio)) && a.find(cpio ? 'i' : 'x') != std::string::npos)) {
      return true;
    }
  }
  return false;
}

// Package managers and loaders that run code of the files they are given.
bool runs_given_files(const Command& c) {
  const std::string& b = c.base;
  if (b == "dpkg") {
    return has_operand(c, {"-i", "--install", "--unpack"});
  }
  if (b == "rpm") {
    return std::any_of(c.args.begin(), c.args.end(), [](const Word& w) {
      return w.text == "--install" || w.text == "--upgrade" || w.text == "--freshen" ||
             (w.text.size() > 1 && w.text[0] == '-' && w.text[1] != '-' &&
              w.text.find_first_of("iUF") != std::string::npos &&
              w.text.find('q') == std::string::npos);
    });
  }
  if (b == "pacman") {
    return std::any_of(c.args.begin(), c.args.end(), [](const Word& w) {
      return w.text == "--upgrade" ||
             (w.text.starts_with("-U") && w.text.find('-', 1) == std::string::npos);
    });
  }
  if (b == "apt" || b == "apt-get" || b == "dnf" || b == "yum" || b == "zypper" || b == "gdebi" ||
      b == "pip" || b == "pip3" || b == "npm" || b == "gem" || b == "snap" || b == "flatpak") {
    return b == "gdebi" || has_operand(c, {"install", "localinstall", "in"});
  }
  if (b == "enable") {
    return has_operand(c, {"-f"});  // a Bash builtin from a library
  }
  return b == "insmod" || b == "kmod" || b == "java" || b == "mono" || b == "make" ||
         b == "ld.so" || b == "ansible-playbook" || b == "docker-compose";
}

// chmod +x, chmod 755, install (which makes programs unless -m says other).
bool makes_executable(const Command& c) {
  const auto executable = [](std::string_view mode) {
    if (!mode.empty() &&
        std::all_of(mode.begin(), mode.end(), [](char ch) { return ch >= '0' && ch <= '7'; })) {
      return std::any_of(
          mode.end() - static_cast<std::ptrdiff_t>(std::min<std::size_t>(mode.size(), 3)),
          mode.end(), [](char ch) { return ((ch - '0') & 1) != 0; });
    }
    const std::size_t sign = mode.find_first_of("+=");
    return sign != std::string_view::npos &&
           mode.find_first_of("xXs", sign) != std::string_view::npos;
  };
  if (c.base == "chmod") {
    return std::any_of(c.args.begin(), c.args.end(),
                       [&](const Word& w) { return executable(w.text); });
  }
  if (c.base != "install" || has_operand(c, {"-d", "--directory"})) {
    return false;
  }
  for (std::size_t i = 0; i < c.args.size(); ++i) {
    const std::string& a = c.args[i].text;
    if (a.starts_with("--mode=")) {
      return executable(std::string_view(a).substr(7));
    }
    if (a.size() > 1 && a[0] == '-' && a[1] != '-' && a.find('m') != std::string::npos) {
      const std::size_t at = a.find('m');
      return executable(at + 1 < a.size()       ? std::string_view(a).substr(at + 1)
                        : i + 1 < c.args.size() ? std::string_view(c.args[i + 1].text)
                                                : std::string_view{});
    }
  }
  return true;
}

// --- data flow -------------------------------------------------------------------------------

// Calls f(name) for the variables in the placeholders of a word: ${x},
// ${x[@]}, ${x:-y}; not for lengths (${#x}).
template <typename F>
void each_variable(std::string_view text, F&& f) {
  for (std::size_t i = text.find("${"); i != std::string_view::npos; i = text.find("${", i + 2)) {
    std::size_t from = i + 2;
    if (from < text.size() && text[from] == '!') {
      ++from;
    }
    std::size_t to = from;
    while (to < text.size() && is_name_char(text[to])) {
      ++to;
    }
    if (to == from && to < text.size() && (text[to] == '@' || text[to] == '*')) {
      ++to;
    }
    if (to > from) {
      f(text.substr(from, to - from));
    }
  }
}

bool is_parameter(std::string_view name) noexcept {
  return name == "@" || name == "*" ||
         (!name.empty() && name != "0" && std::all_of(name.begin(), name.end(), [](char c) {
           return std::isdigit(static_cast<unsigned char>(c)) != 0;
         }));
}

// What does not depend on the data that is followed: which function, pipeline
// and nested code each command is part of, and the names a file can have.
// The passes over one model share it.
class Layout {
 public:
  struct Node {
    std::uint32_t calls{kNone};     // the function it calls
    std::uint32_t function{kNone};  // the function it is part of
    bool prints{false};             // its output is output of that function
    std::uint32_t runner{kNone};    // nested code: the command that runs it
    std::string scope;              // whose arguments "$1" means
  };
  // Where a command reads when nothing redirects its input.
  struct Place {
    std::uint32_t pipeline{kNone};
    std::uint32_t stage{0};
  };

  explicit Layout(const ScriptModel& model) : m_(model) {
    find_functions();
    place_commands();
    find_values();
  }

  const Node& node(std::uint32_t command) const { return nodes_[command]; }
  const Place& place(std::uint32_t command) const { return places_[command]; }
  const Place& around(std::uint32_t pipeline) const { return around_pipeline_[pipeline]; }
  std::size_t function_count() const noexcept { return calls_.size(); }

  const std::string& scope_of(std::uint32_t command) const {
    static const std::string kTop;
    return command < nodes_.size() ? nodes_[command].scope : kTop;
  }

  // One spelling per file: "/bin/x" is "/usr/bin/x", "./x" is "x".
  std::string file_key(std::string_view text) const {
    std::string path = normalize_target(text, m_.kind).path;
    while (path.starts_with("./")) {
      path.erase(0, 2);
    }
    for (const std::string_view top : {"/bin/", "/sbin/", "/lib/", "/lib64/"}) {
      if (path.starts_with(top)) {
        return "/usr" + path;
      }
    }
    return path;
  }

  // File names as numbers: every pass compares and stores them often.
  using NameId = std::uint32_t;
  struct Names {
    std::vector<NameId> ids;
    std::vector<NameId> patterns;  // those of `ids` with "*", "?" or "["
  };
  NameId id_of(std::string name) {
    const auto [entry, first] =
        ids_.try_emplace(std::move(name), static_cast<NameId>(by_id_.size()));
    if (first) {
      by_id_.push_back(&entry->first);
    }
    return entry->second;
  }
  std::optional<NameId> known_id(const std::string& name) const {
    const auto found = ids_.find(name);
    return found == ids_.end() ? std::nullopt : std::optional<NameId>(found->second);
  }
  const std::string& name(NameId id) const { return *by_id_[id]; }
  std::size_t name_count() const noexcept { return by_id_.size(); }
  // More names than are kept: what the passes say is not complete.
  bool full() const noexcept { return full_; }

  // The names a path can have: variables that hold another path, arguments
  // of the functions, the directories the script changes to.
  const Names& names_of(std::string_view text, std::uint32_t command) {
    static const Names kNoNames;
    if (text.empty() || text == "-" || text.size() > 4096 || text == "/dev/null") {
      return kNoNames;
    }
    // "$1" depends on the function, and so does a variable that holds it.
    std::string key(text);
    if (text.find("${") != std::string_view::npos && command < nodes_.size()) {
      key += '\x1f' + nodes_[command].scope + '\x1f' + std::to_string(nodes_[command].function) +
             '\x1f' + m_.commands[command].function;
    }
    if (const auto known = names_.find(key); known != names_.end()) {
      return known->second;
    }
    std::vector<std::string> out;
    expand(std::string(text), command, 0, "", out);
    const std::size_t known = out.size();
    for (std::size_t i = 0; i < known; ++i) {
      if (out[i].empty() || out[i][0] == '/' || out[i][0] == '$' || out[i][0] == '\x01') {
        continue;
      }
      for (const std::string& directory : directories_) {
        out.push_back(file_key(joined(directory, out[i])));
      }
    }
    if (names_.size() >= kMaxTexts || by_id_.size() >= kMaxIds) {
      full_ = true;
      return kNoNames;
    }
    Names names;
    names.ids.reserve(out.size());
    for (std::string& name : out) {
      if (name.empty()) {
        continue;
      }
      const bool pattern = name.find_first_of("*?[") != std::string::npos;
      const NameId id = id_of(std::move(name));
      names.ids.push_back(id);
      if (pattern) {
        names.patterns.push_back(id);
      }
    }
    return names_.emplace(std::move(key), std::move(names)).first->second;
  }

 private:
  void find_functions() {
    const std::size_t n = m_.commands.size();
    nodes_.resize(n);
    std::unordered_map<std::string, std::uint32_t> ids;
    for (const std::string& name : m_.functions) {
      ids.emplace(name, static_cast<std::uint32_t>(ids.size()));
    }
    calls_.resize(ids.size());
    for (std::uint32_t c = 0; c < n; ++c) {
      const Command& cmd = m_.commands[c];
      Node& node = nodes_[c];
      if (const auto f = ids.find(cmd.base); f != ids.end() && cmd.name.text == cmd.base) {
        node.calls = f->second;
        calls_[f->second].push_back(c);
      }
      node.scope = cmd.function;
      if (cmd.origin != kNone) {
        const Origin& o = m_.origins[cmd.origin];
        if (!cmd.in_substitution || o.how != kBackquotes) {
          node.runner = o.command;
        }
        if (o.how.ends_with(" -c") || o.how.starts_with(kWrittenFile)) {
          node.scope = "#" + std::to_string(cmd.origin);
        }
      }
    }
    // Where the innermost substitution around each command starts.
    std::vector<std::uint32_t> inside(n, kNone);
    for (const Substitution& s : m_.substitutions) {
      for (const std::uint32_t c : s.commands) {
        inside[c] = s.commands.front();
      }
    }
    // Inner bodies come after the ones around them.
    for (const FunctionBody& body : m_.bodies) {
      const auto f = ids.find(body.name);
      if (f == ids.end()) {
        continue;
      }
      for (std::uint32_t c = body.first; c < body.last && c < n; ++c) {
        nodes_[c].function = f->second;
        nodes_[c].prints = inside[c] == kNone || inside[c] < body.first;
        if (!nodes_[c].scope.starts_with('#')) {
          nodes_[c].scope = body.name;
        }
      }
    }
  }

  // The innermost pipeline around each command and around each pipeline, also
  // through substitutions: in "a | { x=$(cat); }", cat reads what a prints.
  void place_commands() {
    const std::size_t n = m_.pipelines.size();
    around_pipeline_.resize(n);
    places_.resize(m_.commands.size());
    std::vector<std::uint32_t> open;
    std::uint32_t next = 0;
    const auto place_at = [&](std::uint32_t command) {
      while (!open.empty() && m_.pipelines[open.back()].bounds.back() <= command) {
        open.pop_back();
      }
      if (open.empty() || m_.pipelines[open.back()].bounds.front() > command) {
        return Place{};
      }
      const std::vector<std::uint32_t>& bounds = m_.pipelines[open.back()].bounds;
      const auto stage = std::upper_bound(bounds.begin(), bounds.end(), command) - bounds.begin();
      return Place{open.back(), static_cast<std::uint32_t>(stage - 1)};
    };
    for (std::uint32_t c = 0; c < m_.commands.size(); ++c) {
      while (next < n &&
             (m_.pipelines[next].bounds.empty() || m_.pipelines[next].bounds.front() <= c)) {
        if (!m_.pipelines[next].bounds.empty()) {
          around_pipeline_[next] = place_at(m_.pipelines[next].bounds.front());
          open.push_back(next);
        }
        ++next;
      }
      places_[c] = place_at(c);
    }
  }

  // The values of the variables, and the directories the script changes to.
  void find_values() {
    for (const Shift& s : m_.shifts) {
      if (s.repeated) {
        shifted_.insert(scope_of(s.command));
      }
    }
    for (const Command& cmd : m_.commands) {
      if (cmd.base == "cd" || cmd.base == "pushd") {
        if (const auto d = first_operand_index(cmd);
            d.has_value() && directories_.size() < kMaxDirectories) {
          directories_.insert(file_key(cmd.args[*d].text));
        }
      }
    }
    const auto alias = [&](const std::string& name, const Word& value,
                           const std::optional<std::string>& function) {
      std::vector<Alias>& values = aliases_[name];
      bool parameter = false;
      each_variable(value.text, [&](std::string_view n) { parameter |= is_parameter(n); });
      Alias a{value.text, parameter ? function : std::nullopt};
      if (!value.text.empty() && value.text.size() < 1024 && values.size() < kMaxAliases &&
          std::find(values.begin(), values.end(), a) == values.end()) {
        values.push_back(std::move(a));
      }
    };
    for (const Assignment& a : m_.assignments) {
      const auto function = a.origin == kNone ? std::optional(a.function) : std::nullopt;
      for (const Word& w : a.elements) {
        alias(a.name, w, function);
      }
      if (a.elements.empty()) {
        alias(a.name, a.value, function);
      }
    }
    for (const LoopVariable& l : m_.loops) {
      for (const Word& w : l.words) {
        alias(l.name, w, std::nullopt);
      }
    }
  }

  // A command of a function, to tell what "$1" means there; kNone: of none.
  std::uint32_t command_in(const std::string& function) const {
    const auto body = std::find_if(m_.bodies.begin(), m_.bodies.end(), [&](const FunctionBody& b) {
      return b.name == function && b.first < b.last;
    });
    return body == m_.bodies.end() ? kNone : body->first;
  }

  void expand(const std::string& text, std::uint32_t command, int depth, const std::string& via,
              std::vector<std::string>& out) {
    if (out.size() >= kMaxNames || text.find("(...)") != std::string::npos) {
      return;  // $(...) may be any name
    }
    std::string key = file_key(text);
    each_variable(text, [&](std::string_view name) {
      if (is_parameter(name) && !key.starts_with('\x01')) {
        const std::string& scope = scope_of(command);
        // $1 of this function only; after a loop with "shift", it is another
        // one for every variable that gets it.
        key.insert(0, "\x01" + scope + (shifted_.count(scope) != 0 ? "\x01" + via : "") + "\x01");
      }
    });
    if (std::find(out.begin(), out.end(), key) == out.end()) {
      out.push_back(std::move(key));
    }
    const std::size_t from = text.find("${");
    const std::size_t to = from == std::string::npos ? from : text.find('}', from);
    if (to == std::string::npos || depth >= 4) {
      return;
    }
    std::string name;
    each_variable(std::string_view(text).substr(from, to - from),
                  [&](std::string_view n) { name = std::string(n); });
    const auto with = [&](const std::string& value, std::uint32_t where) {
      if (where != command || value.find(text.substr(from, to - from + 1)) == std::string::npos) {
        expand(text.substr(0, from) + value + text.substr(to + 1), where, depth + 1,
               is_parameter(name) ? via : name, out);
      }
    };
    if (is_parameter(name)) {
      if (command >= nodes_.size() || nodes_[command].function == kNone) {
        return;
      }
      std::size_t calls = 0;
      for (const std::uint32_t call : calls_[nodes_[command].function]) {
        const std::vector<Word>& args = m_.commands[call].args;
        const std::size_t index = name == "@" || name == "*" ? 1 : std::stoul(name.substr(0, 6));
        if (index >= 1 && index <= args.size() && ++calls <= kMaxAliases) {
          with(args[index - 1].text, call);
        }
      }
    } else if (const auto found = aliases_.find(name); found != aliases_.end()) {
      for (const Alias& value : found->second) {
        // x=$1 in another function: it means an argument of that one.
        const bool elsewhere = value.function.has_value() && command < m_.commands.size() &&
                               m_.commands[command].function != *value.function;
        with(value.text, elsewhere ? command_in(*value.function) : command);
      }
    }
  }

  static constexpr std::string_view kBackquotes = "`...`";
  static constexpr std::size_t kMaxDirectories = 64;
  static constexpr std::size_t kMaxAliases = 16;
  static constexpr std::size_t kMaxNames = 32;
  static constexpr std::size_t kMaxTexts = 1'000'000;
  static constexpr std::size_t kMaxIds = 1'000'000;

  const ScriptModel& m_;
  std::vector<Node> nodes_;
  std::vector<Place> places_;                      // of each command
  std::vector<Place> around_pipeline_;             // of each pipeline
  std::vector<std::vector<std::uint32_t>> calls_;  // of each function
  struct Alias {
    std::string text;
    std::optional<std::string> function;  // whose arguments the text has

    friend bool operator==(const Alias&, const Alias&) = default;
  };
  std::map<std::string, std::vector<Alias>> aliases_;
  std::set<std::string> directories_;  // cd, pushd
  std::set<std::string> shifted_;      // scopes with "shift" in a loop
  std::unordered_map<std::string, Names> names_;
  std::unordered_map<std::string, NameId> ids_;
  std::vector<const std::string*> by_id_;  // keys of ids_, which stay where they are
  bool full_{false};
};

class Tracker {
 public:
  // More sources or groups than kSources share the last bit of a mask.
  static constexpr std::size_t kSources = 64;

  using Ships = std::function<bool(std::string_view path)>;

  // With `ships`, the files of the package become sources, after `sources`,
  // when the script names them.
  Tracker(const ScriptModel& model, Layout& layout, std::span<const DataSource> sources,
          const FlowOptions& options, const Ships& ships = {})
      : m_(model),
        layout_(layout),
        sources_(sources.begin(), sources.end()),
        options_(options),
        ships_(ships) {
    only_text_ = !sources.empty() &&
                 std::all_of(sources.begin(), sources.end(),
                             [](const DataSource& s) { return s.text != ScriptText::None; });
    std::map<std::uint32_t, std::size_t> groups;
    bits_.reserve(sources.size());
    for (std::uint32_t s = 0; s < sources.size(); ++s) {
      std::size_t bit = std::min(followed_.size(), kSources - 1);
      if (sources[s].group != kNone) {
        bit = groups.emplace(sources[s].group, bit).first->second;
      }
      if (bit >= followed_.size()) {
        followed_.emplace_back();
      }
      followed_[bit].sources.push_back(s);
      bits_.push_back(Mask{1} << bit);
    }
  }

  std::size_t steps() const noexcept { return steps_; }

  DataFlows run() {
    prepare();
    static constexpr int kMaxRounds = 32;
    for (int round = 0; round < kMaxRounds; ++round) {
      changed_ = false;
      follow_all();
      if (!changed_ || spent()) {
        break;
      }
    }
    DataFlows out;
    out.executed.resize(sources_.size());
    out.complete = !changed_ && !spent() && !overflow_ && !layout_.full();
    for (std::uint32_t c = 0; c < m_.commands.size(); ++c) {
      collect(c, out);
    }
    for (const Assignment& a : m_.assignments) {
      if (shell::in(kLoadedFiles, a.name)) {
        report(out, stream(a.value, kNone), kNone, true, a.value.text);
      }
    }
    if (options_.system_runs) {
      stored_for_the_system(out);
    }
    out.complete = out.complete && !spent();
    return out;
  }

  // After run(): the paths of all files with data.
  std::vector<std::string> files_with_any_data() const {
    std::vector<std::string> out;
    for (const NameId id : in_name_order()) {
      if (files_[id] != 0 && layout_.name(id).starts_with('/')) {
        out.push_back(layout_.name(id));
      }
    }
    return out;
  }

  // After run(): per source, the paths of the files with its data that
  // `wanted` accepts.
  std::vector<std::vector<std::string>> files_with_data(
      const std::function<bool(std::string_view path)>& wanted, bool& complete) const {
    std::vector<std::vector<std::string>> out(sources_.size());
    for (const NameId id : in_name_order()) {
      const std::string& path = layout_.name(id);
      const Mask mask = files_[id];
      if (mask == 0 || !path.starts_with('/') || !wanted(path)) {
        continue;
      }
      for (std::size_t bit = 0; bit < followed_.size() && (mask >> bit) != 0; ++bit) {
        if ((mask & (Mask{1} << bit)) == 0) {
          continue;
        }
        const std::vector<std::uint32_t>& sources = followed_[bit].sources;
        for (const std::uint32_t s : sources) {
          if (out[s].size() < kMaxCopies) {
            out[s].push_back(path);
          } else if (sources.size() == 1) {
            complete = false;
          }
        }
      }
    }
    return out;
  }

  // The same for directories that an archive is unpacked in; their names end
  // with '/'.
  std::vector<std::vector<std::string>> directories_with_data(
      const std::function<bool(std::string_view path)>& wanted) const {
    std::vector<std::vector<std::string>> out(sources_.size());
    for (const auto& [directory, mask] : trees_) {
      const std::string path = directory.ends_with('/') ? directory : directory + "/";
      if (mask == 0 || !path.starts_with('/') || !wanted(path)) {
        continue;
      }
      for (std::size_t bit = 0; bit < followed_.size(); ++bit) {
        if ((mask & (Mask{1} << bit)) != 0) {
          for (const std::uint32_t s : followed_[bit].sources) {
            out[s].push_back(path);
          }
        }
      }
    }
    return out;
  }

  // The name of each source that `ships` found.
  const std::vector<std::string>& shipped_names() const noexcept { return shipped_names_; }

 private:
  using Mask = std::uint64_t;  // one bit per source or group

  struct Followed {
    std::vector<std::uint32_t> sources;
    bool settled{false};  // a shell runs them all: nothing worse can be found
  };
  // --- bookkeeping ---------------------------------------------------------------------------

  struct Function {
    Mask in{0};
    Mask out{0};
  };
  using Place = Layout::Place;
  using NameId = Layout::NameId;
  struct Matches {
    std::vector<NameId> files;
    std::size_t checked{0};  // entries of written_ looked at
  };

  // --- bookkeeping ---------------------------------------------------------------------------

  Mask bit_of(std::size_t source) const noexcept { return bits_[source]; }
  bool spent() const noexcept { return steps_ > options_.max_steps; }
  void step(std::size_t n = 1) noexcept { steps_ += n; }

  void add(Mask& slot, Mask more) noexcept {
    if ((slot | more) != slot) {
      slot |= more;
      changed_ = true;
    }
  }

  // --- words ----------------------------------------------------------------------------------

  void prepare() {
    const std::size_t n = m_.commands.size();
    in_.assign(n, 0);
    out_.assign(n, 0);
    block_in_.assign(n, 0);
    nested_out_.assign(n, 0);
    text_in_.assign(n, 0);
    source_.assign(n, 0);
    substitution_in_.assign(m_.substitutions.size(), 0);
    functions_.resize(layout_.function_count());
    for (std::size_t s = 0; s < sources_.size(); ++s) {
      const DataSource& source = sources_[s];
      if (source.command < n && source.text == ScriptText::Input) {
        text_in_[source.command] |= bit_of(s);
      } else if (source.command < n) {
        source_[source.command] |= bit_of(s);
        stored_[source.command] = source.text == ScriptText::Printed
                                      ? Destinations{{}, {}, true}
                                      : destinations(m_.commands[source.command]);
      } else if (source.block < m_.blocks.size()) {
        (source.text == ScriptText::Input ? block_text_ : block_source_)[source.block] |= bit_of(s);
      }
    }
  }

  // --- words ----------------------------------------------------------------------------------

  const Layout::Names& names_of(std::string_view text, std::uint32_t command) {
    const Layout::Names& names = layout_.names_of(text, command);
    step(names.ids.size() / 8 + 1);
    return names;
  }

  Mask file_data(NameId id) const noexcept { return id < files_.size() ? files_[id] : 0; }

  void add_file(NameId id, Mask mask) {
    if (id >= files_.size()) {
      files_.resize(std::max(layout_.name_count(), std::size_t{id} + 1), 0);
    }
    if (files_[id] == 0) {
      if (written_.size() >= kMaxFiles) {
        overflow_ = true;
        return;
      }
      written_.push_back(id);
    }
    add(files_[id], mask);
  }

  std::vector<NameId> in_name_order() const {
    std::vector<NameId> out = written_;
    std::sort(out.begin(), out.end(),
              [this](NameId a, NameId b) { return layout_.name(a) < layout_.name(b); });
    return out;
  }

  Mask variable(std::string_view name, std::uint32_t command) const {
    const auto found = variables_.find(is_parameter(name) ? "\x01" + layout_.scope_of(command)
                                                          : std::string(name));
    return found == variables_.end() ? 0 : found->second;
  }

  // What the commands of a substitution print, or the file it reads.
  Mask printed_in(std::uint32_t substitution, std::uint32_t command) {
    const Substitution& s = m_.substitutions[substitution];
    Mask out = s.file.has_value() ? stream(*s.file, command) : 0;
    step(s.commands.size());
    for (const std::uint32_t c : s.commands) {
      out |= is_last_stage(c) ? out_[c] : 0;
    }
    return out;
  }

  // False when the next stage of a pipeline reads what the command prints.
  bool is_last_stage(std::uint32_t command) const {
    return !feeds_a_pipe(m_, m_.commands[command]);
  }

  // The data that is part of the value of a word.
  Mask data(const Word& w, std::uint32_t command) {
    if (w.is_static) {
      return 0;
    }
    Mask out = 0;
    for (const std::uint32_t s : w.substitutions) {
      if (!m_.substitutions[s].process) {
        out |= printed_in(s, command);
      }
    }
    if (!variables_.empty()) {
      step(w.text.size() / 16 + 1);
      each_variable(w.text, [&](std::string_view name) { out |= variable(name, command); });
    }
    return out;
  }

  // The data at the start of a word: "$x ..." as code runs it.
  Mask leading_data(const Word& w, std::uint32_t command) {
    const std::size_t at = w.text.find_first_not_of(" \t\n\"'{(");
    if (w.is_static || at == std::string::npos) {
      return 0;
    }
    const std::string_view text = std::string_view(w.text).substr(at);
    Mask out = 0;
    if (text.starts_with("$(...)")) {
      for (const std::uint32_t s : w.substitutions) {
        out |= m_.substitutions[s].process ? 0 : printed_in(s, command);
      }
    } else if (text.starts_with("${")) {
      each_variable(text.substr(0, text.find('}')),
                    [&](std::string_view name) { out |= variable(name, command); });
    }
    return out;
  }

  // --- files ------------------------------------------------------------------------------------

  // The data in the file or stream that a word names.
  Mask stream(const Word& w, std::uint32_t command) {
    Mask out = 0;
    for (const std::uint32_t s : w.substitutions) {
      if (m_.substitutions[s].process) {
        out |= printed_in(s, command);
      }
    }
    return out | file(w.text, command);
  }

  Mask file(std::string_view text, std::uint32_t command) {
    if (text == "/dev/stdin" || text == "/dev/fd/0" || text == "/proc/self/fd/0") {
      return command < in_.size() ? in_[command] : 0;
    }
    if (text.starts_with("/dev/fd/") || text.starts_with("/proc/self/fd/")) {
      return descriptor(text.substr(text.rfind('/') + 1));
    }
    if ((written_.empty() && trees_.empty() && !ships_) || text.empty() || text[0] == '-') {
      return 0;
    }
    Mask out = 0;
    const Layout::Names& names = names_of(text, command);
    for (const NameId id : names.ids) {
      out |= file_data(id) | (ships_ ? shipped(layout_.name(id)) : 0);
    }
    for (const NameId pattern : names.patterns) {
      for (const NameId id : matching(pattern)) {
        out |= files_[id];
      }
    }
    for (const auto& [directory, mask] : trees_) {
      step(names.ids.size());
      for (const NameId id : names.ids) {
        const std::string& name = layout_.name(id);
        if (directory == "." ? name[0] != '/'
                             : name.size() > directory.size() && name.starts_with(directory) &&
                                   (directory.ends_with('/') || name[directory.size()] == '/')) {
          out |= mask;
        }
      }
    }
    return out;
  }

  // The files with data whose name matches a pattern.
  const std::vector<NameId>& matching(NameId pattern) {
    Matches& m = matches_[pattern];
    const std::string& text = layout_.name(pattern);
    const std::string_view fixed = std::string_view(text).substr(0, text.find_first_of("*?["));
    step(written_.size() - m.checked + 1);
    for (; m.checked < written_.size(); ++m.checked) {
      const std::string& name = layout_.name(written_[m.checked]);
      if (name.starts_with(fixed) && fnmatch(text.c_str(), name.c_str(), FNM_PATHNAME) == 0) {
        m.files.push_back(written_[m.checked]);
      }
    }
    return m.files;
  }

  // The data of a file of the package.
  Mask shipped(const std::string& name) {
    if (!ships_ || name.size() < 2 || name[0] != '/') {
      return 0;
    }
    const auto [entry, first] = shipped_.try_emplace(name, 0);
    if (first && ships_(name)) {
      const std::size_t bit = std::min(followed_.size(), kSources - 1);
      if (bit == followed_.size()) {
        followed_.emplace_back();
      }
      followed_[bit].sources.push_back(static_cast<std::uint32_t>(sources_.size()));
      sources_.emplace_back();
      bits_.push_back(Mask{1} << bit);
      shipped_names_.push_back(name);
      entry->second = Mask{1} << bit;
      changed_ = true;
    }
    return entry->second;
  }

  void store(std::string_view path, Mask mask, std::uint32_t command) {
    if (mask == 0) {
      return;
    }
    for (const NameId id : names_of(path, command).ids) {
      add_file(id, mask);
    }
  }

  void store_tree(std::string_view directory, Mask mask, std::uint32_t command) {
    if (mask == 0) {
      return;
    }
    for (const NameId id : names_of(directory, command).ids) {
      const std::string& name = layout_.name(id);
      if (trees_.size() >= kMaxTrees && trees_.count(name) == 0) {
        overflow_ = true;
      } else {
        add(trees_[name], mask);
      }
    }
  }

  Mask descriptor(std::string_view number) const {
    if (number.starts_with("${")) {
      return coprocess_;  // "${COPROC[0]}"
    }
    const auto found = descriptors_.find(std::string(number));
    return found == descriptors_.end() ? 0 : found->second;
  }

  // The files in a directory.
  Mask files_below(std::string_view directory, std::uint32_t command) {
    Mask out = file(directory, command);
    if (written_.empty()) {
      return out;
    }
    for (const NameId id : names_of(directory, command).ids) {
      const std::string prefix = joined(layout_.name(id), "");
      step(written_.size());
      for (const NameId below : written_) {
        out |= layout_.name(below).starts_with(prefix) ? files_[below] : 0;
      }
    }
    return out;
  }

  // --- redirections ------------------------------------------------------------------------------

  struct Input {
    Mask mask{0};
    bool redirected{false};
  };

  Input input_of(const std::vector<Redirect>& redirects, std::uint32_t command) {
    Input in;
    for (const Redirect& r : redirects) {
      if (r.fd.has_value() && *r.fd != 0) {
        continue;
      }
      switch (r.kind) {
        case RedirectKind::Read:
        case RedirectKind::ReadWrite:
          in.redirected = true;
          in.mask |= stream(r.target, command);
          break;
        case RedirectKind::Duplicate:
          if (r.input) {
            in.redirected = true;
            in.mask |= descriptor(r.target.text);
          }
          break;
        case RedirectKind::Heredoc:
          in.redirected = true;
          in.mask |= data(r.content, command);
          break;
        case RedirectKind::Herestring:
          in.redirected = true;
          in.mask |= data(r.target, command);
          break;
        case RedirectKind::Write:
        case RedirectKind::Append:
          break;
      }
    }
    return in;
  }

  // Data written to a redirection target: a file, >(command).
  void write_to(const Word& target, Mask mask, std::uint32_t command) {
    for (const std::uint32_t s : target.substitutions) {
      if (m_.substitutions[s].process) {
        add(substitution_in_[s], mask);
      }
    }
    store(target.text, mask, command);
  }

  void outputs(const std::vector<Redirect>& redirects, Mask mask, std::uint32_t command) {
    for (const Redirect& r : redirects) {
      if (r.fd.has_value() && *r.fd != 1) {
        continue;
      }
      if (r.kind == RedirectKind::Write || r.kind == RedirectKind::Append ||
          (r.kind == RedirectKind::ReadWrite && r.fd.has_value())) {
        write_to(r.target, mask, command);
      } else if (r.kind == RedirectKind::Duplicate && !r.input) {
        if (const auto found = opened_.find(r.target.text); found != opened_.end()) {
          for (const Word* w : found->second) {
            write_to(*w, mask, command);
          }
        }
      }
    }
  }

  // A descriptor that stays open: exec 3<file, { ...; } 3<file.
  void open_descriptor(const Redirect& r, Mask source, std::uint32_t command) {
    const std::string fd = std::to_string(
        r.fd.value_or(r.kind == RedirectKind::Write || r.kind == RedirectKind::Append ? 1 : 0));
    if (r.kind == RedirectKind::Read || r.kind == RedirectKind::ReadWrite) {
      add(descriptors_[fd],
          stream(r.target, command) | (mentions_dev_tcp(r.target.text) ? source : 0));
    } else if (r.kind == RedirectKind::Duplicate) {
      add(descriptors_[fd], descriptor(r.target.text));
    } else if (r.kind == RedirectKind::Heredoc) {
      add(descriptors_[fd],
          data(r.content, command) | (command < text_in_.size() ? text_in_[command] : 0));
      return;
    } else if (r.kind == RedirectKind::Herestring) {
      add(descriptors_[fd], data(r.target, command));
      return;
    }
    if (r.kind != RedirectKind::Read && r.kind != RedirectKind::Duplicate) {
      std::vector<const Word*>& targets = opened_[fd];
      if (targets.size() < kMaxAliases &&
          std::find(targets.begin(), targets.end(), &r.target) == targets.end()) {
        targets.push_back(&r.target);
        changed_ = true;
      }
    }
  }

  // --- one round -------------------------------------------------------------------------------

  void follow_all() {
    // What the stages in front of each stage of a pipeline print.
    before_.resize(m_.pipelines.size());
    for (std::size_t p = 0; p < m_.pipelines.size(); ++p) {
      const auto& stages = m_.pipelines[p].stages;
      before_[p].assign(stages.size() + 1, 0);
      for (std::size_t s = 0; s < stages.size(); ++s) {
        before_[p][s + 1] = before_[p][s];
        step(stages[s].size());
        for (const std::uint32_t c : stages[s]) {
          before_[p][s + 1] |= out_[c];
        }
      }
    }
    for (std::uint32_t c = 0; c < m_.commands.size() && !spent(); ++c) {
      follow(c);
    }
    for (std::uint32_t b = 0; b < m_.blocks.size() && !spent(); ++b) {
      follow_block(b);
    }
    for (const Assignment& a : m_.assignments) {
      step();
      Mask mask = data(a.value, kNone);
      for (const Word& w : a.elements) {
        mask |= data(w, kNone);
      }
      assign(a.name, mask);
    }
    for (const LoopVariable& l : m_.loops) {
      Mask mask = 0;
      for (const Word& w : l.words) {
        mask |= data(w, kNone);
      }
      assign(l.name, mask);
    }
  }

  void assign(const std::string& name, Mask mask) {
    if (mask != 0 && !name.empty()) {
      add(variables_[name], mask);
    }
  }

  // False when another stage of a pipeline in the block reads what the command
  // prints: "a | b > file" is a block too.
  bool leaves(const Block& block, std::uint32_t command) const {
    std::uint32_t stage = m_.commands[command].stage;
    for (std::uint32_t p = m_.commands[command].pipeline; p != kNone;) {
      const Pipeline& pipeline = m_.pipelines[p];
      if (pipeline.bounds.empty() || pipeline.bounds.front() < block.first ||
          pipeline.bounds.back() > block.last) {
        break;
      }
      if (std::size_t{stage} + 1 < pipeline.stages.size()) {
        return false;
      }
      stage = pipeline.parent_stage;
      p = pipeline.parent;
    }
    return true;
  }

  void follow_block(std::uint32_t b) {
    const Block& block = m_.blocks[b];
    const auto found = block_source_.find(b);
    const Mask source = found == block_source_.end() ? 0 : found->second;
    Input in = input_of(block.redirects, kNone);
    if (const auto text = block_text_.find(b); text != block_text_.end()) {
      in.mask |= text->second;
    }
    for (const Redirect& r : block.redirects) {
      if (mentions_dev_tcp(r.target.text) && (!r.fd.has_value() || *r.fd == 0)) {
        in.mask |= source;
      }
    }
    if (in.mask != 0) {
      step(block.last - block.first);
      for (std::uint32_t c = block.first; c < block.last; ++c) {
        add(block_in_[c], in.mask);
      }
    }
    const bool writes = std::any_of(block.redirects.begin(), block.redirects.end(),
                                    [](const Redirect& r) { return r.kind != RedirectKind::Read; });
    if (writes) {
      Mask out = 0;
      step(block.last - block.first);
      for (std::uint32_t c = block.first; c < block.last; ++c) {
        out |= out_[c] != 0 && leaves(block, c) ? out_[c] : 0;
      }
      outputs(block.redirects, out, kNone);
    }
    for (const Redirect& r : block.redirects) {
      if (r.fd.has_value() && *r.fd > 2) {
        open_descriptor(r, source, kNone);
      }
    }
  }

  // nc -z HOST PORT >/dev/null. A descriptor that is duplicated before, as in
  // "2>&1 >/dev/null", may still lead somewhere.
  static bool prints_nowhere(const Command& cmd) {
    bool nowhere = false;
    for (const Redirect& r : cmd.redirects) {
      if (r.kind == RedirectKind::Duplicate) {
        if (!nowhere) {
          return false;
        }
        nowhere = r.fd.value_or(1) != 1;
      } else if ((r.kind == RedirectKind::Write || r.kind == RedirectKind::Append) &&
                 r.fd.value_or(1) == 1) {
        nowhere = r.target.text == "/dev/null";
      }
    }
    return nowhere;
  }

  void follow(std::uint32_t c) {
    const Command& cmd = m_.commands[c];
    const Layout::Node& node = layout_.node(c);
    const Mask source = source_[c];
    step(cmd.args.size() + 1);

    Input in = input_of(cmd.redirects, c);
    if (!in.redirected) {
      for (Place at = layout_.place(c); at.pipeline != kNone; at = layout_.around(at.pipeline)) {
        step();
        in.mask |=
            before_[at.pipeline][std::min<std::size_t>(at.stage, before_[at.pipeline].size() - 1)];
      }
      in.mask |= block_in_[c] | descriptor("0");
      if (node.function != kNone) {
        in.mask |= functions_[node.function].in;
      }
      if (node.runner != kNone) {
        in.mask |= in_[node.runner];
      }
      if (cmd.in_substitution) {
        for (const std::uint32_t s : around(c)) {
          in.mask |= substitution_in_[s];
        }
      }
    }
    if (source != 0 && classify_network(cmd) == NetKind::DevTcp) {
      in.mask |= source;
    }
    add(in_[c], in.mask | text_in_[c]);

    const auto stored = source == 0 ? stored_.end() : stored_.find(c);
    Mask out = stored != stored_.end() && stored->second.output ? source : 0;
    // What it prints is no copy of the file: stored_data().
    const bool other_content = ships_ && is_decoder(cmd);
    if (!shell::in(kDescribe, cmd.base) && !other_content) {
      const bool printer = shell::in(kPrinters, cmd.base);
      out |= (printer ? 0 : in_[c]) | nested_out_[c];
      for (const Word& w : cmd.args) {
        out |= printer ? data(w, c) : operand_stream(w, c);
      }
    }
    if (node.calls != kNone) {
      out |= functions_[node.calls].out;
    }
    if (prints_nowhere(cmd)) {
      out = 0;
    }
    add(out_[c], out);

    // Where the output goes.
    const bool last = is_last_stage(c);
    if (node.function != kNone && node.prints && last) {
      add(functions_[node.function].out, out_[c]);
    }
    if (std::find(cmd.wrappers.begin(), cmd.wrappers.end(), "coproc") != cmd.wrappers.end()) {
      add(coprocess_, out_[c]);
    }
    if (node.runner != kNone && !cmd.in_substitution && last) {
      add(nested_out_[node.runner], out_[c]);
    }
    outputs(cmd.redirects, out_[c], c);
    for (const Word& w : cmd.args) {
      for (const std::uint32_t s : w.substitutions) {
        if (m_.substitutions[s].process) {  // tee >(sh)
          add(substitution_in_[s], in_[c] | out_[c] | source);
        }
      }
    }
    if (stored != stored_.end()) {
      for (const std::string& path : stored->second.files) {
        store(path, source, c);
      }
      for (const std::string& path : stored->second.directories) {
        store_tree(path, source, c);
      }
    }
    if (!other_content) {
      effects(cmd, c);
    }
  }

  // Substitutions whose code contains the command.
  const std::vector<std::uint32_t>& around(std::uint32_t c) {
    if (around_.empty()) {
      around_.resize(m_.commands.size());
      for (std::uint32_t s = 0; s < m_.substitutions.size(); ++s) {
        if (!m_.substitutions[s].process) {
          continue;
        }
        step(m_.substitutions[s].commands.size());
        for (const std::uint32_t inside : m_.substitutions[s].commands) {
          around_[inside].push_back(s);
        }
      }
    }
    return around_[c];
  }

  // Data in the file an argument names: x, --file=x, if=x.
  Mask operand_stream(const Word& w, std::uint32_t c) {
    Mask out = stream(w, c);
    if (const std::size_t eq = w.text.find('=');
        eq != std::string::npos && (w.text[0] == '-' || w.text.starts_with("if="))) {
      out |= file(std::string_view(w.text).substr(eq + 1), c);
    }
    return out;
  }

  std::vector<const Word*> operands_of(const Command& cmd, std::string_view with_value) const {
    std::vector<const Word*> out;
    for (std::size_t i = 0; i < cmd.args.size(); ++i) {
      const std::string& a = cmd.args[i].text;
      if (a.size() > 1 && a[0] == '-') {
        if (a[1] != '-' && with_value.find(a.back()) != std::string_view::npos) {
          ++i;
        }
        continue;
      }
      out.push_back(&cmd.args[i]);
    }
    return out;
  }

  // The value of an option: -C dir, -Cdir, --directory dir, --directory=dir.
  static std::optional<std::string> option(const Command& cmd, std::string_view flag,
                                           std::string_view name = {}) {
    for (std::size_t i = 0; i < cmd.args.size(); ++i) {
      const std::string& a = cmd.args[i].text;
      if ((a == flag || (!name.empty() && a == name)) && i + 1 < cmd.args.size()) {
        return cmd.args[i + 1].text;
      }
      if (!name.empty() && a.size() > name.size() && a.starts_with(name) && a[name.size()] == '=') {
        return a.substr(name.size() + 1);
      }
      if (flag.size() == 2 && a.size() > 2 && a.starts_with(flag)) {
        return a.substr(2);
      }
    }
    return std::nullopt;
  }

  // Variables, files and descriptors a command writes.
  void effects(const Command& cmd, std::uint32_t c) {
    const std::string& b = cmd.base;
    const Layout::Node& node = layout_.node(c);
    const Mask source = source_[c];
    if (node.calls != kNone || (b == "set" && !cmd.args.empty())) {
      Mask mask = 0;
      for (const Word& w : cmd.args) {
        mask |= data(w, c);
      }
      if (node.calls != kNone) {
        add(functions_[node.calls].in, in_[c]);
      }
      assign("\x01" + (node.calls != kNone ? cmd.base : node.scope), mask);
    }
    if (cmd.origin != kNone && node.scope.starts_with('#') && node.runner != kNone) {
      Mask mask = 0;  // sh -c '... "$1" ...' name ARGUMENTS
      for (const Word& w : m_.commands[node.runner].args) {
        mask |= data(w, node.runner);
      }
      assign("\x01" + node.scope, mask);
    }
    if (b == "read" || b == "mapfile" || b == "readarray") {
      Mask mask = in_[c];
      if (const auto fd = option(cmd, "-u"); fd.has_value()) {
        mask |= descriptor(*fd);
      }
      bool named = false;
      for (const Word* w : operands_of(cmd, b == "read" ? "dinNptu" : "dnOsuCc")) {
        assign(w->text, mask);
        named = true;
      }
      if (const auto array = option(cmd, "-a"); array.has_value()) {
        assign(*array, mask);
        named = true;
      }
      if (!named) {
        assign(b == "read" ? "REPLY" : "MAPFILE", mask);
      }
    } else if (b == "printf") {
      if (const auto name = option(cmd, "-v"); name.has_value()) {
        assign(*name, out_[c]);
      }
    } else if (b == "exec") {
      for (const Redirect& r : cmd.redirects) {
        open_descriptor(r, source, c);
      }
    } else if (std::any_of(cmd.redirects.begin(), cmd.redirects.end(), [](const Redirect& r) {
                 return r.kind == RedirectKind::Heredoc && r.fd.value_or(0) > 2;
               })) {
      for (const Redirect& r : cmd.redirects) {  // cat <&3 3<<EOF
        if (r.fd.value_or(0) > 2) {
          open_descriptor(r, source, c);
        }
      }
    }
    if (b == "tee") {
      for (const Word* w : operands_of(cmd, "")) {
        write_to(*w, in_[c], c);
      }
    } else if (b == "cp" || b == "mv" || b == "ln" || b == "install" || b == "rsync" ||
               b == "ucf") {
      copy(cmd, c);
    } else if (b == "dpkg-divert" && has_operand(cmd, {"--rename"})) {
      if (const auto target = option(cmd, "--divert", "--divert"); target.has_value()) {
        for (const Word* w : operands_of(cmd, "")) {
          store(*target, stream(*w, c), c);
        }
      }
    } else if (b == "update-alternatives") {
      // --install LINK NAME PATH PRIORITY [--slave LINK NAME PATH]...
      for (std::size_t i = 0; i + 3 < cmd.args.size(); ++i) {
        if (cmd.args[i].text == "--install" || cmd.args[i].text == "--slave") {
          store(cmd.args[i + 1].text, stream(cmd.args[i + 3], c), c);
        }
      }
    } else if (b == "systemctl" && has_operand(cmd, {"link", "enable", "reenable"})) {
      for (const Word* w : operands_of(cmd, "")) {
        if (w->text.find('/') != std::string::npos) {  // a unit file from elsewhere
          store(joined("/etc/systemd/system", basename_of(w->text)), stream(*w, c), c);
        }
      }
    } else if (b == "dd") {
      for (const Word& w : cmd.args) {
        if (w.text.starts_with("of=")) {
          store(std::string_view(w.text).substr(3), out_[c], c);
        }
      }
    } else if (b == "tar" || b == "bsdtar" || b == "unzip" || b == "7z" || b == "7za" ||
               b == "cpio" || b == "ar" || b == "dpkg-deb" || b == "unsquashfs" || b == "bsdcpio") {
      extract(cmd, c);
    } else if (b == "gunzip" || b == "gzip" || b == "bunzip2" || b == "bzip2" || b == "unxz" ||
               b == "xz" || b == "unzstd" || b == "zstd" || b == "unlzma") {
      for (const Word* w : operands_of(cmd, "")) {
        const std::size_t dot = w->text.rfind('.');
        if (dot != std::string::npos && dot > 0) {
          store(std::string_view(w->text).substr(0, dot), stream(*w, c), c);
        }
      }
    } else if (source == 0 && out_[c] != 0 &&
               (!options_.known_outputs_only || shell::in(kOutputOption, b))) {
      // gpg -o x -d y, openssl enc -d -in y -out x, sort -o x
      for (const auto& [flag, name] :
           {std::pair<std::string_view, std::string_view>{"-o", "--output"}, {"-out", "--out"}}) {
        if (const auto path = option(cmd, flag, name); path.has_value()) {
          store(*path, out_[c], c);
        }
      }
    }
  }

  void copy(const Command& cmd, std::uint32_t c) {
    std::vector<const Word*> operands = operands_of(cmd, cmd.base == "install" ? "mogtS" : "tS");
    std::optional<std::string> target = option(cmd, "-t", "--target-directory");
    if (!target.has_value()) {
      if (operands.size() < 2) {
        return;
      }
      target = operands.back()->text;
      operands.pop_back();
    }
    if (const std::size_t slash = target->rfind('/', target->find("$("));
        target->find("$(") != std::string::npos && slash != std::string::npos && slash != 0) {
      target->resize(slash);  // ln -s "$f" "/usr/bin/$(basename "$f")": most likely that name
    }
    for (const Word* w : operands) {
      const Mask mask = stream(*w, c);
      if (mask != 0) {
        store(*target, mask, c);
        store(joined(*target, basename_of(w->text)), mask, c);
        store_tree(*target, 0, c);
      }
    }
  }

  void extract(const Command& cmd, std::uint32_t c) {
    if (ships_) {
      return;  // stored_data()
    }
    Mask mask = in_[c] | source_[c];
    for (const Word& w : cmd.args) {
      mask |= operand_stream(w, c);
    }
    if (mask == 0) {
      return;
    }
    const std::string& b = cmd.base;
    std::optional<std::string> target = b == "unzip" || b == "unsquashfs" ? option(cmd, "-d")
                                        : b == "7z" || b == "7za"         ? option(cmd, "-o")
                                        : b == "cpio" || b == "bsdcpio"
                                            ? option(cmd, "-D", "--directory")
                                            : option(cmd, "-C", "--directory");
    if (b == "dpkg-deb" && cmd.args.size() > 2) {
      target = cmd.args.back().text;
    }
    store_tree(target.value_or("."), mask, c);
  }

  // --- execution -------------------------------------------------------------------------------

  void report(DataFlows& out, Mask mask, std::uint32_t command, bool shell,
              const std::string& file = {}, Use use = Use::Runs) {
    for (std::size_t bit = 0; bit < followed_.size() && (mask >> bit) != 0; ++bit) {
      Followed& f = followed_[bit];
      if ((mask & (Mask{1} << bit)) == 0 || f.settled) {
        continue;
      }
      step(f.sources.size());
      bool all = true;
      for (const std::uint32_t s : f.sources) {
        // A command does not run what it brings itself, unless it is a file
        // in its own here-document: . /dev/fd/3 3<<EOF
        if (command != kNone && command == sources_[s].command &&
            sources_[s].text != ScriptText::Input) {
          all = false;
          continue;
        }
        if (s >= out.executed.size()) {
          out.executed.resize(sources_.size());
        }
        std::optional<Execution>& e = out.executed[s];
        if (!e.has_value() || use < e->use || (use == e->use && shell && !e->shell)) {
          e = Execution{use, command, shell, file};
        }
      }
      f.settled = all && use == Use::Runs && shell;
    }
  }

  // "${@}", "${1}": see shell_kept.hpp.
  static bool runs_an_argument(std::string_view name) noexcept {
    return name.starts_with("${") && name.find('}') == name.size() - 1 &&
           is_parameter(name.substr(2, name.find_first_of(":}") - 2));
  }

  void collect(std::uint32_t c, DataFlows& out) {
    const Command& cmd = m_.commands[c];
    const std::string& b = cmd.base;
    step(cmd.args.size() + 1);
    if (const auto shell = executes_input(cmd); shell.has_value()) {
      report(out, in_[c], c, *shell);
    }
    if (is_job_scheduler(b)) {
      report(out, in_[c], c, true);
      if (const auto job = option(cmd, "-f"); job.has_value()) {
        report(out, file(*job, c), c, true, *job);
      }
    }
    // The program itself.
    const std::string& name = cmd.name.text;
    if (layout_.node(c).calls == kNone && !name.empty()) {
      // "$x": words of the text, which the shell does not read as code.
      if (!only_text_) {
        report(out, leading_data(cmd.name, c), c, true);
      }
      if (runs_an_argument(name)) {
        // "$@": the model has the commands that the arguments make.
      } else if (!cmd.name.is_static || name.find('/') != std::string::npos) {
        report(out, stream(cmd.name, c), c, true, name);
      } else {
        for (const std::string_view directory : kProgramDirs) {
          const std::string path = std::string(directory) + name;
          if (const auto id = layout_.known_id(path); id.has_value()) {
            report(out, file_data(*id), c, true, path);
          }
        }
      }
    }
    // Code and scripts among the arguments.
    const Word* code = shell_command_string(cmd);
    if (code == nullptr) {
      code = interpreter_code(cmd);
    }
    const bool shell = !is_interpreter(b);
    for (std::size_t i = 0; i < cmd.args.size(); ++i) {
      const Word& w = cmd.args[i];
      if (!executes_word(cmd, i)) {
        continue;
      }
      const bool su = (b == "su" || b == "runuser") && i > 0 &&
                      (cmd.args[i - 1].text == "-c" || cmd.args[i - 1].text == "--command");
      if (&w == code || su || (b == "eval" && i == 0)) {
        // Text of the script in x: the model reads what it knows of the code in
        // eval "$x", and the rest is computed code.
        if (only_text_) {
          content_as_code(w, c, shell, out);
        } else {
          report(out, leading_data(w, c), c, shell);
        }
      } else if (b != "eval") {
        report(out, stream(w, c), c, shell, w.text);
      }
    }
    if (runs_given_files(cmd) || b == "crontab") {
      for (const Word& w : cmd.args) {
        report(out, stream(w, c), c, true, w.text);
      }
      if (b == "crontab" && (cmd.args.empty() || cmd.args.back().text == "-")) {
        report(out, in_[c], c, true);
      }
    }
    if (b == "run-parts" && !cmd.args.empty()) {
      const std::string& directory = cmd.args.back().text;
      report(out, files_below(directory, c), c, true, directory);
    }
    for (std::size_t i = 0; i < cmd.args.size(); ++i) {
      const std::string_view a = cmd.args[i].text;
      const std::size_t equals = a.find('=');
      if (equals != std::string_view::npos && shell::in(kLoadedFiles, a.substr(0, equals))) {
        const std::string_view loaded = a.substr(equals + 1);  // env LD_PRELOAD=x program
        report(out, file(loaded, c), c, true, std::string(loaded));
      }
      if (i + 1 < cmd.args.size() && (a == "--rcfile" || a == "--init-file") && is_shell(b)) {
        report(out, stream(cmd.args[i + 1], c), c, true, cmd.args[i + 1].text);
      }
    }
    if (options_.system_runs && makes_executable(cmd)) {
      std::vector<const Word*> files = operands_of(cmd, b == "install" ? "mogtS" : "");
      if (b == "chmod" && !files.empty()) {
        files.erase(files.begin());  // the mode
      }
      for (const Word* w : files) {
        report(out, stream(*w, c), c, true, w->text, Use::MakesExecutable);
      }
    }
  }

  // eval "$(cat FILE)", sh -c "$(<FILE)": the code is the content of a file.
  void content_as_code(const Word& w, std::uint32_t c, bool shell, DataFlows& out) {
    for (const std::uint32_t s : w.substitutions) {
      const Substitution& code = m_.substitutions[s];
      if (code.file.has_value()) {
        report(out, stream(*code.file, c), c, shell, code.file->text);
      }
      for (const std::uint32_t i : code.commands) {
        const Command& cat = m_.commands[i];
        for (const Word& file : cat.base == "cat" ? cat.args : std::vector<Word>{}) {
          report(out, stream(file, i), c, shell, file.text);
        }
      }
    }
  }

  void stored_for_the_system(DataFlows& out) {
    for (const NameId id : in_name_order()) {
      const std::string& path = layout_.name(id);
      if (path.starts_with('/') && options_.system_runs(path)) {
        report(out, files_[id], kNone, true, path, Use::SystemRuns);
      }
    }
  }

  // Variables with the name of a file that programs or shells load.
  static constexpr std::array<std::string_view, 4> kLoadedFiles = {"LD_PRELOAD", "LD_AUDIT",
                                                                   "BASH_ENV", "ENV"};
  static constexpr std::array<std::string_view, 7> kOutputOption = {
      "gpg", "gpg2", "openssl", "sort", "uudecode", "zstd", "iconv"};
  static constexpr std::size_t kMaxTrees = 256;
  static constexpr std::size_t kMaxAliases = 16;
  static constexpr std::size_t kMaxFiles = 65'536;
  static constexpr std::size_t kMaxCopies = 256;  // of the data of one source

  const ScriptModel& m_;
  Layout& layout_;
  std::vector<DataSource> sources_;
  const FlowOptions& options_;
  const Ships ships_;
  std::unordered_map<std::string, Mask> shipped_;  // names asked for
  std::vector<std::string> shipped_names_;
  bool only_text_{false};           // every source is text of the script
  std::vector<Mask> bits_;          // of each source
  std::vector<Followed> followed_;  // per bit
  std::size_t steps_{0};
  bool changed_{false};
  bool overflow_{false};      // more files than are kept
  std::vector<Mask> source_;  // the bits of the sources each command is
  std::unordered_map<std::uint32_t, Destinations> stored_;  // where a source puts its data
  std::vector<Mask> in_;                                    // standard input of each command
  std::vector<Mask> out_;                                   // standard output
  std::vector<Mask> block_in_;         // from the redirections of the blocks around it
  std::vector<Mask> nested_out_;       // what the code it runs prints
  std::vector<Mask> text_in_;          // here-documents that are sources
  std::vector<Mask> substitution_in_;  // >(command)
  std::vector<std::vector<Mask>> before_;
  std::vector<std::vector<std::uint32_t>> around_;
  std::vector<Function> functions_;
  std::map<std::uint32_t, Mask> block_source_;
  std::map<std::uint32_t, Mask> block_text_;         // here-documents that are sources
  std::unordered_map<std::string, Mask> variables_;  // "\x01" + function: its arguments
  std::vector<Mask> files_;                          // by NameId
  std::vector<NameId> written_;                      // those with data
  std::unordered_map<NameId, Matches> matches_;      // of patterns
  std::map<std::string, Mask> trees_;                // directories
  std::map<std::string, Mask> descriptors_;
  std::map<std::string, std::vector<const Word*>> opened_;  // descriptors open for writing
  Mask coprocess_{0};                                       // what coprocesses print
};

// The sources that may matter, by index. One pass over the script tells
// kSources groups apart. With more, bundles of them are followed first, and
// those are kept for which `matters`, given the sources of a pass, says yes.
std::vector<std::uint32_t> worth_following(
    std::span<const DataSource> sources,
    const std::function<std::vector<bool>(std::span<const DataSource>)>& matters) {
  std::vector<std::uint32_t> left(sources.size());
  std::iota(left.begin(), left.end(), 0U);
  for (int round = 0; round < 3; ++round) {
    std::unordered_map<std::uint32_t, std::size_t> numbers;
    std::vector<std::size_t> number;
    number.reserve(left.size());
    std::size_t groups = 0;
    for (const std::uint32_t i : left) {
      const std::uint32_t group = sources[i].group;
      const auto known = group == kNone ? numbers.end() : numbers.find(group);
      if (known != numbers.end()) {
        number.push_back(known->second);
        continue;
      }
      if (group != kNone) {
        numbers.emplace(group, groups);
      }
      number.push_back(groups++);
    }
    if (groups <= Tracker::kSources) {
      break;
    }
    std::vector<DataSource> bundles;
    bundles.reserve(left.size());
    for (std::size_t k = 0; k < left.size(); ++k) {
      bundles.push_back(sources[left[k]]);
      bundles.back().group = static_cast<std::uint32_t>(number[k] * Tracker::kSources / groups);
    }
    const std::vector<bool> yes = matters(bundles);
    std::vector<std::uint32_t> kept;
    for (std::size_t k = 0; k < left.size(); ++k) {
      if (yes[k]) {
        kept.push_back(left[k]);
      }
    }
    if (kept.size() == left.size()) {
      break;
    }
    left = std::move(kept);
  }
  return left;
}

std::vector<DataSource> chosen(std::span<const DataSource> sources,
                               const std::vector<std::uint32_t>& indexes) {
  std::vector<DataSource> out;
  out.reserve(indexes.size());
  for (const std::uint32_t i : indexes) {
    out.push_back(sources[i]);
  }
  return out;
}

// Sources that one Tracker follows; the last part takes all that are left.
std::vector<std::span<const DataSource>> parts_of(std::span<const DataSource> sources) {
  static constexpr std::size_t kMaxParts = 16;
  std::vector<std::span<const DataSource>> out;
  while (!sources.empty()) {
    std::size_t count = 0;
    std::set<std::uint32_t> groups;
    for (std::size_t bits = 0; count < sources.size(); ++count) {
      const std::uint32_t group = sources[count].group;
      if ((group == kNone || groups.insert(group).second) && ++bits > Tracker::kSources &&
          out.size() + 1 < kMaxParts) {
        break;
      }
    }
    out.push_back(sources.first(count));
    sources = sources.subspan(count);
  }
  return out;
}

DataFlows follow(const ScriptModel& model, Layout& layout, std::span<const DataSource> sources,
                 const FlowOptions& options) {
  DataFlows out;
  out.executed.resize(sources.size());
  FlowOptions rest = options;
  const auto run = [&](std::span<const DataSource> some) {
    Tracker tracker(model, layout, some, rest);
    DataFlows found = tracker.run();
    out.complete = out.complete && found.complete;
    rest.max_steps -= std::min(rest.max_steps, tracker.steps());
    return found;
  };
  const std::vector<std::uint32_t> left =
      worth_following(sources, [&](std::span<const DataSource> some) {
        const DataFlows found = run(some);
        std::vector<bool> yes(some.size());
        for (std::size_t s = 0; s < some.size(); ++s) {
          yes[s] = found.executed[s].has_value() || !found.complete;
        }
        return yes;
      });
  const std::vector<DataSource> exact = chosen(sources, left);
  auto index = left.begin();
  for (const std::span<const DataSource> part : parts_of(exact)) {
    DataFlows found = run(part);
    for (std::size_t s = 0; s < part.size(); ++s) {
      out.executed[*index++] = std::move(found.executed[s]);
    }
  }
  return out;
}

// --- code that the script writes ----------------------------------------------------------------

struct Text {
  DataSource source;
  std::string text;
  bool partial{false};     // with placeholders
  std::string changed_by;  // a program that may print other text: sed 's/x//' <<EOF
};

// cat, tee and dd pass on what they read; other programs may change it.
std::string changed_by(const Command& c) {
  static constexpr std::array<std::string_view, 5> kPassOn = {"cat", "tee", "dd", "sponge", "pv"};
  return in(kPassOn, c.base) || in(kDescribe, c.base) || executes_input(c).has_value() ||
                 is_job_scheduler(c.base) || c.base == "read"
             ? std::string{}
             : c.base;
}

// The text of the last here-document or here-string.
std::optional<Text> input_text(const std::vector<Redirect>& redirects) {
  std::optional<Text> out;
  for (const Redirect& r : redirects) {
    if (r.kind == RedirectKind::Heredoc || r.kind == RedirectKind::Herestring) {
      const Word& w = r.kind == RedirectKind::Heredoc ? r.content : r.target;
      out = Text{{}, w.text + (r.kind == RedirectKind::Herestring ? "\n" : ""), !w.is_static, ""};
    }
  }
  return out;
}

// Where the output of each command goes: commands with the same number print
// to the same place. kNone: only to the terminal, as echo at the top level.
std::vector<std::uint32_t> output_places(const ScriptModel& m) {
  const std::size_t n = m.commands.size();
  std::vector<std::uint32_t> function(n, kNone);
  std::vector<std::uint32_t> block(n, kNone);
  const auto target_of = [](const std::vector<Redirect>& redirects) -> const Redirect* {
    const auto found = std::find_if(redirects.begin(), redirects.end(), [](const Redirect& r) {
      return r.kind != RedirectKind::Read && r.kind != RedirectKind::Heredoc &&
             r.kind != RedirectKind::Herestring && r.target.text != "/dev/null" &&
             r.target.text != "2";
    });
    return found == redirects.end() ? nullptr : &*found;
  };
  // Inner functions come after the ones around them, inner blocks before.
  for (std::uint32_t f = 0; f < m.bodies.size(); ++f) {
    for (std::size_t i = m.bodies[f].first; i < m.bodies[f].last && i < n; ++i) {
      function[i] = f;
    }
  }
  for (std::uint32_t b = 0; b < m.blocks.size(); ++b) {
    if (target_of(m.blocks[b].redirects) != nullptr) {
      for (std::size_t i = m.blocks[b].first; i < m.blocks[b].last && i < n; ++i) {
        block[i] = std::min(block[i], b);
      }
    }
  }
  std::vector<std::uint32_t> out(n, kNone);
  std::unordered_map<std::string, std::uint32_t> places;
  for (std::size_t i = 0; i < n; ++i) {
    const Command& c = m.commands[i];
    std::string key;
    if (const Redirect* r = target_of(c.redirects); r != nullptr) {
      key = ">" + r->target.text;
      if (!r->target.is_static && function[i] != kNone) {
        key += '\x1f' + std::to_string(function[i]);  // "$1" of this function
      }
    } else if (c.pipeline != kNone) {
      key = "|" + std::to_string(c.pipeline) + "." + std::to_string(c.stage);
    } else if (block[i] != kNone) {
      key = "{" + std::to_string(block[i]);
    } else if (c.in_substitution) {
      key = "$" + std::to_string(c.substitution_owner);
    } else if (c.origin != kNone) {
      key = "@" + std::to_string(c.origin);
    } else if (function[i] != kNone) {
      key = "f" + std::to_string(function[i]);
    } else if (c.base != "printf" || !has_operand(c, {"-v"})) {
      continue;
    } else {
      key = "v" + std::to_string(i);
    }
    out[i] =
        places.emplace(std::move(key), static_cast<std::uint32_t>(places.size())).first->second;
  }
  return out;
}

// Of "echo x | tr a b | tee f", the text that tr prints. The commands up to it
// are marked in `covered`.
void pipeline_texts(const ScriptModel& m, const ModelLimits& limits,
                    const std::set<std::string, std::less<>>& functions, std::vector<bool>& covered,
                    std::vector<Text>& out) {
  for (const Pipeline& p : m.pipelines) {
    std::optional<std::string> data;
    std::uint32_t last = kNone;
    for (const std::vector<std::uint32_t>& stage : p.stages) {
      if (stage.size() != 1 || functions.count(m.commands[stage.front()].base) != 0) {
        break;
      }
      const Command& c = m.commands[stage.front()];
      std::optional<std::string> printed =
          static_stdout(c, last == kNone ? c.stdin_text : data, limits.max_static_output);
      if (!printed.has_value()) {
        break;
      }
      data = std::move(printed);
      last = stage.front();
      covered[last] = true;
    }
    if (last != kNone) {
      const std::size_t next = std::size_t{m.commands[last].stage} + 1;
      const bool alone = next < p.stages.size() && p.stages[next].size() == 1;
      out.push_back(Text{DataSource{last, kNone, ScriptText::Printed}, std::move(*data), false,
                         alone ? changed_by(m.commands[p.stages[next].front()]) : ""});
    }
  }
}

// Text in the script that a command or compound command prints or reads.
std::vector<Text> texts_of(const ScriptModel& m, const ModelLimits& limits) {
  std::vector<Text> out;
  const std::set<std::string, std::less<>> functions(m.functions.begin(), m.functions.end());
  const std::vector<std::uint32_t> places = output_places(m);
  std::vector<bool> covered(m.commands.size(), false);
  pipeline_texts(m, limits, functions, covered, out);
  for (std::uint32_t i = 0; i < m.commands.size(); ++i) {
    const Command& c = m.commands[i];
    const bool printer = c.base == "echo" || c.base == "printf";
    if (covered[i] || c.base.empty() || (places[i] == kNone && (printer || c.base == "cat"))) {
      continue;
    }
    // A shell or interpreter that reads it: nested or inline code already.
    if (std::optional<Text> text = input_text(c.redirects);
        text.has_value() && !shell_reads_stdin(c) && !interpreter_reads_stdin(c) &&
        !is_job_scheduler(c.base)) {
      if (text->text.empty()) {
        text->text = c.stdin_text.value_or("");
      }
      text->source = DataSource{i, kNone, ScriptText::Input, places[i]};
      text->changed_by = changed_by(c);
      out.push_back(std::move(*text));
    }
    if (!printer || functions.count(c.base) != 0) {
      continue;
    }
    std::optional<std::string> printed = static_stdout(c, std::nullopt, limits.max_static_output);
    const bool partial = !printed.has_value();
    if (partial) {
      Command guess = c;  // "curl $URL | sh": the text with placeholders
      for (Word& w : guess.args) {
        w.is_static = true;
      }
      printed = static_stdout(guess, std::nullopt, limits.max_static_output);
    }
    if (printed.has_value()) {
      out.push_back(Text{DataSource{i, kNone, ScriptText::Printed, places[i]}, std::move(*printed),
                         partial, ""});
    }
  }
  for (std::uint32_t b = 0; b < m.blocks.size(); ++b) {
    if (std::optional<Text> text = input_text(m.blocks[b].redirects); text.has_value()) {
      text->source = DataSource{kNone, b, ScriptText::Input};
      out.push_back(std::move(*text));
    }
  }
  std::stable_sort(out.begin(), out.end(), [](const Text& a, const Text& b) {
    return a.source.command < b.source.command;
  });
  return out;
}

// "#!/usr/bin/python3" of a file that is run by its name.
bool names_another_interpreter(std::string_view text) {
  if (!text.starts_with("#!")) {
    return false;
  }
  std::string_view line = text.substr(2, text.find('\n') - 2);
  for (int word = 0; word < 3; ++word) {
    line.remove_prefix(std::min(line.find_first_not_of(" \t"), line.size()));
    const std::string_view name = basename_of(line.substr(0, line.find_first_of(" \t")));
    if (name != "env" && !name.starts_with('-')) {
      return is_interpreter(name) || name == "awk" || name == "gawk" || name == "mawk";
    }
    line.remove_prefix(std::min(line.find_first_of(" \t"), line.size()));
  }
  return false;
}

// What earlier models of the same script have shown.
struct Written {
  std::vector<WrittenCode> code;
  std::vector<WrittenCode> programs;
  std::vector<OpaqueCode> opaque;
  std::set<std::pair<std::uint32_t, std::uint32_t>> used;  // sources: command, block
};

enum class Search : std::uint8_t { Nothing, Found, TooComplex };

// Adds the texts that the script runs and that `written` does not have yet.
Search find_written_code(const ScriptModel& m, const ModelLimits& limits, Written& written) {
  Layout layout(m);
  std::vector<Text> texts = texts_of(m, limits);
  std::erase_if(texts, [&](const Text& t) {
    return written.used.count({t.source.command, t.source.block}) != 0;
  });
  if (texts.empty()) {
    return Search::Nothing;
  }
  std::vector<DataSource> sources;
  sources.reserve(texts.size());
  for (const Text& t : texts) {
    sources.push_back(t.source);
  }
  const DataFlows flows = follow(m, layout, sources, {});
  // The parts of a file make up one text, in the order of the script.
  std::map<std::pair<std::uint32_t, std::string>, WrittenCode> files;
  for (std::size_t s = 0; s < texts.size(); ++s) {
    const std::optional<Execution>& e = flows.executed[s];
    if (!e.has_value() || (e->command != kNone && m.commands[e->command].base == "crontab")) {
      continue;  // a crontab is no shell code
    }
    written.used.emplace(sources[s].command, sources[s].block);
    // LD_PRELOAD, BASH_ENV: no command of the script runs the file.
    const std::uint32_t runner = e->command != kNone           ? e->command
                                 : sources[s].command != kNone ? sources[s].command
                                                               : m.blocks[sources[s].block].first;
    std::optional<std::string> text =
        texts[s].partial ? with_unknown_values(std::move(texts[s].text)) : std::move(texts[s].text);
    if (!text.has_value()) {
      continue;
    }
    const Command& by = m.commands[runner];
    const bool computed = e->file.empty() && !executes_input(by).has_value();  // eval "$x"
    if (e->shell && !texts[s].changed_by.empty() && !computed) {
      written.opaque.push_back(
          OpaqueCode{e->file.empty() ? by.base : std::string(kWrittenFile) + e->file,
                     by.origin == kNone ? by.offset : m.origins[by.origin].offset,
                     texts[s].changed_by + std::string(kChangedText), false, runner});
    }
    WrittenCode& file = files[{runner, (e->shell ? "s" : "p") + e->file}];
    file.command = runner;
    file.file = e->file;
    file.text += *text;
    file.partial = file.partial || texts[s].partial;
  }
  for (auto& [key, file] : files) {
    const bool shell = key.second.starts_with('s') && !names_another_interpreter(file.text);
    (shell ? written.code : written.programs).push_back(std::move(file));
  }
  return !files.empty() ? Search::Found : flows.complete ? Search::Nothing : Search::TooComplex;
}

// The files into which a script writes text of its own. build_complete_model()
// has followed the same texts, and reported it when that was too complex.
class TextsInFiles {
 public:
  TextsInFiles(const ScriptModel& m, const ModelLimits& limits)
      : m_(m), limits_(limits), layout_(m), texts_(texts_of(m, limits)) {
    sources_.reserve(texts_.size());
    for (const Text& t : texts_) {
      sources_.push_back(t.source);
    }
  }

  StoredTexts collect(const std::function<Interest(std::string_view path)>& wanted) {
    std::vector<DataSource> programs;
    for (std::size_t i = 0; i < texts_.size(); ++i) {
      if (texts_[i].text.starts_with("#!")) {
        programs.push_back(sources_[i]);
      }
    }
    const std::vector<std::string> found = files_of(programs);
    const std::set<std::string, std::less<>> with_programs(found.begin(), found.end());
    StoredTexts out;
    std::set<std::string, std::less<>> chosen_files;
    for (std::string& path : files_of(sources_)) {
      const bool program = with_programs.find(path) != with_programs.end();
      const Interest interest = wanted(path);
      if (interest == Interest::All || (interest == Interest::Programs && program)) {
        chosen_files.insert(std::move(path));
      } else {
        out.others.push_back(StoredTexts::Other{std::move(path), program});
      }
    }
    if (!chosen_files.empty()) {
      out.files = read(chosen_files);
    }
    return out;
  }

 private:
  // The files that get data of any source, in one pass.
  std::vector<std::string> files_of(std::span<const DataSource> sources) {
    if (sources.empty()) {
      return {};
    }
    std::vector<DataSource> together(sources.begin(), sources.end());
    for (DataSource& s : together) {
      s.group = 0;
    }
    Tracker tracker(m_, layout_, together, options_);
    static_cast<void>(tracker.run());
    return tracker.files_with_any_data();
  }

  std::vector<std::vector<std::string>> stored_by(std::span<const DataSource> sources,
                                                  const std::set<std::string, std::less<>>& files) {
    Tracker tracker(m_, layout_, sources, options_);
    static_cast<void>(tracker.run());
    bool complete = true;
    return tracker.files_with_data(
        [&](std::string_view path) { return files.find(path) != files.end(); }, complete);
  }

  // The text of each of the files.
  std::vector<WrittenCode> read(const std::set<std::string, std::less<>>& chosen_files) {
    const std::vector<std::uint32_t> left =
        worth_following(sources_, [&](std::span<const DataSource> some) {
          const auto stored = stored_by(some, chosen_files);
          std::vector<bool> yes(some.size());
          for (std::size_t k = 0; k < some.size(); ++k) {
            yes[k] = !stored[k].empty();
          }
          return yes;
        });
    std::map<std::string, WrittenCode> files;
    const std::vector<DataSource> exact = chosen(sources_, left);
    auto index = left.begin();
    for (const std::span<const DataSource> part : parts_of(exact)) {
      const auto stored = stored_by(part, chosen_files);
      for (std::size_t s = 0; s < part.size(); ++s) {
        const Text& text = texts_[*index++];
        const auto readable =
            text.partial ? with_unknown_values(text.text) : std::optional<std::string>(text.text);
        if (!readable.has_value()) {
          continue;
        }
        for (const std::string& path : stored[s]) {
          const auto [entry, added] = files.try_emplace(path);
          WrittenCode& file = entry->second;
          if (added) {
            file.file = path;
            file.command =
                part[s].command != kNone ? part[s].command : m_.blocks[part[s].block].first;
          }
          if (file.text.size() + readable->size() <= limits_.max_nested_bytes) {
            file.text += *readable;
          } else {
            file.cut = true;
          }
          file.partial = file.partial || text.partial;
        }
      }
    }
    std::vector<WrittenCode> out;
    out.reserve(files.size());
    for (auto& [path, file] : files) {
      out.push_back(std::move(file));
    }
    return out;
  }

  const ScriptModel& m_;
  const ModelLimits& limits_;
  const FlowOptions options_;
  Layout layout_;
  std::vector<Text> texts_;
  std::vector<DataSource> sources_;
};

}  // namespace

// --- Public interface ------------------------------------------------------------------------

StoredTexts stored_texts(const ScriptModel& model,
                         const std::function<Interest(std::string_view path)>& wanted,
                         const ModelLimits& limits) {
  return TextsInFiles(model, limits).collect(wanted);
}

std::vector<WrittenCode> printed_texts(
    const ScriptModel& model, const std::function<bool(std::string_view text)>& interesting,
    const ModelLimits& limits) {
  const std::vector<Text> texts = texts_of(model, limits);
  std::set<std::uint32_t> groups;
  for (const Text& t : texts) {
    if (t.source.group != kNone && interesting(t.text)) {
      groups.insert(t.source.group);
    }
  }
  std::map<std::uint32_t, WrittenCode> joined_texts;
  for (const Text& t : texts) {
    if (groups.count(t.source.group) == 0) {
      continue;
    }
    WrittenCode& all = joined_texts[t.source.group];
    if (all.command == kNone) {
      all.command = t.source.command;
    }
    all.partial = all.partial || t.partial;
    if (all.text.size() + t.text.size() <= limits.max_nested_bytes) {
      all.text += t.text;
    } else {
      all.cut = true;
    }
  }
  std::vector<WrittenCode> out;
  out.reserve(joined_texts.size());
  for (auto& [group, text] : joined_texts) {
    out.push_back(std::move(text));
  }
  return out;
}

ShippedUses follow_shipped(const ScriptModel& model,
                           const std::function<bool(std::string_view path)>& ships) {
  static constexpr std::size_t kMaxPasses = 64;
  FlowOptions rest;
  Layout layout(model);
  ShippedUses out;
  // One pass tells kSources files apart, and the last of them stands for all
  // others: those are followed again, until each has been on its own.
  std::vector<std::string> left;
  for (std::size_t pass = 0; pass == 0 || !left.empty(); ++pass) {
    const std::size_t count = std::min(left.size(), Tracker::kSources);
    const std::set<std::string, std::less<>> some(
        left.begin(),
        pass + 1 < kMaxPasses ? left.begin() + static_cast<std::ptrdiff_t>(count) : left.end());
    Tracker tracker(model, layout, {}, rest, [&](std::string_view path) {
      return pass == 0 ? ships(path) : some.find(path) != some.end();
    });
    DataFlows flows = tracker.run();
    rest.max_steps -= std::min(rest.max_steps, tracker.steps());
    out.complete = out.complete && flows.complete;
    const std::vector<std::string>& names = tracker.shipped_names();
    flows.executed.resize(names.size());
    auto copies = tracker.files_with_data([](std::string_view) { return true; }, out.complete);
    const bool all = names.size() <= Tracker::kSources || pass + 1 >= kMaxPasses;
    const std::size_t exact = all ? names.size() : Tracker::kSources - 1;
    for (std::size_t s = 0; s < exact; ++s) {
      std::erase(copies[s], names[s]);
      if (flows.executed[s].has_value() || !copies[s].empty()) {
        out.files.push_back(
            ShippedUse{names[s], std::move(flows.executed[s]), std::move(copies[s])});
      }
    }
    if (pass == 0) {
      left.assign(names.begin() + static_cast<std::ptrdiff_t>(exact), names.end());
    } else {
      left.erase(left.begin(), left.begin() + static_cast<std::ptrdiff_t>(
                                                  pass + 1 < kMaxPasses ? count : left.size()));
    }
  }
  return out;
}

std::vector<StoredData> stored_data(const ScriptModel& model,
                                    const std::function<bool(std::string_view path)>& ships,
                                    const std::function<bool(std::string_view path)>& place) {
  const auto shipped = [&](const Word& w) {
    const std::size_t value = w.text.starts_with('-') ? w.text.find('/') : 0;  // --file=/x
    return value < w.text.size() && w.text[value] == '/' &&
           ships(std::string_view(w.text).substr(value));
  };
  const auto content = [&](const Command& c) -> std::optional<Content> {
    if (brings_data(c)) {
      return Content::Downloaded;
    }
    if (is_decoder(c) && !is_compressor(c.base)) {
      return Content::Decoded;
    }
    if ((is_decoder(c) || unpacks_archive(c)) &&
        (std::any_of(c.args.begin(), c.args.end(), shipped) ||
         std::any_of(c.redirects.begin(), c.redirects.end(), [&](const Redirect& r) {
           return r.kind == RedirectKind::Read && shipped(r.target);
         }))) {
      return Content::Unpacked;
    }
    return std::nullopt;
  };
  std::vector<DataSource> sources;
  std::vector<Content> contents;
  for (std::uint32_t i = 0; i < model.commands.size(); ++i) {
    if (const std::optional<Content> c = content(model.commands[i]); c.has_value()) {
      sources.push_back(DataSource{i, kNone});
      contents.push_back(*c);
    }
  }
  FlowOptions options;
  options.known_outputs_only = true;
  Layout layout(model);
  const auto places_of = [&](std::span<const DataSource> some) {
    Tracker tracker(model, layout, some, options);
    static_cast<void>(tracker.run());
    bool complete = true;
    return std::array{tracker.files_with_data(place, complete),
                      tracker.directories_with_data(place)};
  };
  const std::vector<std::uint32_t> left =
      worth_following(sources, [&](std::span<const DataSource> some) {
        const auto places = places_of(some);
        std::vector<bool> yes(some.size());
        for (std::size_t s = 0; s < some.size(); ++s) {
          yes[s] = !places[0][s].empty() || !places[1][s].empty();
        }
        return yes;
      });
  std::vector<StoredData> out;
  const std::vector<DataSource> exact = chosen(sources, left);
  std::size_t first = 0;
  for (const std::span<const DataSource> part : parts_of(exact)) {
    for (const auto& places : places_of(part)) {
      for (std::size_t s = 0; s < part.size(); ++s) {
        for (const std::string& path : places[s]) {
          out.push_back(StoredData{part[s].command, contents[left[first + s]], path});
        }
      }
    }
    first += part.size();
  }
  return out;
}

Result<ScriptModel> build_complete_model(const bash::ParsedScript& script, ScriptKind kind,
                                         bash::BashParser& parser, const ModelLimits& limits,
                                         Alternative alternative) {
  // Files that write files that write files: more steps than this are opaque.
  static constexpr int kMaxSteps = 4;
  Written written;
  for (int step = 0;; ++step) {
    auto model = build_model(script, kind, parser, limits, alternative, written.code);
    if (!model) {
      return model;
    }
    const std::size_t known = written.code.size();
    const Search found = find_written_code(*model, limits, written);
    if (found == Search::Found && written.code.size() > known && step < kMaxSteps) {
      continue;
    }
    if (found == Search::TooComplex || written.code.size() > known) {
      model->opaque.push_back(OpaqueCode{"a file written by the script", 0,
                                         "the script passes text on in a way that is too complex "
                                         "to follow",
                                         false, kNone});
    }
    model->programs = std::move(written.programs);
    model->opaque.insert(model->opaque.end(), std::make_move_iterator(written.opaque.begin()),
                         std::make_move_iterator(written.opaque.end()));
    return model;
  }
}

bool brings_data(const Command& c) {
  const NetKind kind = classify_network(c);
  return (kind != NetKind::None && kind != NetKind::Dns) ||
         (!c.name.is_static && !c.name.text.empty() && has_url_argument(c));
}

bool prints_own_script(const Command& c) {
  static constexpr std::array<std::string_view, 22> kTextTools = {
      "cat", "sed", "awk", "gawk", "mawk", "grep", "egrep",  "fgrep",   "head", "tail", "cut",
      "tr",  "dd",  "tac", "rev",  "nl",   "sort", "base64", "strings", "xxd",  "perl", "tar"};
  if (!in(kTextTools, c.base)) {
    return false;
  }
  const auto own = [](const Word& w) { return w.text == "${0}" || w.text == "${BASH_SOURCE}"; };
  return std::any_of(c.args.begin(), c.args.end(), own) ||
         std::any_of(c.redirects.begin(), c.redirects.end(), [&](const Redirect& r) {
           return r.kind == RedirectKind::Read && own(r.target);
         });
}

bool mentions_dev_tcp(std::string_view s) noexcept {
  return s.find("/dev/tcp/") != std::string_view::npos ||
         s.find("/dev/udp/") != std::string_view::npos;
}

NetKind classify_network(const Command& c) {
  for (const Redirect& r : c.redirects) {
    if (mentions_dev_tcp(r.target.text)) {
      return NetKind::DevTcp;
    }
  }
  for (const Word& w : c.args) {
    if (mentions_dev_tcp(w.text)) {
      return NetKind::DevTcp;
    }
  }
  if (in(kFetchTools, c.base) || (c.base == "rsync" && rsync_remote(c)) ||
      (in(kBrowsers, c.base) && has_url_argument(c)) || !repository_operands(c).empty()) {
    return NetKind::Fetch;
  }
  if (in(kSocketTools, c.base)) {
    return NetKind::Socket;
  }
  if (c.base == "openssl" && !c.args.empty() && c.args[0].text == "s_client") {
    return NetKind::Socket;
  }
  if (in(kDnsTools, c.base)) {
    const bool dynamic = std::any_of(c.args.begin(), c.args.end(), [](const Word& w) {
      return !w.text.starts_with("-") && (w.has_substitution || !w.is_static);
    });
    if (dynamic) {
      return NetKind::Dns;
    }
  }
  return NetKind::None;
}

std::optional<std::size_t> first_operand_index(const Command& c) {
  for (std::size_t i = 0; i < c.args.size(); ++i) {
    const std::string& a = c.args[i].text;
    if (a == "--") {
      return i + 1 < c.args.size() ? std::optional<std::size_t>(i + 1) : std::nullopt;
    }
    if (a.size() > 1 && (a[0] == '-' || a[0] == '+')) {
      if (a == "-o" || a == "+o" || a == "-O" || a == "+O" || a == "--rcfile" ||
          a == "--init-file" || a == "-W" || a == "-X" || a == "-m" || a == "-I" || a == "-M") {
        ++i;
      }
      continue;
    }
    return i;
  }
  return std::nullopt;
}

const Word* interpreter_code(const Command& c) {
  if (!is_interpreter(c.base)) {
    return nullptr;
  }
  const bool python = c.base.starts_with("python") || c.base.starts_with("pypy");
  const bool php = c.base.starts_with("php");
  for (std::size_t i = 0; i < c.args.size(); ++i) {
    const std::string& a = c.args[i].text;
    if (a == "--eval" || a == "--print") {
      return i + 1 < c.args.size() ? &c.args[i + 1] : nullptr;
    }
    if (a.size() < 2 || a[0] != '-' || a[1] == '-') {
      if (!(a.size() >= 2 && a[0] == '-')) {
        return nullptr;  // script operand: no inline code
      }
      continue;
    }
    const char flag = python ? 'c' : (php ? 'r' : 'e');
    const std::size_t pos = a.find(flag);
    const std::size_t pos2 = c.base.starts_with("perl") ? a.find('E') : std::string::npos;
    const std::size_t p = std::min(pos, pos2);
    if (p != std::string::npos) {
      if (p + 1 < a.size()) {
        return &c.args[i];  // attached: the word itself carries the code after the flag
      }
      return i + 1 < c.args.size() ? &c.args[i + 1] : nullptr;
    }
    if (c.base.starts_with("node") && a.find('p') != std::string::npos) {
      return i + 1 < c.args.size() ? &c.args[i + 1] : nullptr;
    }
  }
  return nullptr;
}

bool interpreter_reads_stdin(const Command& c) {
  if (!is_interpreter(c.base) || interpreter_code(c) != nullptr) {
    return false;
  }
  for (const Word& w : c.args) {
    if (w.text == "-" || w.text == "/dev/stdin") {
      return true;
    }
    if (w.text == "-m" || w.text.starts_with("-m")) {
      return false;
    }
    if (!w.text.starts_with("-")) {
      return false;
    }
  }
  return true;
}

std::optional<bool> executes_input(const Command& c) {
  if (shell_reads_stdin(c)) {
    return true;
  }
  if ((c.base == "source" || c.base == ".") && !c.args.empty() &&
      (c.args[0].text == "/dev/stdin" || c.args[0].text == "-" ||
       c.args[0].text == "/proc/self/fd/0" || c.args[0].text == "/dev/fd/0")) {
    return true;
  }
  if (std::find(c.wrappers.begin(), c.wrappers.end(), "xargs") != c.wrappers.end() &&
      (is_shell(c.base) || c.base == "eval")) {
    return true;
  }
  if (interpreter_reads_stdin(c)) {
    return false;
  }
  return std::nullopt;
}

bool executes_word(const Command& c, std::optional<std::size_t> index) {
  if (!index.has_value()) {
    return true;
  }
  const std::size_t i = *index;
  if (c.base == "eval") {
    return true;
  }
  if (c.base == "source" || c.base == ".") {
    return i == 0;
  }
  if (is_shell(c.base)) {
    if (shell_command_string(c) == &c.args[i]) {
      return true;
    }
    const auto first = first_operand_index(c);
    return first.has_value() && *first == i;
  }
  if (is_interpreter(c.base)) {
    if (interpreter_code(c) == &c.args[i]) {
      return true;
    }
    const auto first = first_operand_index(c);
    return first.has_value() && *first == i;
  }
  if ((c.base != "su" && c.base != "runuser") || i == 0) {
    return false;
  }
  if (c.args[i - 1].text == "-c" || c.args[i - 1].text == "--command") {
    return true;
  }
  // su [-] USER FILE: a script for the shell of that user.
  std::size_t operands = 0;
  for (std::size_t k = 0; k < i; ++k) {
    const std::string& a = c.args[k].text;
    if (a == "-s" || a == "-g" || a == "-G" || a == "-w") {
      ++k;
    } else if (!a.starts_with('-')) {
      ++operands;
    }
  }
  return operands == 1 && !c.args[i].text.starts_with('-');
}

DataFlows follow_data(const ScriptModel& model, const std::vector<DataSource>& sources,
                      const FlowOptions& options) {
  Layout layout(model);
  return follow(model, layout, sources, options);
}

}  // namespace packguard::analyzers::shell
