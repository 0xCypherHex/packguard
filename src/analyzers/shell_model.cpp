// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <initializer_list>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <utility>

#include <packguard/analyzers/bash_rewrite.hpp>
#include <packguard/analyzers/shell_kept.hpp>
#include <packguard/analyzers/shell_model.hpp>

namespace packguard::analyzers::shell {

using bash::Child;
using bash::children;
using bash::NodeKind;
using bash::ParsedScript;

namespace {

constexpr std::size_t kMaxLiterals = 500'000;
// collect_assigned_names(): bound and the "every name" marker past it.
constexpr std::size_t kMaxAssignedNames = 500'000;
constexpr std::string_view kAnyName = "*";
constexpr std::string_view kBlanks = " \t\n";
constexpr std::size_t kMaxBraceWords = 64;
// Elements recorded per array assignment (the joined value is unbounded by
// count, only by the word size limit).
constexpr std::size_t kMaxArrayElements = 4096;
constexpr std::size_t kMaxFileOps = 200'000;
// How often printf uses its format again for more arguments.
constexpr std::size_t kMaxPrintfPasses = 65'536;

// Programs that the rules and the analysis of data look for. When a pattern
// stands for several, it is taken for the first.
constexpr std::array<std::string_view, 158> kPrograms = {
    "curl", "wget", "wget2", "bash", "sh", "dash", "nc", "ncat", "netcat", "socat", "telnet",
    "ftp", "tftp", "sftp", "scp", "ssh", "rsync", "git", "svn", "aria2c", "axel", "lynx", "w3m",
    "ash", "ksh", "mksh", "zsh", "csh", "tcsh", "fish", "busybox", "python3", "python",
    "python2", "perl", "ruby", "node", "php", "lua", "awk", "gawk", "base64", "base32",
    "basenc", "xxd", "openssl", "gpg", "uudecode", "gunzip", "gzip", "zcat", "bunzip2", "bzip2",
    "unxz", "xz", "zstd", "tar", "unzip", "env", "sudo", "su", "doas", "runuser", "exec",
    "eval", "source", "command", "nohup", "nice", "ionice", "timeout", "setsid", "xargs",
    "find", "chroot", "unshare", "nsenter", "setpriv", "systemd-run", "start-stop-daemon", "at",
    "batch", "crontab", "trap", "cp", "mv", "ln", "install", "tee", "dd", "sed", "rm", "chmod",
    "chown", "chgrp", "chattr", "setfacl", "setcap", "dpkg-statoverride", "dpkg-divert",
    "systemctl", "service", "update-rc.d", "invoke-rc.d", "deb-systemd-invoke", "rc-update",
    "chkconfig", "sysctl", "insmod", "modprobe", "useradd", "usermod", "userdel", "adduser",
    "addgroup", "groupadd", "gpasswd", "passwd", "chpasswd", "chage", "visudo", "apt",
    "apt-get", "aptitude", "dpkg", "dnf", "yum", "zypper", "pacman", "yay", "paru", "snap",
    "flatpak", "pip", "pip3", "pipx", "uv", "npm", "npx", "pnpm", "yarn", "gem", "cargo", "go",
    "composer", "conda", "setenforce", "aa-complain", "aa-disable", "aa-teardown",
    "apparmor_parser", "auditctl", "iptables", "ip6tables", "nft", "ufw", "firewall-cmd",
    "journalctl"};
// Stands for $(...) and $((...)) in code whose values are not known.
constexpr std::string_view kUnknownValue = "${_}";
// 1.0.3: values of a `for` over a literal word list that are bound while its
// body is modelled, and combinations of bound values one eval may expand to.
constexpr std::size_t kMaxLoopValues = 64;
constexpr std::size_t kMaxLoopCombinations = 64;

// Another value a variable may have at some point of the script.
struct Possible {
  enum class Kind : std::uint8_t { Known, Unknown, Unset };
  Kind kind{Kind::Unknown};
  std::string value;

  friend bool operator==(const Possible&, const Possible&) = default;
};

Possible possible(const std::optional<std::string>& value) {
  return value.has_value() ? Possible{Possible::Kind::Known, *value} : Possible{};
}

// What is known of a variable: its value after the last assignment in the
// text (nullopt: not known), and the values it may have instead (1.0.4),
// because that assignment is in a branch, a loop or a function, or because a
// command writes the variable.
struct Variable {
  std::optional<std::string> value;
  std::vector<Possible> others;
  bool assigned{false};  // false: only `others` says anything about it
};
using Env = std::map<std::string, Variable>;

// An assignment somewhere in a script, found before the script is modelled.
struct Write {
  std::uint32_t offset{0};
  std::string name;
  Possible value;
};
// A call of a function of the script, likewise.
struct Call {
  std::uint32_t offset{0};
  std::string name;
};

// Values kept per variable besides the one of the text; more are "unknown".
constexpr std::size_t kMaxOthers = 7;
// Bounds on the work and the memory for possible values in one script: changes
// of variables, and variables copied for nested code, which is read later with
// the values they have where it runs.
constexpr std::size_t kMaxVariableSteps = 500'000;
constexpr std::size_t kMaxCopiedVariables = 1'000'000;
// Words of the commands of one script that have the value of a variable.
constexpr std::size_t kMaxSplitWords = 500'000;

std::string_view basename_of(std::string_view path) noexcept {
  while (path.size() > 1 && path.back() == '/') {
    path.remove_suffix(1);
  }
  const std::size_t slash = path.rfind('/');
  return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

bool is_identifier(std::string_view s) noexcept {
  if (s.empty() || (std::isalpha(static_cast<unsigned char>(s[0])) == 0 && s[0] != '_')) {
    return false;
  }
  return std::all_of(s.begin(), s.end(), [](char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
  });
}

bool is_plain_token(std::string_view s) noexcept {
  return !s.empty() && std::all_of(s.begin(), s.end(), [](char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_' || c == '-' || c == '.';
  });
}

int hex_value(char c) noexcept {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

void append_utf8(std::string& out, char32_t cp) {
  if (cp < 0x80) {
    out.push_back(static_cast<char>(cp));
  } else if (cp < 0x800) {
    out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else if (cp < 0x10000) {
    out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else if (cp <= 0x10FFFF) {
    out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  }
}

// Reads up to `max_digits` digits of `base` starting at s[i]; advances i.
std::optional<std::uint32_t> read_number(std::string_view s, std::size_t& i, int base,
                                         std::size_t max_digits) {
  std::uint32_t value = 0;
  std::size_t n = 0;
  while (i < s.size() && n < max_digits) {
    const int d = base == 8 ? (s[i] >= '0' && s[i] <= '7' ? s[i] - '0' : -1) : hex_value(s[i]);
    if (d < 0 || d >= base) {
      break;
    }
    value = value * static_cast<std::uint32_t>(base) + static_cast<std::uint32_t>(d);
    ++i;
    ++n;
  }
  if (n == 0) {
    return std::nullopt;
  }
  return value;
}

enum class EscapeStyle : std::uint8_t {
  AnsiC,       // $'...'
  Echo,        // echo -e
  Printf,      // the format of printf
  Argument,    // %b
  DashEcho,    // dash: echo and %b
  DashPrintf,  // dash: the format of printf
};

// Shared backslash-escape decoder. Sets `stop` when a \c ends the output.
std::string decode_escapes(std::string_view s, EscapeStyle style, bool& stop) {
  const bool dash = style == EscapeStyle::DashEcho || style == EscapeStyle::DashPrintf;
  const bool text =
      style == EscapeStyle::Echo || style == EscapeStyle::Argument || style == EscapeStyle::DashEcho;
  std::string out;
  stop = false;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] != '\\' || i + 1 >= s.size()) {
      out.push_back(s[i]);
      continue;
    }
    const char c = s[++i];
    switch (c) {
      case 'a':
        out.push_back('\a');
        break;
      case 'b':
        out.push_back('\b');
        break;
      case 'e':
      case 'E':
        if (dash && c == 'E') {
          out.push_back('\\');
          out.push_back(c);
        } else {
          out.push_back('\x1b');
        }
        break;
      case 'f':
        out.push_back('\f');
        break;
      case 'n':
        out.push_back('\n');
        break;
      case 'r':
        out.push_back('\r');
        break;
      case 't':
        out.push_back('\t');
        break;
      case 'v':
        out.push_back('\v');
        break;
      case '\\':
        out.push_back('\\');
        break;
      case '\'':
      case '"':
      case '?':
        if (style == EscapeStyle::AnsiC || style == EscapeStyle::Printf) {
          out.push_back(c);
        } else {
          out.push_back('\\');
          out.push_back(c);
        }
        break;
      case 'c':
        if (style == EscapeStyle::AnsiC && i + 1 < s.size()) {
          out.push_back(static_cast<char>(static_cast<unsigned char>(s[++i]) & 0x1FU));
        } else if (text) {
          stop = true;
          return out;
        } else {
          out.push_back('\\');
          out.push_back(c);
        }
        break;
      case 'x': {
        std::size_t j = i + 1;
        const auto v = dash ? std::nullopt : read_number(s, j, 16, 2);
        if (!v) {
          out.push_back('\\');
          out.push_back('x');
          break;
        }
        out.push_back(static_cast<char>(*v));
        i = j - 1;
        break;
      }
      case 'u':
      case 'U': {
        std::size_t j = i + 1;
        const auto v = dash ? std::nullopt : read_number(s, j, 16, c == 'u' ? 4 : 8);
        if (!v) {
          out.push_back('\\');
          out.push_back(c);
          break;
        }
        append_utf8(out, static_cast<char32_t>(*v));
        i = j - 1;
        break;
      }
      default:
        if (c >= '0' && c <= '7') {
          // \NNN, and \0NNN where a text is decoded; echo -e knows that only.
          std::size_t j = (text && c == '0') ? i + 1 : i;
          if (style == EscapeStyle::Echo && c != '0') {
            out.push_back('\\');
            out.push_back(c);
            break;
          }
          const auto v = read_number(s, j, 8, 3);
          out.push_back(static_cast<char>(v.value_or(0) & 0xFFU));
          i = j - 1;
          break;
        }
        out.push_back('\\');
        out.push_back(c);
        break;
    }
  }
  return out;
}

// Byte escapes (\NNN, \0NNN, \xHH) that hide what a text says: those that
// stand for a visible ASCII character or a blank, which a script can write as
// it is. Control characters and bytes beyond ASCII are often written this way
// for good reason, and no command is made of them: git evaluates the output of
// a printf that sets its variables for SOH, STX and ESC (1.0.4). "\x" without
// digits builds an escape for another decoder. Whatever the count, the
// resulting text is analysed when it is known.
std::size_t count_hiding_escapes(std::string_view s) noexcept {
  const auto visible = [](const std::optional<std::uint32_t>& c) {
    return c.has_value() && *c >= 0x20U && *c < 0x7FU;
  };
  std::size_t n = 0;
  for (std::size_t i = 0; i + 1 < s.size(); ++i) {
    if (s[i] != '\\') {
      continue;
    }
    const char c = s[i + 1];
    if (c == 'x') {
      std::size_t digits = i + 2;
      const auto value = read_number(s, digits, 16, 2);
      n += !value.has_value() || visible(value) ? 1U : 0U;
      ++i;
    } else if (c >= '0' && c <= '7') {
      // echo and %b read "\0143" as \143, a printf format as \014 and "3".
      std::size_t digits = i + 1;
      std::size_t after_zero = i + 2;
      n += visible(read_number(s, digits, 8, 3)) ||
                   (c == '0' && visible(read_number(s, after_zero, 8, 3)))
               ? 1U
               : 0U;
      ++i;
    }
  }
  return n;
}

// --- Option parsing ------------------------------------------------------------------

struct Options {
  std::vector<std::size_t> operands;  // indices into args
  std::set<char> flags;
  std::map<char, std::string> values;  // short options with values
  std::set<std::string> long_flags;
  std::map<std::string, std::string> long_values;
};

Options parse_options(const std::vector<Word>& args, std::string_view short_with_value,
                      std::initializer_list<std::string_view> long_with_value) {
  Options o;
  bool only_operands = false;
  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string& a = args[i].text;
    if (only_operands || a.size() < 2 || a[0] != '-') {
      o.operands.push_back(i);
      continue;
    }
    if (a == "--") {
      only_operands = true;
      continue;
    }
    if (a.starts_with("--")) {
      const std::size_t eq = a.find('=');
      if (eq != std::string::npos) {
        o.long_values[a.substr(2, eq - 2)] = a.substr(eq + 1);
        continue;
      }
      const std::string name = a.substr(2);
      if (std::find(long_with_value.begin(), long_with_value.end(), name) !=
              long_with_value.end() &&
          i + 1 < args.size()) {
        o.long_values[name] = args[++i].text;
      } else {
        o.long_flags.insert(name);
      }
      continue;
    }
    for (std::size_t k = 1; k < a.size(); ++k) {
      const char c = a[k];
      if (short_with_value.find(c) != std::string_view::npos) {
        if (k + 1 < a.size()) {
          o.values[c] = a.substr(k + 1);
        } else if (i + 1 < args.size()) {
          o.values[c] = args[++i].text;
        }
        break;
      }
      o.flags.insert(c);
    }
  }
  return o;
}

bool all_static(const std::vector<Word>& words) noexcept {
  return std::all_of(words.begin(), words.end(), [](const Word& w) { return w.is_static; });
}

// --- tr ---------------------------------------------------------------------------

std::optional<std::string> expand_tr_set(std::string_view set) {
  std::string out;
  bool stop = false;
  const std::string decoded = decode_escapes(set, EscapeStyle::Printf, stop);
  for (std::size_t i = 0; i < decoded.size(); ++i) {
    if (decoded.compare(i, 9, "[:upper:]") == 0) {
      for (char c = 'A'; c <= 'Z'; ++c) {
        out.push_back(c);
      }
      i += 8;
    } else if (decoded.compare(i, 9, "[:lower:]") == 0) {
      for (char c = 'a'; c <= 'z'; ++c) {
        out.push_back(c);
      }
      i += 8;
    } else if (decoded.compare(i, 9, "[:digit:]") == 0) {
      for (char c = '0'; c <= '9'; ++c) {
        out.push_back(c);
      }
      i += 8;
    } else if (decoded[i] == '[' && decoded.find(":]", i) != std::string::npos &&
               decoded.compare(i, 2, "[:") == 0) {
      return std::nullopt;  // other classes are not modelled
    } else if (i + 2 < decoded.size() && decoded[i + 1] == '-') {
      const auto lo = static_cast<unsigned char>(decoded[i]);
      const auto hi = static_cast<unsigned char>(decoded[i + 2]);
      if (hi < lo) {
        return std::nullopt;
      }
      for (unsigned c = lo; c <= hi; ++c) {
        out.push_back(static_cast<char>(c));
      }
      i += 2;
    } else {
      out.push_back(decoded[i]);
    }
    if (out.size() > 4096) {
      return std::nullopt;
    }
  }
  return out;
}

// --- printf ------------------------------------------------------------------------

std::optional<std::string> run_printf(const std::vector<Word>& args, std::size_t max_bytes,
                                      bool dash) {
  if (args.empty()) {
    return std::nullopt;
  }
  std::size_t first = 0;
  if (args[0].text == "--") {
    first = 1;
  }
  if (first >= args.size() || args[first].text == "-v") {
    return std::nullopt;
  }
  const std::string& format = args[first].text;
  std::size_t next = first + 1;
  std::string out;
  bool ends = false;  // \c in an argument for %b
  for (std::size_t pass = 0;; ++pass) {
    if (pass >= kMaxPrintfPasses) {
      return std::nullopt;
    }
    bool consumed = false;
    for (std::size_t i = 0; i < format.size(); ++i) {
      const char c = format[i];
      if (c == '\\') {
        std::size_t j = i;
        // Decode a single escape by feeding the escape sequence alone.
        std::size_t len = 2;
        if (i + 1 < format.size()) {
          const char e = format[i + 1];
          if (e == '%') {  // no escape: "\%s" is a backslash and the argument
            out.push_back('\\');
            continue;
          }
          if (e == 'x') {
            len = 2;
            while (len < 4 && i + len < format.size() && hex_value(format[i + len]) >= 0) {
              ++len;
            }
          } else if (e >= '0' && e <= '7') {
            len = 2;
            while (len < 4 && i + len < format.size() && format[i + len] >= '0' &&
                   format[i + len] <= '7') {
              ++len;
            }
          } else if (e == 'u' || e == 'U') {
            const std::size_t maxd = e == 'u' ? 4 : 8;
            len = 2;
            while (len < 2 + maxd && i + len < format.size() && hex_value(format[i + len]) >= 0) {
              ++len;
            }
          }
        }
        bool stop = false;
        out += decode_escapes(std::string_view(format).substr(j, len),
                              dash ? EscapeStyle::DashPrintf : EscapeStyle::Printf, stop);
        i += len - 1;
        continue;
      }
      if (c != '%') {
        out.push_back(c);
        continue;
      }
      if (i + 1 < format.size() && format[i + 1] == '%') {
        out.push_back('%');
        ++i;
        continue;
      }
      // %[flags][width][.precision]conv
      std::size_t j = i + 1;
      bool left = false;
      while (j < format.size() &&
             std::string_view("-+ #0").find(format[j]) != std::string_view::npos) {
        left = left || format[j] == '-';
        ++j;
      }
      std::size_t width = 0;
      while (j < format.size() && std::isdigit(static_cast<unsigned char>(format[j])) != 0) {
        width = width * 10 + static_cast<std::size_t>(format[j] - '0');
        if (width > 4096) {
          return std::nullopt;
        }
        ++j;
      }
      std::optional<std::size_t> precision;
      if (j < format.size() && format[j] == '.') {
        ++j;
        std::size_t p = 0;
        while (j < format.size() && std::isdigit(static_cast<unsigned char>(format[j])) != 0) {
          p = p * 10 + static_cast<std::size_t>(format[j] - '0');
          if (p > 4096) {
            return std::nullopt;
          }
          ++j;
        }
        precision = p;
      }
      if (j >= format.size()) {
        return std::nullopt;
      }
      const char conv = format[j];
      const std::string arg = next < args.size() ? args[next].text : std::string{};
      if (next < args.size()) {
        consumed = true;
      }
      ++next;
      std::string piece;
      switch (conv) {
        case 's':
          piece = arg;
          break;
        case 'b': {
          bool stop = false;
          piece = decode_escapes(arg, dash ? EscapeStyle::DashEcho : EscapeStyle::Argument, stop);
          ends = ends || stop;
          break;
        }
        case 'c':
          piece = arg.empty() ? std::string{} : arg.substr(0, 1);
          break;
        case 'd':
        case 'i':
        case 'u': {
          long long v = 0;
          if (!arg.empty()) {
            const auto r = std::from_chars(arg.data(), arg.data() + arg.size(), v);
            if (r.ec != std::errc{} || r.ptr != arg.data() + arg.size()) {
              return std::nullopt;
            }
          }
          piece = std::to_string(v);
          break;
        }
        default:
          return std::nullopt;  // %x, %q, %f, ... are not modelled
      }
      if (precision.has_value() && conv == 's' && piece.size() > *precision) {
        piece.resize(*precision);
      }
      if (piece.size() < width) {
        piece = left ? piece + std::string(width - piece.size(), ' ')
                     : std::string(width - piece.size(), ' ') + piece;
      }
      out += piece;
      i = j;
      if (out.size() > max_bytes) {
        return std::nullopt;
      }
      if (ends) {
        return out;
      }
    }
    if (!consumed || next >= args.size()) {
      break;
    }
  }
  if (out.size() > max_bytes) {
    return std::nullopt;
  }
  return out;
}

std::string strip_trailing_newlines(std::string s) {
  while (!s.empty() && s.back() == '\n') {
    s.pop_back();
  }
  return s;
}

bool has_opt(const std::vector<Word>& args, std::initializer_list<std::string_view> names) {
  return std::any_of(args.begin(), args.end(), [&](const Word& w) {
    return std::find(names.begin(), names.end(), w.text) != names.end();
  });
}

bool has_short_flag(const std::vector<Word>& args, char flag) {
  return std::any_of(args.begin(), args.end(), [&](const Word& w) {
    return w.text.size() > 1 && w.text[0] == '-' && w.text[1] != '-' &&
           w.text.find(flag) != std::string::npos;
  });
}

std::vector<std::string> split_fields(std::string_view s) {
  std::vector<std::string> out;
  std::size_t i = 0;
  while (i < s.size()) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n')) {
      ++i;
    }
    const std::size_t start = i;
    while (i < s.size() && s[i] != ' ' && s[i] != '\t' && s[i] != '\n') {
      ++i;
    }
    if (i > start) {
      out.emplace_back(s.substr(start, i - start));
    }
  }
  return out;
}

}  // namespace

// --- Public helpers ------------------------------------------------------------------

std::string_view to_string(ScriptKind kind) noexcept {
  switch (kind) {
    case ScriptKind::DebianMaintainer:
      return "Debian maintainer script";
    case ScriptKind::ArchInstall:
      return "Arch install scriptlet";
    case ScriptKind::ArchPkgbuild:
      return "PKGBUILD";
  }
  return "script";
}

rules::ScriptScope scope_of(ScriptKind kind) noexcept {
  switch (kind) {
    case ScriptKind::DebianMaintainer:
      return rules::ScriptScope::DebianMaintainer;
    case ScriptKind::ArchInstall:
      return rules::ScriptScope::ArchInstall;
    case ScriptKind::ArchPkgbuild:
      return rules::ScriptScope::ArchPkgbuild;
  }
  return rules::ScriptScope::DebianMaintainer;
}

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

std::string decode_ansi_c(std::string_view body) {
  bool stop = false;
  return decode_escapes(body, EscapeStyle::AnsiC, stop);
}

std::optional<std::string> decode_base64(std::string_view text) {
  std::string out;
  std::uint32_t buffer = 0;
  int bits = 0;
  bool padding = false;
  for (const char c : text) {
    int v = -1;
    if (c >= 'A' && c <= 'Z') {
      v = c - 'A';
    } else if (c >= 'a' && c <= 'z') {
      v = c - 'a' + 26;
    } else if (c >= '0' && c <= '9') {
      v = c - '0' + 52;
    } else if (c == '+' || c == '-') {
      v = 62;
    } else if (c == '/' || c == '_') {
      v = 63;
    } else if (c == '=') {
      padding = true;
      continue;
    } else if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
      continue;
    } else {
      return std::nullopt;
    }
    if (padding) {
      return std::nullopt;  // data after padding
    }
    buffer = (buffer << 6U) | static_cast<std::uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<char>((buffer >> static_cast<unsigned>(bits)) & 0xFFU));
    }
  }
  return out;
}

std::optional<std::string> decode_base32(std::string_view text) {
  std::string out;
  std::uint64_t buffer = 0;
  int bits = 0;
  for (const char c : text) {
    int v = -1;
    if (c >= 'A' && c <= 'Z') {
      v = c - 'A';
    } else if (c >= 'a' && c <= 'z') {
      v = c - 'a';
    } else if (c >= '2' && c <= '7') {
      v = c - '2' + 26;
    } else if (c == '=' || c == ' ' || c == '\n' || c == '\r' || c == '\t') {
      continue;
    } else {
      return std::nullopt;
    }
    buffer = ((buffer << 5U) | static_cast<std::uint64_t>(v)) & std::uint64_t{0xFFFFFFFFFF};
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<char>((buffer >> static_cast<unsigned>(bits)) & 0xFFU));
    }
  }
  return out;
}

std::optional<std::string> decode_hex(std::string_view text) {
  std::string out;
  int high = -1;
  for (const char c : text) {
    if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
      continue;
    }
    const int v = hex_value(c);
    if (v < 0) {
      return std::nullopt;
    }
    if (high < 0) {
      high = v;
    } else {
      out.push_back(static_cast<char>((high << 4) | v));
      high = -1;
    }
  }
  if (high >= 0) {
    return std::nullopt;
  }
  return out;
}

std::optional<std::vector<std::string>> brace_expand(std::string_view text, std::size_t max_words) {
  // Locate the first expandable group: '{' (not "${") with a matching '}'
  // that contains a top-level ',' or is a sequence a..b.
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] != '{' || (i > 0 && text[i - 1] == '$')) {
      continue;
    }
    int depth = 0;
    std::vector<std::size_t> commas;
    std::size_t close = std::string_view::npos;
    for (std::size_t j = i; j < text.size(); ++j) {
      if (text[j] == '{') {
        ++depth;
      } else if (text[j] == '}') {
        if (--depth == 0) {
          close = j;
          break;
        }
      } else if (text[j] == ',' && depth == 1) {
        commas.push_back(j);
      }
    }
    if (close == std::string_view::npos) {
      return std::nullopt;
    }
    const std::string_view prefix = text.substr(0, i);
    const std::string_view inner = text.substr(i + 1, close - i - 1);
    const std::string_view suffix = text.substr(close + 1);
    std::vector<std::string> alternatives;
    if (!commas.empty()) {
      std::size_t from = i + 1;
      for (const std::size_t c : commas) {
        alternatives.emplace_back(text.substr(from, c - from));
        from = c + 1;
      }
      alternatives.emplace_back(text.substr(from, close - from));
    } else {
      const std::size_t dots = inner.find("..");
      if (dots == std::string_view::npos) {
        continue;  // "{x}" is literal; look for a later group
      }
      const std::string_view a = inner.substr(0, dots);
      const std::string_view b = inner.substr(dots + 2);
      long long lo = 0;
      long long hi = 0;
      const bool numeric =
          std::from_chars(a.data(), a.data() + a.size(), lo).ptr == a.data() + a.size() &&
          std::from_chars(b.data(), b.data() + b.size(), hi).ptr == b.data() + b.size() &&
          !a.empty() && !b.empty();
      if (numeric) {
        const long long step = lo <= hi ? 1 : -1;
        for (long long v = lo;; v += step) {
          alternatives.push_back(std::to_string(v));
          if (v == hi || alternatives.size() > max_words) {
            break;
          }
        }
      } else if (a.size() == 1 && b.size() == 1 &&
                 std::isalpha(static_cast<unsigned char>(a[0])) != 0 &&
                 std::isalpha(static_cast<unsigned char>(b[0])) != 0) {
        const int step = a[0] <= b[0] ? 1 : -1;
        for (int c = a[0];; c += step) {
          alternatives.emplace_back(1, static_cast<char>(c));
          if (c == b[0] || alternatives.size() > max_words) {
            break;
          }
        }
      } else {
        continue;
      }
    }
    std::vector<std::string> out;
    for (const std::string& alt : alternatives) {
      const std::string candidate = std::string(prefix) + alt + std::string(suffix);
      auto more = brace_expand(candidate, max_words);
      if (more.has_value()) {
        for (std::string& w : *more) {
          out.push_back(std::move(w));
        }
      } else {
        out.push_back(candidate);
      }
      if (out.size() > max_words) {
        out.resize(max_words);
        return out;
      }
    }
    return out;
  }
  return std::nullopt;
}

bool is_known_program(std::string_view path) noexcept {
  return std::find(kPrograms.begin(), kPrograms.end(), basename_of(path)) != kPrograms.end();
}

bool is_shell(std::string_view base) noexcept {
  constexpr std::array<std::string_view, 12> kShells = {
      "sh", "bash", "dash", "ash", "ksh", "ksh93", "mksh", "zsh", "posh", "yash", "rbash", "lksh"};
  return std::find(kShells.begin(), kShells.end(), base) != kShells.end();
}

bool is_interpreter(std::string_view base) noexcept {
  const auto versioned = [&](std::string_view stem) {
    if (!base.starts_with(stem)) {
      return false;
    }
    const std::string_view rest = base.substr(stem.size());
    return std::all_of(rest.begin(), rest.end(), [](char c) {
      return std::isdigit(static_cast<unsigned char>(c)) != 0 || c == '.';
    });
  };
  return versioned("python") || versioned("pypy") || versioned("perl") || versioned("ruby") ||
         versioned("php") || versioned("lua") || versioned("tclsh") || base == "node" ||
         base == "nodejs" || base == "luajit" || base == "wish" || base == "pwsh" ||
         base == "Rscript" || base == "guile" || base == "jjs";
}

const Word* shell_command_string(const Command& command) noexcept {
  if (!is_shell(command.base)) {
    return nullptr;
  }
  for (std::size_t i = 0; i < command.args.size(); ++i) {
    const std::string& a = command.args[i].text;
    if (a == "--") {
      return nullptr;
    }
    if (a.size() < 2 || (a[0] != '-' && a[0] != '+')) {
      return nullptr;  // first operand: a script file, never a -c string
    }
    if (a.starts_with("--")) {
      if (a == "--rcfile" || a == "--init-file") {
        ++i;
      }
      continue;
    }
    if (a == "-o" || a == "+o" || a == "-O" || a == "+O") {
      ++i;
      continue;
    }
    if (a.find('c') != std::string::npos) {
      return i + 1 < command.args.size() ? &command.args[i + 1] : nullptr;
    }
  }
  return nullptr;
}

bool starts_shell(const Command& command) noexcept {
  const std::string_view b = command.base;
  if (b == "sudo" || b == "doas") {  // still there: no command follows
    return has_opt(command.args, {"--shell", "--login"}) || has_short_flag(command.args, 's') ||
           has_short_flag(command.args, 'i');
  }
  // The short options that take a value, and the operands before a command.
  struct Starter {
    std::string_view name;
    std::string_view with_value;
    std::size_t operands;
  };
  static constexpr std::array<Starter, 7> kStarters = {{{"su", "sgGwT", 1},
                                                        {"runuser", "sgGwTu", 1},
                                                        {"newgrp", "", 1},
                                                        {"chroot", "", 1},
                                                        {"unshare", "RwSG", 0},
                                                        {"nsenter", "tSG", 0},
                                                        {"script", "IOBTmoE", 1}}};
  const auto* starter = std::find_if(kStarters.begin(), kStarters.end(),
                                     [&](const Starter& s) { return s.name == b; });
  if (starter == kStarters.end()) {
    return false;
  }
  std::size_t operands = 0;
  for (std::size_t i = 0; i < command.args.size(); ++i) {
    const std::string& a = command.args[i].text;
    if (a == "-c" || a.starts_with("--command") || a.starts_with("--session-command")) {
      return false;
    }
    if (a.size() == 2 && a[0] == '-' && starter->with_value.find(a[1]) != std::string_view::npos) {
      ++i;
    } else if (!a.starts_with('-')) {
      ++operands;
    }
  }
  return operands <= starter->operands;
}

bool shell_reads_stdin(const Command& command) noexcept {
  if (starts_shell(command)) {
    return true;
  }
  if (!is_shell(command.base) || shell_command_string(command) != nullptr) {
    return false;
  }
  for (std::size_t i = 0; i < command.args.size(); ++i) {
    const std::string& a = command.args[i].text;
    if (a == "-" || a == "/dev/stdin" || a == "/proc/self/fd/0" || a == "/dev/fd/0") {
      return true;
    }
    if (a == "--") {
      return i + 1 >= command.args.size();
    }
    if (a.size() >= 2 && (a[0] == '-' || a[0] == '+')) {
      if (!a.starts_with("--") && a.find('s') != std::string::npos && a[0] == '-') {
        return true;
      }
      if (a == "--rcfile" || a == "--init-file" || a == "-o" || a == "+o" || a == "-O" ||
          a == "+O") {
        ++i;
      }
      continue;
    }
    return false;  // a script operand
  }
  return true;
}

bool is_compressor(std::string_view base) noexcept {
  static constexpr std::array<std::string_view, 25> kTools = {
      "gzip",   "gunzip",  "zcat",    "bzip2", "bunzip2", "bzcat",  "xz",    "unxz",  "xzcat",
      "lzma",   "unlzma",  "lzcat",   "zstd",  "unzstd",  "zstdcat", "lz4",  "unlz4", "lz4cat",
      "lzop",   "pigz",    "unpigz",  "pbzip2", "brotli", "unbrotli", "gzcat"};
  return std::find(kTools.begin(), kTools.end(), base) != kTools.end();
}

bool is_decoder(const Command& c) noexcept {
  const std::string_view b = c.base;
  const auto decompress =
      has_opt(c.args, {"-d", "--decode", "-D", "--decompress", "--uncompress"}) ||
      has_short_flag(c.args, 'd');
  if (b == "base64" || b == "base32" || b == "basenc" || b == "base58" || b == "base85") {
    return has_opt(c.args, {"-d", "--decode", "-D"}) || has_short_flag(c.args, 'd');
  }
  if (b == "xxd") {
    return has_opt(c.args, {"-r", "-revert"}) || has_short_flag(c.args, 'r');
  }
  if (b == "uudecode" || b == "rev") {
    return true;
  }
  if (is_compressor(b)) {
    return decompress || b.starts_with("un") || b.ends_with("cat") || b == "gunzip" ||
           b == "bunzip2";
  }
  if (b == "openssl") {
    // openssl enc -d, openssl base64 -d, openssl aes-256-cbc -d, ...
    return has_opt(c.args, {"-d"});
  }
  if (b == "gpg" || b == "gpg2") {
    return has_opt(c.args, {"-d", "--decrypt"});
  }
  if (b == "tr" && c.args.size() >= 2 && c.args[0].text.find('-') != std::string::npos &&
      c.args[0].text != c.args[1].text) {
    // A letter rotation (rot13 and friends) or substitution cipher.
    const std::string& a = c.args[0].text;
    const std::string& z = c.args[1].text;
    const auto letters = [](const std::string& s) {
      return s.find("a-z") != std::string::npos || s.find("A-Z") != std::string::npos ||
             s.find("a-m") != std::string::npos || s.find("A-M") != std::string::npos;
    };
    return letters(a) &&
           (z.find("n-z") != std::string::npos || z.find("N-Z") != std::string::npos ||
            z.find("N-ZA-M") != std::string::npos || z.find("n-za-m") != std::string::npos);
  }
  if (b == "printf" && !c.args.empty()) {
    std::size_t escapes = 0;
    for (const Word& w : c.args) {
      escapes += count_hiding_escapes(w.text);
    }
    return escapes >= 3;
  }
  if (b == "echo" && (c.dash || has_short_flag(c.args, 'e'))) {
    std::size_t escapes = 0;
    for (const Word& w : c.args) {
      escapes += count_hiding_escapes(w.text);
    }
    return escapes >= 3;
  }
  return false;
}

std::optional<std::string> static_stdout(const Command& c, const std::optional<std::string>& input,
                                         std::size_t max_bytes) {
  if (!all_static(c.args) || !c.name.is_static) {
    return std::nullopt;
  }
  const std::string_view b = c.base;
  std::optional<std::string> out;
  if (b == "echo") {
    bool newline = true;
    bool escapes = c.dash;
    std::size_t i = 0;
    if (c.dash && !c.args.empty() && c.args[0].text == "-n") {
      newline = false;
      ++i;
    }
    for (; !c.dash && i < c.args.size(); ++i) {
      const std::string& a = c.args[i].text;
      if (a.size() < 2 || a[0] != '-' || a.find_first_not_of("neE", 1) != std::string::npos) {
        break;
      }
      for (std::size_t k = 1; k < a.size(); ++k) {
        newline = newline && a[k] != 'n';
        if (a[k] == 'e') {
          escapes = true;
        } else if (a[k] == 'E') {
          escapes = false;
        }
      }
    }
    std::string text;
    for (std::size_t k = i; k < c.args.size(); ++k) {
      if (k != i) {
        text.push_back(' ');
      }
      text += c.args[k].text;
    }
    if (escapes) {
      bool stop = false;
      text = decode_escapes(text, c.dash ? EscapeStyle::DashEcho : EscapeStyle::Echo, stop);
      newline = newline && !stop;
    }
    if (newline) {
      text.push_back('\n');
    }
    out = std::move(text);
  } else if (b == "printf") {
    out = run_printf(c.args, max_bytes, c.dash);
  } else if (b == "cat") {
    if (c.args.empty() || (c.args.size() == 1 && c.args[0].text == "-")) {
      out = input;
    }
  } else if (b == "base64" || b == "base32" || b == "basenc") {
    const Options o = parse_options(c.args, "w", {"wrap"});
    const bool decode =
        o.flags.count('d') != 0 || o.flags.count('D') != 0 || o.long_flags.count("decode") != 0;
    const bool b32 = b == "base32" || o.long_flags.count("base32") != 0;
    if (decode && input.has_value() &&
        (o.operands.empty() || (o.operands.size() == 1 && c.args[o.operands[0]].text == "-"))) {
      out = b32 ? decode_base32(*input) : decode_base64(*input);
    }
  } else if (b == "openssl") {
    const bool base64 = has_opt(c.args, {"base64", "-base64", "-a"});
    const bool decode = has_opt(c.args, {"-d"});
    const bool file_input = has_opt(c.args, {"-in"});
    bool cipher = false;
    for (const Word& w : c.args) {
      cipher = cipher || (w.text.starts_with("-aes") || w.text.starts_with("-des") ||
                          w.text.starts_with("-chacha") || w.text.starts_with("-k") ||
                          w.text.starts_with("-pass"));
    }
    if (base64 && decode && !file_input && !cipher && input.has_value()) {
      out = decode_base64(*input);
    }
  } else if (b == "xxd") {
    const bool revert = has_short_flag(c.args, 'r') || has_opt(c.args, {"-revert"});
    const bool plain =
        has_short_flag(c.args, 'p') || has_opt(c.args, {"-ps", "-plain", "-postscript"});
    if (revert && plain && input.has_value()) {
      out = decode_hex(*input);
    }
  } else if (b == "rev") {
    if (c.args.empty() && input.has_value()) {
      std::string text;
      std::string_view rest = *input;
      while (!rest.empty()) {
        const std::size_t nl = rest.find('\n');
        std::string line(rest.substr(0, nl));
        std::reverse(line.begin(), line.end());
        text += line;
        if (nl == std::string_view::npos) {
          break;
        }
        text.push_back('\n');
        rest.remove_prefix(nl + 1);
      }
      out = std::move(text);
    }
  } else if (b == "tr") {
    if (input.has_value()) {
      if (c.args.size() == 2 && c.args[0].text == "-d") {
        const auto set = expand_tr_set(c.args[1].text);
        if (set.has_value()) {
          std::string text;
          for (const char ch : *input) {
            if (set->find(ch) == std::string::npos) {
              text.push_back(ch);
            }
          }
          out = std::move(text);
        }
      } else if (c.args.size() == 2 && !c.args[0].text.starts_with("-")) {
        const auto from = expand_tr_set(c.args[0].text);
        const auto to = expand_tr_set(c.args[1].text);
        if (from.has_value() && to.has_value() && !to->empty()) {
          std::array<char, 256> map{};
          for (std::size_t k = 0; k < map.size(); ++k) {
            map[k] = static_cast<char>(k);
          }
          for (std::size_t k = 0; k < from->size(); ++k) {
            const char target = k < to->size() ? (*to)[k] : to->back();
            map[static_cast<unsigned char>((*from)[k])] = target;
          }
          std::string text = *input;
          for (char& ch : text) {
            ch = map[static_cast<unsigned char>(ch)];
          }
          out = std::move(text);
        }
      }
    }
  }
  if (out.has_value() && out->size() > max_bytes) {
    return std::nullopt;
  }
  return out;
}

NormalizedTarget normalize_target(std::string_view text, ScriptKind kind) {
  NormalizedTarget out;
  std::string t(text);
  const auto strip = [&](std::string_view prefix) {
    if (t.starts_with(prefix)) {
      t.erase(0, prefix.size());
      if (t.empty() || t[0] != '/') {
        t.insert(t.begin(), '/');
      }
      return true;
    }
    return false;
  };
  if (kind == ScriptKind::DebianMaintainer) {
    strip("${DPKG_ROOT}");
  }
  if (kind == ScriptKind::ArchPkgbuild) {
    for (const std::string_view staging : {"${pkgdir}", "${srcdir}", "${startdir}"}) {
      if (strip(staging)) {
        out.staged = true;
        break;
      }
    }
  }
  if (t.empty() || t[0] != '/') {
    out.path = std::move(t);
    return out;
  }
  std::vector<std::string_view> parts;
  std::string_view rest = t;
  while (!rest.empty()) {
    const std::size_t slash = rest.find('/');
    const std::string_view part = rest.substr(0, slash);
    if (part == "..") {
      if (!parts.empty()) {
        parts.pop_back();
      }
    } else if (!part.empty() && part != ".") {
      parts.push_back(part);
    }
    if (slash == std::string_view::npos) {
      break;
    }
    rest.remove_prefix(slash + 1);
  }
  std::string path;
  for (const std::string_view p : parts) {
    path += '/';
    path += p;
  }
  out.path = path.empty() ? std::string("/") : path;
  return out;
}

// --- Model builder -------------------------------------------------------------------

namespace {

struct NestedRequest {
  std::string code;
  std::string how;
  std::uint32_t outer_offset{0};
  std::uint32_t depth{1};
  bool decoded{false};
  Context context{Context::TopLevel};
  std::string function;
  Env env;
  std::uint32_t command{kNone};
  // The text of `...`: the code belongs to this substitution (1.0.4).
  std::uint32_t substitution{kNone};
  // Code with values that are not known: sh -c "curl $URL | sh" (1.0.4). The
  // shell runs what those values add to it, so the command stays computed
  // code for the analyzer; what is written in the script is read as well, on
  // a budget of its own and without an error when that is not possible.
  bool partial{false};
  bool over_budget{false};  // too many before it: it is not read
};

// The nested code found so far, in the order it is read: `partial` comes
// last, so that it never takes the budget of code that is known.
struct NestedQueue {
  std::vector<NestedRequest> known;
  std::vector<NestedRequest> partial;
  // The files that the script writes and runs, one place for each: it is
  // filled when the command that runs the file is read, which says what the
  // variables are. They come after everything else (WrittenCode::command).
  std::span<const WrittenCode> files;
  std::multimap<std::uint32_t, std::size_t> runs;  // command -> index in `files`
  std::vector<std::optional<NestedRequest>> written;
};

// The text between backquotes once more: the shell removes the backslash of
// \`, \\ and \$, and of \" inside double quotes, before it reads the command.
bool has_old_style_escape(std::string_view s, bool in_double_quotes) noexcept {
  for (std::size_t i = 0; i + 1 < s.size(); ++i) {
    if (s[i] == '\\') {
      const char n = s[i + 1];
      if (n == '`' || n == '\\' || n == '$' || (n == '"' && in_double_quotes)) {
        return true;
      }
      ++i;
    }
  }
  return false;
}

std::string old_style_unescape(std::string_view s, bool in_double_quotes) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\\' && i + 1 < s.size()) {
      const char n = s[i + 1];
      if (n != '`' && n != '\\' && n != '$' && !(n == '"' && in_double_quotes)) {
        out.push_back('\\');
      }
      out.push_back(n);
      ++i;
      continue;
    }
    out.push_back(s[i]);
  }
  return out;
}

// 1.0.3: what the model needs to know, over the whole script including its
// nested code, before it may treat the variable of a `for` over a literal
// word list as holding exactly those words (see resolve_loop_eval()).
struct LoopResolution {
  std::uint32_t eval_command{kNone};  // the eval whose text was expanded per value
  std::uint32_t first_command{0};     // first command of the loop body
  std::vector<std::string> variables;
};

// A variable of an enclosing `for` loop over literal words, while its body is
// modelled.
struct LoopBinding {
  std::string name;
  std::vector<std::string> values;
  std::size_t first_command{0};     // ScriptModel::commands size when the body starts
  std::size_t first_assignment{0};  // ScriptModel::assignments size when the body starts
  std::uint32_t body_start{0};      // source offset of the body
  std::string function;
};

struct LoopFacts {
  // Any of these anywhere (outer script or nested code) revokes every
  // resolution: a DEBUG/RETURN trap can rewrite a variable before each
  // command; a nameref or an attribute (-i, -l, -u, ...) changes what is
  // stored; a changed IFS changes how unquoted expansions are split.
  bool trap{false};
  bool nameref_or_attributes{false};
  bool ifs{false};
  std::set<std::string> functions;  // a call may write the variable (dynamic scope)
  std::map<std::string, Word> aliases;  // alias NAME=VALUE (1.0.4)
  // Per function, the global variables it writes and the functions it calls;
  // per variable, every value it gets anywhere in the script (1.0.4).
  std::map<std::string, std::map<std::string, std::vector<Possible>>> effects;
  std::map<std::string, std::set<std::string>> calls;
  // The same with the functions it calls, at any depth: made at its first call.
  std::map<std::string, std::vector<std::pair<std::string, Possible>>> all_effects;
  std::map<std::string, std::vector<Possible>> values;
  std::size_t steps{0};
  std::size_t copied{0};
  std::size_t words{0};
  std::vector<LoopResolution> resolutions;
};

using Outline = std::vector<std::vector<std::uint32_t>>;

struct Pending {
  std::vector<Redirect> redirects;
  std::optional<std::string> stdin_text;
  bool stdin_dynamic{false};
};

// The words of a command that the grammar attached to the redirection in front
// of them: "sh 2>/dev/null -c 'code'" (1.0.4).
struct Trailing {
  std::vector<Word> words;
  std::vector<TSNode> nodes;
};

bool is_word_kind(NodeKind k) noexcept {
  switch (k) {
    case NodeKind::Word:
    case NodeKind::String:
    case NodeKind::RawString:
    case NodeKind::AnsiCString:
    case NodeKind::TranslatedString:
    case NodeKind::Concatenation:
    case NodeKind::SimpleExpansion:
    case NodeKind::Expansion:
    case NodeKind::CommandSubstitution:
    case NodeKind::ProcessSubstitution:
    case NodeKind::ArithmeticExpansion:
    case NodeKind::Number:
    case NodeKind::BraceExpression:
    case NodeKind::ExtglobPattern:
    case NodeKind::Regex:
      return true;
    default:
      return false;
  }
}

bool is_statement_kind(NodeKind k) noexcept {
  switch (k) {
    case NodeKind::Command:
    case NodeKind::Pipeline:
    case NodeKind::List:
    case NodeKind::RedirectedStatement:
    case NodeKind::VariableAssignment:
    case NodeKind::VariableAssignments:
    case NodeKind::DeclarationCommand:
    case NodeKind::UnsetCommand:
    case NodeKind::FunctionDefinition:
    case NodeKind::CompoundStatement:
    case NodeKind::Subshell:
    case NodeKind::IfStatement:
    case NodeKind::WhileStatement:
    case NodeKind::ForStatement:
    case NodeKind::CStyleForStatement:
    case NodeKind::CaseStatement:
    case NodeKind::NegatedCommand:
    case NodeKind::TestCommand:
    case NodeKind::Program:
      return true;
    default:
      return false;
  }
}

// Removes double-quote escapes: \$ \` \" \\ and backslash-newline.
std::string dq_unescape(std::string_view s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\\' && i + 1 < s.size()) {
      const char n = s[i + 1];
      if (n == '$' || n == '`' || n == '"' || n == '\\') {
        out.push_back(n);
        ++i;
        continue;
      }
      if (n == '\n') {
        ++i;
        continue;
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

// Text outside quotes. `obfuscated` is set when a backslash quotes a character
// that needs none ("cu\rl").
std::string word_unescape(std::string_view s, bool& obfuscated) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\\' && i + 1 < s.size()) {
      const char n = s[++i];
      if (n == '\n') {
        continue;
      }
      if (std::isalnum(static_cast<unsigned char>(n)) != 0) {
        obfuscated = true;
      }
      out.push_back(n);
      continue;
    }
    out.push_back(s[i]);
  }
  return out;
}

// Unquoted here-document body: \$ \` \\ and backslash-newline.
std::string heredoc_unescape(std::string_view s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\\' && i + 1 < s.size()) {
      const char n = s[i + 1];
      if (n == '$' || n == '`' || n == '\\') {
        out.push_back(n);
        ++i;
        continue;
      }
      if (n == '\n') {
        ++i;
        continue;
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

std::string strip_heredoc_tabs(std::string_view s) {
  std::string out;
  bool line_start = true;
  for (const char c : s) {
    if (line_start && c == '\t') {
      continue;
    }
    line_start = c == '\n';
    out.push_back(c);
  }
  return out;
}

// Every name the script may assign anywhere, in any order: assignment
// targets, for/select variables, declaration and read-style builtins, and
// NAME= inside eval arguments. ${NAME:-word} evaluates to `word` only for
// names outside this set (the script never sets them).
void collect_assigned_names(const ParsedScript& s, std::set<std::string>& out) {
  const auto add_identifiers = [&](std::string_view text) {
    std::size_t i = 0;
    while (i < text.size()) {
      const auto c = static_cast<unsigned char>(text[i]);
      if (std::isalpha(c) == 0 && c != '_') {
        ++i;
        continue;
      }
      const std::size_t start = i;
      while (i < text.size() &&
             (std::isalnum(static_cast<unsigned char>(text[i])) != 0 || text[i] == '_')) {
        ++i;
      }
      if (out.size() < kMaxAssignedNames) {
        out.emplace(text.substr(start, i - start));
      } else {
        out.emplace(kAnyName);  // too many to track: treat every name as assigned
      }
    }
  };
  bash::TreeCursor cursor(s.root());
  for (;;) {
    const TSNode node = cursor.node();
    const NodeKind kind = s.kind(node);
    if (kind == NodeKind::VariableName) {
      const TSNode parent = ts_node_parent(node);
      const NodeKind pk = ts_node_is_null(parent) ? NodeKind::Other : s.kind(parent);
      if (pk == NodeKind::VariableAssignment || pk == NodeKind::ForStatement ||
          pk == NodeKind::DeclarationCommand) {
        add_identifiers(s.text(node));
      }
    } else if (kind == NodeKind::Command) {
      const auto kids = children(node);
      std::string_view name;
      for (const Child& k : kids) {
        if (k.field != nullptr && std::string_view(k.field) == "name") {
          name = s.text(k.node);
        }
      }
      while (!name.empty() &&
             (name.front() == '\\' || name.front() == '"' || name.front() == '\'')) {
        name.remove_prefix(1);
      }
      static constexpr std::array<std::string_view, 9> kAssigning = {
          "read", "getopts", "mapfile", "readarray", "printf", "let", "eval", "wait", "local"};
      if (std::find(kAssigning.begin(), kAssigning.end(), name) != kAssigning.end()) {
        for (const Child& k : kids) {
          if (k.field != nullptr && std::string_view(k.field) == "argument") {
            add_identifiers(s.text(k.node));
          }
        }
      }
    }
    if (cursor.first_child()) {
      continue;
    }
    while (!cursor.next_sibling()) {
      if (!cursor.parent()) {
        return;
      }
    }
  }
}

// The LoopFacts visible in the source of one (outer or nested) script before
// it is modelled: function definitions, `trap`, and declarations with options.
// The builder records the same facts again on the normalised commands (so a
// quote-split `t''rap` counts too) and build_model() re-checks at the end.
void collect_loop_facts(const ParsedScript& s, LoopFacts& facts) {
  bash::TreeCursor cursor(s.root());
  for (;;) {
    const TSNode node = cursor.node();
    const NodeKind kind = s.kind(node);
    if (kind == NodeKind::FunctionDefinition) {
      for (const Child& k : children(node)) {
        if (k.field != nullptr && std::string_view(k.field) == "name" &&
            facts.functions.size() < 4096) {
          facts.functions.emplace(s.text(k.node).substr(0, 256));
        }
      }
    } else if (kind == NodeKind::Command) {
      for (const Child& k : children(node)) {
        if (k.field != nullptr && std::string_view(k.field) == "name") {
          std::string_view name = s.text(k.node);
          while (!name.empty() &&
                 (name.front() == '\\' || name.front() == '"' || name.front() == '\'')) {
            name.remove_prefix(1);
          }
          if (name == "trap") {
            facts.trap = true;
          }
        }
      }
    } else if (kind == NodeKind::DeclarationCommand) {
      for (const Child& k : children(node)) {
        if (ts_node_is_named(k.node) && s.kind(k.node) != NodeKind::VariableAssignment) {
          const std::string_view w = s.text(k.node);
          if (w.starts_with("-") || w.starts_with("+")) {
            facts.nameref_or_attributes = true;
          }
        }
      }
    }
    if (cursor.first_child()) {
      continue;
    }
    while (!cursor.next_sibling()) {
      if (!cursor.parent()) {
        return;
      }
    }
  }
}

class Builder {
 public:
  Builder(const ParsedScript& script, ScriptKind kind, const ModelLimits& limits,
          ScriptModel& model, std::vector<std::uint32_t>& subst_depth_of,
          NestedQueue& queue, const std::set<std::string>& assigned, LoopFacts& facts,
          std::uint32_t origin, std::uint32_t depth, Env env, Context context,
          std::string function, Alternative alternative, bool partial = false)
      : s_(script),
        kind_(kind),
        limits_(limits),
        m_(model),
        subst_depth_of_(subst_depth_of),
        queue_(queue),
        assigned_(assigned),
        facts_(facts),
        origin_(origin),
        depth_(depth),
        env_(std::move(env)),
        ctx_(context),
        function_(std::move(function)),
        partial_(partial),
        alternative_(alternative) {}

  void run() {
    find_writes();
    visit_body(s_.root());
  }

  // The code of substitution `index`, read from its unescaped text.
  void run_substitution(std::uint32_t index, std::uint32_t owner) {
    find_writes();
    open_substitutions_.push_back(index);
    subst_depth_ = 1;
    subst_owner_ = owner;
    std::size_t statements = 0;
    Outline shape;
    for (const Child& c : children(s_.root())) {
      if (ts_node_is_named(c.node) && kind(c.node) != NodeKind::Comment) {
        ++statements;
        shape = visit_statement(c.node);
      }
    }
    if (statements == 1 && !shape.empty() &&
        std::all_of(shape.begin(), shape.end(), [](const auto& s) { return s.size() == 1; })) {
      m_.substitutions[index].stages = shape;
    }
  }

  // A command whose words are kept elsewhere in the script; its index.
  std::uint32_t add_kept(Command c) {
    const std::uint32_t idx = reserve_command();
    if (idx != kNone) {
      c.origin = origin_;
      identify(c);
      m_.commands[idx] = std::move(c);
      derive_file_ops(idx);
      extract_nested(idx);
      read_written_files(idx);
    }
    return idx;
  }

  [[nodiscard]] const std::optional<std::string>& failure() const noexcept { return failure_; }

 private:
  // --- helpers ---------------------------------------------------------------------

  NodeKind kind(TSNode n) const noexcept { return s_.kind(n); }
  std::uint32_t start(TSNode n) const noexcept { return s_.start(n); }
  std::uint32_t end(TSNode n) const noexcept { return s_.end(n); }
  std::string_view text(TSNode n) const noexcept { return s_.text(n); }

  void limit(std::string what) {
    if (!failure_.has_value()) {
      failure_ = std::move(what);
    }
  }

  void record_literal(std::string_view value, std::uint32_t offset) {
    if (value.empty() || replaying_) {
      return;
    }
    if (m_.literals.size() >= kMaxLiterals) {
      // String rules must see every literal: fail closed instead of skipping.
      limit("more than " + std::to_string(kMaxLiterals) + " string literals");
      return;
    }
    Literal l;
    l.text = std::string(value.substr(0, limits_.max_word_bytes));
    l.offset = offset;
    l.context = ctx_;
    l.variable = assign_target_;
    l.origin = origin_;
    m_.literals.push_back(std::move(l));
  }

  void cap(Word& w) const {
    if (w.text.size() > limits_.max_word_bytes) {
      w.text.resize(limits_.max_word_bytes);
      w.is_static = false;
    }
  }

  std::uint32_t reserve_command() {
    if (m_.commands.size() >= limits_.max_commands) {
      limit("more than " + std::to_string(limits_.max_commands) + " commands");
      return kNone;
    }
    const auto idx = static_cast<std::uint32_t>(m_.commands.size());
    m_.commands.emplace_back();
    subst_depth_of_.push_back(subst_depth_);
    for (const std::uint32_t s : open_substitutions_) {
      m_.substitutions[s].commands.push_back(idx);
    }
    return idx;
  }

  std::vector<std::uint32_t> direct_since(std::size_t before) const {
    std::vector<std::uint32_t> out;
    for (std::size_t i = before; i < m_.commands.size(); ++i) {
      if (subst_depth_of_[i] == subst_depth_ && m_.commands[i].origin == origin_) {
        out.push_back(static_cast<std::uint32_t>(i));
      }
    }
    return out;
  }

  Context classify_function(std::string_view name) const noexcept {
    if (kind_ == ScriptKind::ArchPkgbuild) {
      if (name == "prepare") {
        return Context::PkgbuildPrepare;
      }
      if (name == "build") {
        return Context::PkgbuildBuild;
      }
      if (name == "check") {
        return Context::PkgbuildCheck;
      }
      if (name == "package" || name.starts_with("package_")) {
        return Context::PkgbuildPackage;
      }
      if (name == "pkgver") {
        return Context::PkgbuildPkgver;
      }
    }
    if (kind_ == ScriptKind::ArchInstall) {
      for (const std::string_view hook : {"pre_install", "post_install", "pre_upgrade",
                                          "post_upgrade", "pre_remove", "post_remove"}) {
        if (name == hook) {
          return Context::InstallHook;
        }
      }
    }
    return Context::OtherFunction;
  }

  // --- statements --------------------------------------------------------------------

  void visit_body(TSNode node) {
    for (const Child& c : children(node)) {
      if (ts_node_is_named(c.node)) {
        visit_statement(c.node);
      }
    }
  }

  Outline visit_statement(TSNode node) {
    if (failure_.has_value()) {
      return {};
    }
    const std::size_t before = m_.commands.size();
    switch (kind(node)) {
      case NodeKind::Command: {
        const auto attached = take_attachment(node);
        const std::uint32_t idx =
            visit_command(node, attached.has_value() ? attached->pending : nullptr,
                          attached.has_value() ? attached->trailing : nullptr);
        return idx == kNone ? Outline{} : Outline{{idx}};
      }
      case NodeKind::Pipeline:
        return visit_pipeline(node);
      case NodeKind::RedirectedStatement:
        return visit_redirected(node);
      case NodeKind::VariableAssignment:
      case NodeKind::VariableAssignments: {
        // Followed by a redirection and a command, they are its environment.
        const auto attached = take_attachment(node);
        const std::size_t mark = log_.size();
        if (kind(node) == NodeKind::VariableAssignment) {
          visit_assignment(node, false);
        } else {
          for (const Child& c : children(node)) {
            if (kind(c.node) == NodeKind::VariableAssignment) {
              visit_assignment(c.node, false);
            }
          }
        }
        if (!attached.has_value()) {
          return {};
        }
        undo(mark);
        const std::uint32_t idx = visit_trailing(*attached->pending, *attached->trailing);
        return idx == kNone ? Outline{} : Outline{{idx}};
      }
      case NodeKind::DeclarationCommand:
        visit_declaration(node);
        return {};
      case NodeKind::UnsetCommand:
        for (const Child& c : children(node)) {
          if (ts_node_is_named(c.node)) {
            const Word w = eval_word(c.node);
            note_subscript(c.node, w);
            if (is_identifier(w.text)) {
              set_variable(w.text, std::string{});
              add_possible(w.text, Possible{Possible::Kind::Unset, {}});  // ${x-default}
            }
          }
        }
        return {};
      case NodeKind::FunctionDefinition:
        visit_function(node);
        return {};
      case NodeKind::Subshell: {
        const std::size_t mark = log_.size();
        visit_body(node);
        undo(mark);
        break;
      }
      case NodeKind::IfStatement:
        visit_if(node);
        break;
      case NodeKind::WhileStatement:
      case NodeKind::CStyleForStatement: {
        possible_in_loop(node);
        const std::size_t mark = log_.size();
        ++rounds_;
        visit_generic(node);
        --rounds_;
        keep_earlier_values(mark);
        break;
      }
      case NodeKind::List:
        visit_list(node);
        break;
      case NodeKind::ForStatement:
        visit_for(node);
        break;
      case NodeKind::Comment:
        return {};
      case NodeKind::Error:
        return {};  // benign shapes only (see bash::Verifier)
      default:
        visit_generic(node);
        break;
    }
    const auto direct = direct_since(before);
    return direct.empty() ? Outline{} : Outline{direct};
  }

  // Visits statements and words below a node whose own shape is not modelled
  // (if/while/case/test/arithmetic/...), so every command in it is recorded.
  void visit_generic(TSNode node) {
    for (const Child& c : children(node)) {
      if (ts_node_is_named(c.node) && !failure_.has_value()) {
        visit_child(c.node);
      }
    }
  }

  // unset 'a[$(cmd)]', [ -v 'a[$(cmd)]' ], declare 'a[$(cmd)]=x': Bash runs
  // cmd to know the element. These are no commands of the model, so the text is
  // kept as a value of `a`, for those who look for code in text.
  void note_subscript(TSNode node, const Word& w) {
    const std::size_t open = w.is_static ? w.text.find('[') : std::string::npos;
    if (open == std::string::npos || (w.text.find("$(", open) == std::string::npos &&
                                      w.text.find('`', open) == std::string::npos) ||
        m_.assignments.size() >= kMaxLiterals) {
      return;
    }
    Assignment a;
    a.name = w.text.substr(0, open);
    a.value = w;
    a.context = ctx_;
    a.offset = start(node);
    a.origin = origin_;
    m_.assignments.push_back(std::move(a));
  }

  void visit_child(TSNode node) {
    const NodeKind k = kind(node);
    if (k == NodeKind::CaseItem) {
      const std::size_t mark = log_.size();
      ++branches_;
      visit_generic(node);
      --branches_;
      keep_earlier_values(mark);
    } else if (k == NodeKind::DoGroup || k == NodeKind::ElifClause || k == NodeKind::ElseClause) {
      visit_generic(node);
    } else if (is_statement_kind(k)) {
      visit_statement(node);
    } else if (is_word_kind(k)) {
      note_subscript(node, eval_word(node));
    } else if (k == NodeKind::HeredocRedirect) {
      // A here-document outside a redirected statement: still evaluate
      // its body (command substitutions in it run) and continuations.
      Pending ignored;
      std::optional<TSNode> pipeline;
      std::vector<TSNode> tail;
      Trailing words;
      eval_heredoc(node, ignored, pipeline, tail, words);
      if (pipeline.has_value()) {
        visit_generic(*pipeline);
      }
      for (const TSNode t : tail) {
        static_cast<void>(visit_statement(t));
      }
    } else if (k != NodeKind::Comment && k != NodeKind::HeredocBody) {
      visit_generic(node);
    }
  }

  // --- assignments of the whole script (1.0.4) --------------------------------------------------

  // Every node below `root`, in the order of the text.
  template <typename F>
  static void each_node(TSNode root, F&& f) {
    bash::TreeCursor cursor(root);
    for (;;) {
      f(cursor.node());
      if (cursor.first_child()) {
        continue;
      }
      while (!cursor.next_sibling()) {
        if (!cursor.parent()) {
          return;
        }
      }
    }
  }

  // Fills writes_, and tells facts_ what this script and its functions write.
  void find_writes() {
    struct Body {
      std::string name;
      std::uint32_t first{0};
      std::uint32_t last{0};
      std::set<std::string> locals;
    };
    std::vector<Body> bodies;
    std::vector<std::size_t> open;  // bodies around the current node
    std::vector<Call> calls;
    replaying_ = true;
    each_node(s_.root(), [&](TSNode node) {
      while (!open.empty() && bodies[open.back()].last <= start(node)) {
        open.pop_back();
      }
      const NodeKind k = kind(node);
      if (k == NodeKind::FunctionDefinition) {
        for (const Child& c : children(node)) {
          if (c.field != nullptr && std::strcmp(c.field, "name") == 0) {
            open.push_back(bodies.size());
            bodies.push_back(
                Body{std::string(text(c.node).substr(0, 256)), start(node), end(node), {}});
          }
        }
      } else if (k == NodeKind::VariableAssignment) {
        find_assignment(node);
      } else if (k == NodeKind::ForStatement) {
        for (const Child& c : children(node)) {
          if (kind(c.node) == NodeKind::VariableName) {
            writes_.push_back(Write{start(c.node), std::string(text(c.node)), Possible{}});
          }
        }
      } else if (k == NodeKind::Command) {
        find_command(node, calls);
      } else if (k == NodeKind::DeclarationCommand && !open.empty() &&
                 !text(node).starts_with("export") && !text(node).starts_with("readonly")) {
        for (const Child& c : children(node)) {
          bodies[open.back()].locals.insert(declared_name(c.node));
        }
      }
    });
    replaying_ = false;
    std::stable_sort(writes_.begin(), writes_.end(), before<Write>);
    for (const Write& w : writes_) {
      keep(facts_.values[w.name], w.value);
    }
    if (!bodies.empty()) {
      facts_.all_effects.clear();
    }
    for (const Body& body : bodies) {
      std::map<std::string, std::vector<Possible>>& effects = facts_.effects[body.name];
      for (auto w = std::lower_bound(writes_.begin(), writes_.end(), Write{body.first, {}, {}},
                                     before<Write>);
           w != writes_.end() && w->offset < body.last; ++w) {
        ++facts_.steps;
        if (body.locals.count(w->name) == 0) {
          keep(effects[w->name], w->value);
        }
      }
      for (auto c = std::lower_bound(calls.begin(), calls.end(), Call{body.first, {}},
                                     before<Call>);
           c != calls.end() && c->offset < body.last; ++c) {
        ++facts_.steps;
        facts_.calls[body.name].insert(c->name);
      }
    }
  }

  template <typename T>
  static bool before(const T& a, const T& b) noexcept {
    return a.offset < b.offset;
  }

  static void keep(std::vector<Possible>& values, const Possible& value) {
    if (std::find(values.begin(), values.end(), value) != values.end()) {
      return;
    }
    if (values.size() <= kMaxOthers) {
      values.push_back(value);
    } else {
      values.back() = Possible{};
    }
  }

  std::string declared_name(TSNode node) const {
    for (const Child& c : children(node)) {
      if (kind(c.node) == NodeKind::VariableName) {
        return std::string(text(c.node));
      }
    }
    return std::string(text(node).substr(0, 256));
  }

  void find_assignment(TSNode node) {
    std::string name;
    std::optional<TSNode> value;
    bool plain = true;  // no subscript, no "+=", no array
    for (const Child& c : children(node)) {
      const NodeKind k = kind(c.node);
      if (k == NodeKind::VariableName) {
        name = std::string(text(c.node));
      } else if (k == NodeKind::Subscript) {
        name = declared_name(c.node);
        plain = false;
      } else if (is_word_kind(k)) {
        value = c.node;
      } else if (text(c.node) != "=") {
        plain = false;
      }
    }
    Possible known;
    if (plain && !value.has_value()) {
      known = Possible{Possible::Kind::Known, {}};
    } else if (plain && is_literal_word(*value)) {
      known = Possible{Possible::Kind::Known, eval_word(*value).text};
    }
    writes_.push_back(Write{start(node), std::move(name), std::move(known)});
  }

  // read, printf -v and the like; calls of functions of the script.
  void find_command(TSNode node, std::vector<Call>& calls) {
    std::string name;
    std::vector<std::string_view> words;
    for (const Child& c : children(node)) {
      if (kind(c.node) == NodeKind::CommandName) {
        name = std::string(text(c.node).substr(0, 256));
      } else if (!name.empty() && is_word_kind(kind(c.node))) {
        words.push_back(text(c.node));
      }
    }
    if (facts_.functions.count(name) != 0) {
      calls.push_back(Call{start(node), name});
    }
    if (is_variable_writer(name)) {
      for (const std::string_view w : words) {
        if (is_identifier(w)) {
          writes_.push_back(Write{start(node), std::string(w), Possible{}});
        }
      }
    }
  }

  static bool is_variable_writer(std::string_view name) noexcept {
    return name == "read" || name == "mapfile" || name == "readarray" || name == "getopts" ||
           name == "printf";
  }

  // Variables a command changes without an assignment.
  void note_written(const Command& c) {
    if (facts_.effects.count(c.name.text) != 0) {
      call_function(c.name.text);
    } else if (c.base == "eval" && all_static(c.args)) {
      std::string code;
      for (const Word& w : c.args) {
        code += w.text + " ";
      }
      note_assignments(code);
    } else if (c.base == "printf") {
      for (std::size_t i = 0; i + 1 < c.args.size() && c.args[i].text.starts_with("-v"); ++i) {
        const bool attached = c.args[i].text.size() > 2;
        const std::string name = attached ? c.args[i].text.substr(2) : c.args[i + 1].text;
        Command plain = c;
        plain.args.erase(plain.args.begin(),
                         plain.args.begin() + static_cast<std::ptrdiff_t>(attached ? i + 1 : i + 2));
        add_possible(name, possible(static_stdout(plain, std::nullopt, limits_.max_static_output)));
        break;
      }
    } else if (is_variable_writer(c.base)) {
      std::vector<std::string> names;
      for (const Word& w : c.args) {
        if (is_identifier(w.text)) {
          names.push_back(w.text);
        }
      }
      // read x <<E: the first line, without the blanks around it.
      Possible value;
      if (c.base == "read" && names.size() == 1 && c.stdin_text.has_value()) {
        const std::string line = c.stdin_text->substr(0, c.stdin_text->find('\n'));
        const std::size_t first = std::min(line.find_first_not_of(" \t"), line.size());
        const std::size_t last = line.find_last_not_of(" \t");
        value = Possible{Possible::Kind::Known,
                         last == std::string::npos ? std::string{}
                                                   : line.substr(first, last + 1 - first)};
      }
      for (const std::string& name : names) {
        add_possible(name, value);
      }
    }
  }

  void call_function(const std::string& name) {
    const auto [entry, first] = facts_.all_effects.try_emplace(name);
    if (first) {
      std::vector<std::string> todo{name};
      std::set<std::string> seen;
      while (!todo.empty() && facts_.steps <= kMaxVariableSteps) {
        const std::string f = std::move(todo.back());
        todo.pop_back();
        if (!seen.insert(f).second) {
          continue;
        }
        ++facts_.steps;
        if (const auto effects = facts_.effects.find(f); effects != facts_.effects.end()) {
          for (const auto& [variable, values] : effects->second) {
            facts_.steps += values.size();
            for (const Possible& value : values) {
              entry->second.emplace_back(variable, value);
            }
          }
        }
        if (const auto calls = facts_.calls.find(f); calls != facts_.calls.end()) {
          todo.insert(todo.end(), calls->second.begin(), calls->second.end());
        }
      }
    }
    ++facts_.steps;
    if (facts_.steps > kMaxVariableSteps) {
      limit("too many values of variables");
      return;
    }
    for (const auto& [variable, value] : entry->second) {
      add_possible(variable, value);
    }
  }

  // NAME=word in code that is modelled later: eval 'c=curl'.
  void note_assignments(std::string_view code) {
    for (std::size_t eq = code.find('='); eq != std::string_view::npos; eq = code.find('=', eq + 1)) {
      std::size_t from = eq;
      while (from > 0 && (std::isalnum(static_cast<unsigned char>(code[from - 1])) != 0 ||
                          code[from - 1] == '_')) {
        --from;
      }
      const std::string name(code.substr(from, eq - from));
      if (!is_identifier(name)) {
        continue;
      }
      const std::size_t stop = std::min(code.find_first_of(" \t\n;|&()<>", eq + 1), code.size());
      const std::string_view value = code.substr(eq + 1, stop - eq - 1);
      const bool plain = value.find_first_of("$`\\\"'*?[{~") == std::string_view::npos;
      add_possible(name, plain ? Possible{Possible::Kind::Known, std::string(value)} : Possible{});
    }
  }

  // --- branches and loops (1.0.4) -------------------------------------------------------------
  //
  // The model follows the text: after "c=curl; if x; then c=true; fi", $c is
  // "true". What it can be instead is kept with the variable, and further
  // models of the script use those values (ScriptModel::alternatives).

  void remember(const std::string& name) {
    const auto it = env_.find(name);
    log_.push_back(Change{name, it == env_.end() ? std::nullopt : std::optional(it->second)});
  }

  void set_variable(const std::string& name, std::optional<std::string> value) {
    remember(name);
    if (const auto ref = references_.find(name); ref != references_.end()) {
      add_possible(ref->second, possible(value));  // declare -n
    }
    env_[name] = Variable{std::move(value), {}, true};
  }

  void add_possible(const std::string& name, Possible value) {
    if (++facts_.steps > kMaxVariableSteps) {
      limit("too many values of variables");
      return;
    }
    const auto it = env_.find(name);
    if (it != env_.end()) {
      const Variable& v = it->second;
      if ((value.kind == Possible::Kind::Known && v.value == value.value) ||
          (value.kind == Possible::Kind::Unknown && !v.value.has_value()) ||
          std::find(v.others.begin(), v.others.end(), value) != v.others.end()) {
        return;
      }
    }
    remember(name);
    std::vector<Possible>& others = env_[name].others;
    if (others.size() < kMaxOthers) {
      others.push_back(std::move(value));
    } else {
      others.back() = Possible{};
    }
  }

  // Forgets every change since `mark`: the end of a subshell or function.
  void undo(std::size_t mark) {
    while (log_.size() > mark) {
      Change& c = log_.back();
      if (c.before.has_value()) {
        env_[c.name] = std::move(*c.before);
      } else {
        env_.erase(c.name);
      }
      log_.pop_back();
    }
  }

  // The code since `mark` may not have run: what the variables it changed
  // held before is still possible.
  void keep_earlier_values(std::size_t mark) {
    const std::size_t last = log_.size();
    std::set<std::string> seen;
    for (std::size_t i = mark; i < last; ++i) {
      if (!seen.insert(log_[i].name).second) {
        continue;
      }
      const std::string name = log_[i].name;
      const std::optional<Variable> before = log_[i].before;
      if (!before.has_value() || !before->assigned) {
        add_possible(name, Possible{Possible::Kind::Unset, {}});
      } else {
        add_possible(name, possible(before->value));
      }
      for (std::size_t k = 0; before.has_value() && k < before->others.size(); ++k) {
        add_possible(name, before->others[k]);
      }
    }
  }

  // Values assigned further down in a loop are there in its next round.
  void possible_in_loop(TSNode node) {
    const std::uint32_t stop = end(node);
    for (auto it = std::lower_bound(writes_.begin(), writes_.end(), start(node),
                                    [](const Write& w, std::uint32_t at) { return w.offset < at; });
         it != writes_.end() && it->offset < stop; ++it) {
      add_possible(it->name, it->value);
    }
  }

  // if / elif: the condition always runs, each branch only sometimes.
  void visit_if(TSNode node) {
    std::optional<std::size_t> branch;
    for (const Child& c : children(node)) {
      if (failure_.has_value()) {
        return;
      }
      const NodeKind k = kind(c.node);
      if (!ts_node_is_named(c.node)) {
        if (text(c.node) == "then") {
          branch = log_.size();
          ++branches_;
        }
        continue;
      }
      if (k != NodeKind::ElifClause && k != NodeKind::ElseClause) {
        visit_child(c.node);
        continue;
      }
      if (branch.has_value()) {
        keep_earlier_values(*branch);
        branch.reset();
        --branches_;
      }
      const std::size_t mark = log_.size();
      ++branches_;
      if (k == NodeKind::ElifClause) {
        visit_if(c.node);
      } else {
        visit_generic(c.node);
      }
      --branches_;
      keep_earlier_values(mark);
    }
    if (branch.has_value()) {
      keep_earlier_values(*branch);
      --branches_;
    }
  }

  // a && b, a || b
  void visit_list(TSNode node) {
    bool first = true;
    for (const Child& c : children(node)) {
      if (!ts_node_is_named(c.node) || failure_.has_value()) {
        continue;
      }
      const std::size_t mark = log_.size();
      branches_ += first ? 0 : 1;
      visit_child(c.node);
      if (!first) {
        --branches_;
        keep_earlier_values(mark);
      }
      first = first && kind(c.node) == NodeKind::Comment;
    }
  }

  void visit_for(TSNode node) {
    // 1.0.3: `for NAME in WORD...` over literal words binds NAME to those
    // words while the body is modelled (see resolve_loop_eval()).
    std::string variable;
    bool is_for = false;
    bool literal = true;
    std::vector<std::string> values;
    std::vector<Word> words;
    possible_in_loop(node);
    const std::size_t mark = log_.size();
    for (const Child& c : children(node)) {
      if (!ts_node_is_named(c.node)) {
        is_for = is_for || text(c.node) == "for";
        continue;
      }
      const NodeKind k = kind(c.node);
      if (k == NodeKind::VariableName) {
        variable = std::string(text(c.node));
        set_variable(variable, std::nullopt);
      } else if (is_word_kind(k)) {
        const Word w = eval_word(c.node);
        if (literal && w.is_static && is_literal_word(c.node) && values.size() < kMaxLoopValues) {
          values.push_back(w.text);
        } else {
          literal = false;
        }
        append_fields(w, field_separators(), words);
        words.resize(std::min(words.size(), kMaxLoopWords));
      } else if (k == NodeKind::DoGroup) {
        if (!words.empty()) {
          m_.loops.push_back(
              LoopVariable{variable, std::exchange(words, {}), start(c.node), end(c.node), function_, origin_});
        }
        const bool bind =
            is_for && literal && !values.empty() && !variable.empty() && loop_binding_allowed();
        if (bind) {
          loops_.push_back(LoopBinding{variable, values, m_.commands.size(), m_.assignments.size(),
                                       start(c.node), function_});
        }
        ++rounds_;
        visit_generic(c.node);
        --rounds_;
        if (bind) {
          loops_.pop_back();
        }
      } else if (is_statement_kind(k)) {
        visit_statement(c.node);
      } else {
        visit_generic(c.node);
      }
    }
    keep_earlier_values(mark);
  }

  void visit_function(TSNode node) {
    std::string name;
    TSNode body{};
    bool have_body = false;
    for (const Child& c : children(node)) {
      if (c.field != nullptr && std::strcmp(c.field, "name") == 0) {
        name = std::string(text(c.node));
      } else if (c.field != nullptr && std::strcmp(c.field, "body") == 0) {
        body = c.node;
        have_body = true;
      }
    }
    if (m_.functions.size() < 4096) {
      m_.functions.push_back(name.substr(0, 256));
    }
    if (facts_.functions.size() < 4096) {
      facts_.functions.insert(name.substr(0, 256));
    }
    if (!have_body) {
      return;
    }
    const std::size_t mark = log_.size();
    const Context saved_ctx = ctx_;
    const std::string saved_function = function_;
    const std::size_t branches = std::exchange(branches_, 0);
    const std::size_t rounds = std::exchange(rounds_, 0);
    if (function_.empty()) {
      function_ = name.substr(0, 256);
      ctx_ = classify_function(name);
    }
    // It runs when it is called: a global variable may have any value then.
    for (const auto& [variable, values] : facts_.values) {
      for (const Possible& value : values) {
        add_possible(variable, value);
      }
    }
    const std::size_t inner = m_.bodies.size();
    if (m_.bodies.size() < 4096) {
      m_.bodies.push_back(FunctionBody{name.substr(0, 256),
                                       static_cast<std::uint32_t>(m_.commands.size()), 0});
    }
    if (kind(body) == NodeKind::CompoundStatement) {
      visit_body(body);
    } else {
      visit_statement(body);
    }
    if (inner < m_.bodies.size()) {
      m_.bodies[inner].last = static_cast<std::uint32_t>(m_.commands.size());
    }
    undo(mark);
    ctx_ = saved_ctx;
    function_ = saved_function;
    branches_ = branches;
    rounds_ = rounds;
  }

  void visit_assignment(TSNode node, bool exported) {
    static_cast<void>(exported);
    std::string name;
    bool subscript = false;
    bool append = false;
    std::optional<TSNode> value;
    for (const Child& c : children(node)) {
      const NodeKind k = kind(c.node);
      if (k == NodeKind::VariableName && name.empty()) {
        name = std::string(text(c.node));
      } else if (k == NodeKind::Subscript) {
        subscript = true;
        for (const Child& s : children(c.node)) {
          if (kind(s.node) == NodeKind::VariableName) {
            name = std::string(text(s.node));
            break;
          }
        }
      } else if (!ts_node_is_named(c.node) && text(c.node) == "+=") {
        append = true;
      } else if (c.field != nullptr && std::strcmp(c.field, "value") == 0) {
        value = c.node;
      }
    }
    if (name.empty()) {
      return;
    }
    Assignment a;
    a.name = name.substr(0, 256);
    a.context = ctx_;
    a.offset = start(node);
    if (a.name == "IFS") {
      facts_.ifs = true;
    }
    a.origin = origin_;
    a.append = append;
    a.function = function_;
    const std::string saved_target = assign_target_;
    assign_target_ = a.name;
    if (value.has_value() && kind(*value) == NodeKind::Array) {
      a.array = true;
      std::string joined;
      bool all = true;
      for (const Child& c : children(*value)) {
        if (ts_node_is_named(c.node) && kind(c.node) != NodeKind::Comment) {
          const Word w = eval_word(c.node);
          all = all && w.is_static;
          if (!joined.empty()) {
            joined.push_back(' ');
          }
          joined += w.text;
          if (a.elements.size() >= kMaxArrayElements) {
            continue;
          }
          std::optional<std::vector<std::string>> expanded;
          if (has_unquoted_brace(text(c.node))) {
            expanded = brace_expand(w.text, kMaxBraceWords);
          }
          if (expanded.has_value() && !expanded->empty()) {
            for (std::string& e : *expanded) {
              Word x = w;
              x.text = std::move(e);
              a.elements.push_back(std::move(x));
            }
          } else {
            a.elements.push_back(w);
          }
        }
      }
      a.value.text = joined;
      a.value.is_static = all;
      set_variable(a.name, std::nullopt);  // arrays are not resolved as scalars
    } else {
      Word w = value.has_value() ? eval_word(*value) : Word{};
      if (append) {
        const std::optional<std::string> old = lookup(a.name);
        if (old.has_value() && w.is_static) {
          w.text = *old + w.text;
        } else {
          w.is_static = false;
        }
      }
      set_variable(a.name, !subscript && w.is_static ? std::optional(w.text) : std::nullopt);
      a.value = std::move(w);
    }
    assign_target_ = saved_target;
    if (m_.assignments.size() < kMaxLiterals) {
      m_.assignments.push_back(std::move(a));
    }
  }

  void visit_declaration(TSNode node) {
    bool exported = false;
    bool nameref = false;
    for (const Child& c : children(node)) {
      if (!ts_node_is_named(c.node)) {
        exported = exported || text(c.node) == "export";
        continue;
      }
      const NodeKind k = kind(c.node);
      if (k == NodeKind::VariableAssignment) {
        visit_assignment(c.node, exported);
        if (nameref) {
          for (const Child& n : children(c.node)) {
            if (kind(n.node) == NodeKind::VariableName) {
              const std::string name(text(n.node));
              const std::optional<std::string> target = lookup(name);
              if (target.has_value() && is_identifier(*target) && *target != name &&
                  references_.size() < 256) {
                references_.insert_or_assign(name, *target);
              }
              set_variable(name, std::nullopt);
              break;
            }
          }
        }
      } else if (is_word_kind(k) || k == NodeKind::VariableName) {
        const Word w = eval_word(c.node);
        note_subscript(c.node, w);
        if (w.text.starts_with("-") && w.text.find('n') != std::string::npos) {
          nameref = true;
        }
        if (w.text.starts_with("-") || w.text.starts_with("+") || !w.is_static) {
          facts_.nameref_or_attributes = true;
        }
      }
    }
  }

  Outline visit_pipeline(TSNode node) {
    const auto p = static_cast<std::uint32_t>(m_.pipelines.size());
    m_.pipelines.push_back(Pipeline{{}, start(node), kNone, 0, {}});
    Outline stages;
    std::vector<std::uint32_t> bounds;
    collect_stages(node, stages, bounds);
    finish_pipeline(p, stages, std::move(bounds));
    return stages;
  }

  // The first command of each stage goes to `bounds`.
  void collect_stages(TSNode node, Outline& stages, std::vector<std::uint32_t>& bounds) {
    for (const Child& c : children(node)) {
      if (!ts_node_is_named(c.node) || kind(c.node) == NodeKind::Comment) {
        continue;
      }
      if (kind(c.node) == NodeKind::Pipeline) {
        collect_stages(c.node, stages, bounds);
        continue;
      }
      const std::size_t mark = log_.size();
      const std::size_t before = m_.commands.size();
      bounds.push_back(static_cast<std::uint32_t>(before));
      ++pipes_;
      static_cast<void>(visit_statement(c.node));
      --pipes_;
      undo(mark);
      stages.push_back(direct_since(before));
    }
  }

  void finish_pipeline(std::uint32_t p, const Outline& stages, std::vector<std::uint32_t> bounds) {
    m_.pipelines[p].stages = stages;
    bounds.push_back(static_cast<std::uint32_t>(m_.commands.size()));
    m_.pipelines[p].bounds = std::move(bounds);
    for (std::size_t s = 0; s < stages.size(); ++s) {
      const auto stage = static_cast<std::uint32_t>(s);
      for (const std::uint32_t c : stages[s]) {
        if (m_.commands[c].pipeline == kNone) {
          m_.commands[c].pipeline = p;
          m_.commands[c].stage = stage;
          continue;
        }
        // Part of a pipeline inside this one: { a | b; } | c.
        std::uint32_t inner = m_.commands[c].pipeline;
        while (m_.pipelines[inner].parent != kNone) {
          inner = m_.pipelines[inner].parent;
        }
        if (inner != p) {
          m_.pipelines[inner].parent = p;
          m_.pipelines[inner].parent_stage = stage;
        }
      }
    }
    // Static (or statically decoded) text piped into a shell is code.
    for (std::size_t k = 1; k < stages.size(); ++k) {
      if (stages[k].size() != 1) {
        continue;
      }
      const Command& sink = m_.commands[stages[k][0]];
      if ((!shell_reads_stdin(sink) && !is_job_scheduler(sink.base)) ||
          sink.stdin_text.has_value() || sink.stdin_dynamic) {
        continue;
      }
      bool decoded = false;
      const auto code = pipeline_output(stages, k, decoded);
      if (code.has_value()) {
        enqueue(*code, std::string(decoded ? "decoded " : "") + "stdin of " + sink.base,
                stages[k][0], decoded);
      } else if (stages[k - 1].size() == 1) {
        // echo "curl $URL | sh" | sh: the text with placeholders.
        Command printer = m_.commands[stages[k - 1][0]];
        for (Word& w : printer.args) {
          w.is_static = true;
        }
        if (printer.base == "echo") {
          enqueue_partial(static_stdout(printer, std::nullopt, limits_.max_static_output).value_or(""),
                          "stdin of " + sink.base, stages[k][0]);
        }
      }
    }
  }

  // Static stdout of stages [0, k) or nullopt.
  std::optional<std::string> pipeline_output(const Outline& stages, std::size_t k,
                                             bool& decoded) const {
    std::optional<std::string> data;
    for (std::size_t s = 0; s < k; ++s) {
      if (stages[s].size() != 1) {
        return std::nullopt;
      }
      const Command& c = m_.commands[stages[s][0]];
      if (c.stdin_dynamic || facts_.functions.count(c.base) != 0) {
        return std::nullopt;  // a function of the script has that name
      }
      const std::optional<std::string> input = s == 0 ? c.stdin_text : data;
      data = static_stdout(c, input, limits_.max_static_output);
      if (!data.has_value()) {
        return std::nullopt;
      }
      decoded = decoded || is_decoder(c);
      for (const Word& w : c.args) {
        decoded = decoded || w.decoded;
      }
    }
    return data;
  }

  Outline visit_redirected(TSNode node) {
    std::optional<TSNode> body;
    std::vector<TSNode> redirects;
    for (const Child& c : children(node)) {
      if (!ts_node_is_named(c.node)) {
        continue;
      }
      const NodeKind k = kind(c.node);
      if (k == NodeKind::FileRedirect || k == NodeKind::HeredocRedirect ||
          k == NodeKind::HerestringRedirect) {
        redirects.push_back(c.node);
      } else if (!body.has_value() && k != NodeKind::Comment) {
        body = c.node;
      }
    }
    Pending pending;
    std::optional<TSNode> heredoc_pipeline;
    std::vector<TSNode> tail;
    Trailing trailing;
    for (const TSNode r : redirects) {
      if (kind(r) == NodeKind::HeredocRedirect) {
        eval_heredoc(r, pending, heredoc_pipeline, tail, trailing);
      } else {
        eval_redirect(r, pending, trailing);
      }
    }
    Outline out;
    std::uint32_t idx = kNone;
    if (body.has_value() && kind(*body) == NodeKind::Command) {
      idx = visit_command(*body, &pending, &trailing);
    } else if (!body.has_value() && !trailing.words.empty()) {
      idx = visit_trailing(pending, trailing);  // ">file cmd args"
    } else if (const auto target = trailing.words.empty() ? std::nullopt
                                                          : attachment(*body, pending, trailing);
               target.has_value()) {
      const auto outer = std::exchange(attached_, target);
      out = visit_statement(*body);  // "! x=1 2>/dev/null cmd args"
      attached_ = outer;
    } else {
      // { ...; } <<E | sh: the compound command is the first stage (1.0.4).
      const std::size_t before = m_.commands.size();
      const std::size_t mark = log_.size();
      const auto p = static_cast<std::uint32_t>(m_.pipelines.size());
      const bool piped = heredoc_pipeline.has_value();
      if (piped) {
        m_.pipelines.push_back(Pipeline{{}, start(node), kNone, 0, {}});
        ++pipes_;
      }
      if (body.has_value()) {
        out = visit_statement(*body);
      }
      if (piped) {
        --pipes_;
        undo(mark);
      }
      const auto direct = direct_since(before);
      // Redirections of a compound command apply to all of it; ">file" alone
      // creates or empties the file (1.0.4).
      for (const Redirect& r : pending.redirects) {
        add_redirect_op(r, direct.empty() ? kNone : direct.back(), std::nullopt);
      }
      if (m_.commands.size() > before && !pending.redirects.empty()) {
        for (Redirect& r : pending.redirects) {
          if (r.kind == RedirectKind::Heredoc && r.fd.value_or(0) == 0 &&
              pending.stdin_text.has_value()) {
            r.content.text = *pending.stdin_text;
          }
        }
        m_.blocks.push_back(Block{static_cast<std::uint32_t>(before),
                                  static_cast<std::uint32_t>(m_.commands.size()),
                                  pending.redirects, start(node), origin_});
      }
      if (piped) {
        Outline stages{direct};
        std::vector<std::uint32_t> bounds{static_cast<std::uint32_t>(before)};
        collect_stages(*heredoc_pipeline, stages, bounds);
        finish_pipeline(p, stages, std::move(bounds));
        out = stages;
      }
    }
    if (idx != kNone) {
      out = {{idx}};
      if (heredoc_pipeline.has_value()) {
        const auto p = static_cast<std::uint32_t>(m_.pipelines.size());
        m_.pipelines.push_back(Pipeline{{}, start(node), kNone, 0, {}});
        Outline stages{{idx}};
        std::vector<std::uint32_t> bounds{idx};
        collect_stages(*heredoc_pipeline, stages, bounds);
        finish_pipeline(p, stages, std::move(bounds));
        out = stages;
      }
    }
    for (const TSNode t : tail) {
      static_cast<void>(visit_statement(t));
    }
    return out;
  }

  // Redirections, and the words after them, that belong to a command inside
  // the statement being visited.
  struct Attachment {
    TSNode leaf;
    Pending* pending;
    Trailing* trailing;
  };

  // The last simple command of `body`, which is where Bash sees them.
  std::optional<Attachment> attachment(TSNode body, Pending& pending, Trailing& trailing) const {
    TSNode node = body;
    for (;;) {
      const NodeKind k = kind(node);
      if (k == NodeKind::Command || k == NodeKind::VariableAssignment ||
          k == NodeKind::VariableAssignments) {
        return Attachment{node, &pending, &trailing};
      }
      const std::uint32_t count = ts_node_named_child_count(node);
      if ((k != NodeKind::NegatedCommand && k != NodeKind::Pipeline && k != NodeKind::List) ||
          count == 0) {
        return std::nullopt;
      }
      node = ts_node_named_child(node, count - 1);
    }
  }

  // The attachment of `node`, taken so that nested statements do not see it.
  std::optional<Attachment> take_attachment(TSNode node) {
    if (attached_.has_value() && ts_node_eq(attached_->leaf, node)) {
      return std::exchange(attached_, std::nullopt);
    }
    return std::nullopt;
  }

  // --- commands ------------------------------------------------------------------------

  using Pieces = std::vector<TSNode>;  // the nodes that make up one word

  // The words of a command while it is put together.
  struct Draft {
    Command cmd;
    std::vector<bool> expandable;  // per argument: may hold a brace expansion
    std::vector<Pieces> nodes;     // per argument, before brace expansion
    bool expandable_name{false};
  };

  Draft begin_command(std::uint32_t offset, std::uint32_t stop) const {
    Draft d;
    d.cmd.offset = offset;
    d.cmd.end = stop;
    d.cmd.context = ctx_;
    d.cmd.function = function_;
    d.cmd.in_substitution = subst_depth_ > 0;
    d.cmd.substitution_owner = subst_owner_;
    d.cmd.origin = origin_;
    return d;
  }

  void add_argument(Draft& d, Word word, TSNode node) {
    // "/proc/`cat pid`/x": the grammar may cut a word in pieces; without a
    // blank in between they are one word for Bash (1.0.4).
    Word* previous = d.cmd.args.empty() ? &d.cmd.name : &d.cmd.args.back();
    if (word.end > word.offset && previous->end > previous->offset && previous->end == word.offset) {
      const std::uint32_t stop = word.end;
      merge(*previous, word);
      previous->end = stop;
      if (!d.nodes.empty()) {
        d.nodes.back().push_back(node);
      }
      return;
    }
    d.cmd.args.push_back(std::move(word));
    d.expandable.push_back(brace_candidate(node));
    d.nodes.push_back(Pieces{node});
  }

  // "2>/dev/null cmd args": the grammar found no command, only a redirection
  // with several words.
  std::uint32_t visit_trailing(Pending& pending, Trailing& trailing) {
    const std::uint32_t idx = reserve_command();
    if (idx == kNone) {
      return kNone;
    }
    Draft d = begin_command(start(trailing.nodes.front()), end(trailing.nodes.back()));
    d.cmd.name = std::move(trailing.words.front());
    d.expandable_name = brace_candidate(trailing.nodes.front());
    for (std::size_t i = 1; i < trailing.words.size(); ++i) {
      add_argument(d, std::move(trailing.words[i]), trailing.nodes[i]);
    }
    finish_command(idx, std::move(d), &pending);
    return idx;
  }

  std::uint32_t visit_command(TSNode node, Pending* pending, Trailing* trailing = nullptr) {
    const std::uint32_t idx = reserve_command();
    if (idx == kNone) {
      return kNone;
    }
    Draft d = begin_command(start(node), end(node));
    const std::uint32_t saved_owner = subst_owner_;
    subst_owner_ = idx;
    bool seen_name = false;
    Trailing words;  // after a redirection inside the command
    for (const Child& child : children(node)) {
      const TSNode c = child.node;
      const NodeKind k = kind(c);
      if (!ts_node_is_named(c)) {
        continue;  // operators, and the '$' of $"..." (handled with the string)
      }
      if (!seen_name && k == NodeKind::VariableAssignment) {
        // FOO=bar cmd: command-local environment.
        const std::size_t mark = log_.size();
        visit_assignment(c, false);
        undo(mark);
        continue;
      }
      if (k == NodeKind::CommandName) {
        for (const Child& n : children(c)) {
          if (ts_node_is_named(n.node)) {
            Word name = eval_word(n.node);
            if (words.words.empty()) {
              d.cmd.name = std::move(name);
              d.expandable_name = brace_candidate(n.node);
            } else {
              // ">file cmd arg": the redirection took the name with it.
              d.cmd.name = std::move(words.words.front());
              d.expandable_name = brace_candidate(words.nodes.front());
              for (std::size_t i = 1; i < words.words.size(); ++i) {
                add_argument(d, std::move(words.words[i]), words.nodes[i]);
              }
              words = Trailing{};
              add_argument(d, std::move(name), n.node);
            }
            break;
          }
        }
        seen_name = true;
        continue;
      }
      if (k == NodeKind::FileRedirect || k == NodeKind::HerestringRedirect) {
        Pending local;
        eval_redirect(c, local, words);
        d.cmd.redirects.insert(d.cmd.redirects.end(), local.redirects.begin(),
                               local.redirects.end());
        if (local.stdin_text.has_value() || local.stdin_dynamic) {
          d.cmd.stdin_text = local.stdin_text;
          d.cmd.stdin_dynamic = local.stdin_dynamic;
        }
        if (seen_name) {
          for (std::size_t i = 0; i < words.words.size(); ++i) {
            add_argument(d, std::move(words.words[i]), words.nodes[i]);
          }
          words = Trailing{};
        }
        continue;
      }
      if (is_word_kind(k)) {
        add_argument(d, eval_word(c), c);
        continue;
      }
      if (k != NodeKind::Comment) {
        visit_generic(c);
      }
    }
    subst_owner_ = saved_owner;
    if (trailing != nullptr) {
      for (std::size_t i = 0; i < trailing->words.size(); ++i) {
        add_argument(d, std::move(trailing->words[i]), trailing->nodes[i]);
      }
    }
    finish_command(idx, std::move(d), pending);
    return idx;
  }

  void finish_command(std::uint32_t idx, Draft d, Pending* pending) {
    Command& cmd = d.cmd;
    // Brace expansion of unquoted words: {curl,-s,URL} is three words.
    if (d.expandable_name) {
      if (auto words = brace_expand(cmd.name.text, kMaxBraceWords); words && !words->empty()) {
        std::vector<Word> expanded;
        for (std::string& w : *words) {
          Word x = cmd.name;
          x.text = std::move(w);
          x.unquoted.clear();
          x.obfuscated = true;
          expanded.push_back(std::move(x));
        }
        cmd.name = expanded.front();
        cmd.args.insert(cmd.args.begin(), expanded.begin() + 1, expanded.end());
        d.expandable.insert(d.expandable.begin(), expanded.size() - 1, false);
      }
    }
    std::vector<Word> args;
    for (std::size_t i = 0; i < cmd.args.size(); ++i) {
      if (i < d.expandable.size() && d.expandable[i]) {
        if (auto words = brace_expand(cmd.args[i].text, kMaxBraceWords); words && !words->empty()) {
          for (std::string& w : *words) {
            Word x = cmd.args[i];
            x.text = std::move(w);
            x.unquoted.clear();
            args.push_back(std::move(x));
          }
          continue;
        }
      }
      args.push_back(std::move(cmd.args[i]));
    }
    cmd.args = std::move(args);

    if (pending != nullptr) {
      cmd.redirects.insert(cmd.redirects.end(), pending->redirects.begin(),
                           pending->redirects.end());
      if (pending->stdin_text.has_value() || pending->stdin_dynamic) {
        cmd.stdin_text = pending->stdin_text;
        cmd.stdin_dynamic = pending->stdin_dynamic;
      }
    }
    const bool braces = d.expandable_name ||
                        std::find(d.expandable.begin(), d.expandable.end(), true) !=
                            d.expandable.end();
    const bool one_node_each = d.nodes.size() == cmd.args.size();
    split_words(cmd);
    const std::optional<Command> aliased =
        facts_.aliases.count(cmd.name.text) != 0 ? std::optional(cmd) : std::nullopt;
    identify(cmd);
    if (cmd.base == "trap") {
      facts_.trap = true;
    } else if (cmd.base == "alias") {
      define_aliases(cmd);
    } else if (cmd.base == "shift") {
      m_.shifts.push_back(Shift{idx, branches_ > 0, rounds_ > 0});
    }
    m_.commands[idx] = std::move(cmd);
    note_written(m_.commands[idx]);
    derive_file_ops(idx);
    if (!one_node_each || !resolve_loop_eval(idx, d.nodes, braces)) {
      extract_nested(idx);
    }
    read_written_files(idx);
    if (aliased.has_value()) {
      expand_alias(*aliased);
    }
  }

  // --- which program it is ---------------------------------------------------------------------

  // Finds the command behind sudo, env and the like, and its name.
  void identify(Command& c) {
    unwrap(c);
    if (c.name.pattern || !c.name.is_static) {
      name_program(c.name);
    }
    c.base = std::string(basename_of(c.name.text));
    if (c.base == "echo" || c.base == "printf") {
      note_printer(c);
    }
  }

  // /usr/bin/cur? is curl, and so are c$@url and cu${x}rl when nothing gives x
  // a value (1.0.4).
  void name_program(Word& name) const {
    const std::string text = without_unset(name.text);
    const std::string_view pattern = basename_of(text);
    if (text.empty() || std::none_of(pattern.begin(), pattern.end(), [](char c) {
          return std::isalnum(static_cast<unsigned char>(c)) != 0;
        })) {
      return;
    }
    const auto program = std::find_if(kPrograms.begin(), kPrograms.end(), [&](std::string_view p) {
      return p == pattern || (name.pattern && glob_matches(pattern, p));
    });
    if (program != kPrograms.end() && !name.text.ends_with(*program)) {
      name.text = text.substr(0, text.size() - pattern.size()) + std::string(*program);
      name.obfuscated = true;
    }
  }

  // The text without the variables that the script never sets, and without
  // arguments.
  std::string without_unset(std::string_view text) const {
    std::string out;
    std::size_t at = 0;
    for (std::size_t open = text.find("${"); open != std::string_view::npos;
         open = text.find("${", at)) {
      const std::size_t close = text.find('}', open);
      if (close == std::string_view::npos) {
        break;
      }
      const std::string name(text.substr(open + 2, close - open - 2));
      out += text.substr(at, open - at);
      at = close + 1;
      if (is_identifier(name) &&
          (assigned_.count(name) != 0 || assigned_.count(std::string(kAnyName)) != 0)) {
        out += text.substr(open, at - open);
      }
    }
    return out + std::string(text.substr(at));
  }

  // The model shows what echo and printf print in Bash. In dash, the /bin/sh of
  // Debian, echo reads escapes without -e, \NNN among them, and neither knows
  // \xHH. A script has another model when that may matter: the text goes
  // somewhere and names a program (1.0.4).
  void note_printer(Command& c) {
    c.dash = alternative_.dash;
    if (kind_ != ScriptKind::DebianMaintainer || m_.dash_differs ||
        std::none_of(c.args.begin(), c.args.end(),
                     [](const Word& w) { return w.text.find('\\') != std::string::npos; }) ||
        (function_.empty() && pipes_ == 0 && !c.in_substitution && origin_ == kNone &&
         c.redirects.empty())) {
      return;
    }
    Command printer = c;
    for (Word& w : printer.args) {
      w.is_static = true;
    }
    const auto text = [&](bool dash) {
      printer.dash = dash;
      return static_stdout(printer, std::nullopt, limits_.max_static_output);
    };
    const std::optional<std::string> bash = text(false);
    if (c.base == "echo") {  // that dash prints "-e" as well does not matter
      std::erase_if(printer.args, [](const Word& w) { return w.text == "-e" || w.text == "-ne"; });
    }
    const std::optional<std::string> dash = text(true);
    m_.dash_differs = bash != dash && (!dash.has_value() || names_a_program(*dash));
  }

  static bool names_a_program(std::string_view text) {
    const auto in_name = [](char c) {
      return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '-' || c == '.' || c == '_';
    };
    for (std::size_t i = 0; i < text.size();) {
      std::size_t end = i;
      while (end < text.size() && in_name(text[end])) {
        ++end;
      }
      if (is_known_program(text.substr(i, end - i))) {
        return true;
      }
      i = end + 1;
    }
    return false;
  }

  // --- field splitting (1.0.4) ----------------------------------------------------------------
  //
  // What an expansion outside double quotes gives is as many words as blanks
  // make of it, or none: with c='curl -s URL', $c runs curl.

  void split_words(Command& cmd) {
    const auto splits = [](const Word& w) { return !w.unquoted.empty(); };
    if (!splits(cmd.name) && std::none_of(cmd.args.begin(), cmd.args.end(), splits)) {
      return;
    }
    const std::string separators = field_separators();
    std::vector<Word> words;
    append_fields(cmd.name, separators, words);
    for (const Word& w : cmd.args) {
      append_fields(w, separators, words);
    }
    facts_.words += words.size();
    if (facts_.words > kMaxSplitWords) {
      limit("more than " + std::to_string(kMaxSplitWords) + " words of split values");
      return;
    }
    if (words.empty()) {
      cmd.name.text.clear();
      cmd.name.unquoted.clear();
      cmd.args.clear();
      return;
    }
    cmd.name = std::move(words.front());
    cmd.args.assign(std::make_move_iterator(words.begin() + 1),
                    std::make_move_iterator(words.end()));
  }

  // The value of IFS; blanks when it is not set or not known.
  std::string field_separators() {
    const auto known = env_.find("IFS");
    const bool unset =
        known != env_.end() &&
        std::any_of(known->second.others.begin(), known->second.others.end(),
                    [](const Possible& p) { return p.kind == Possible::Kind::Unset; });
    const std::optional<std::string> value = lookup("IFS");
    return !value.has_value() || (value->empty() && unset) ? std::string(kBlanks) : *value;
  }

  static void append_fields(const Word& w, std::string_view separators, std::vector<Word>& out) {
    if (w.unquoted.empty() || (w.text.starts_with("${") && w.text.find('}') + 1 == w.text.size())) {
      out.push_back(w);  // nothing to split, or one value that is not known
      return;
    }
    std::string field;
    bool open = false;
    const auto close = [&] {
      if (open) {
        Word f = w;
        f.text = std::exchange(field, {});
        f.unquoted.clear();
        out.push_back(std::move(f));
        open = false;
      }
    };
    std::size_t at = 0;
    const auto keep = [&](std::size_t to) {
      if (to > at) {
        field.append(w.text, at, to - at);
        open = true;
        at = to;
      }
    };
    for (const auto& [first, last] : w.unquoted) {
      keep(std::min<std::size_t>(first, w.text.size()));
      for (; at < std::min<std::size_t>(last, w.text.size()); ++at) {
        if (separators.find(w.text[at]) != std::string_view::npos) {
          close();
        } else {
          field.push_back(w.text[at]);
          open = true;
        }
      }
    }
    keep(w.text.size());
    close();
  }

  // --- aliases (1.0.4) ----------------------------------------------------------------------
  //
  // dash expands them in scripts, and so does Bash as "sh"; Bash under its
  // own name does not. The model has the command as written and, next to it,
  // the command with the alias expanded.

  void define_aliases(const Command& c) {
    for (const Word& w : c.args) {
      const std::size_t eq = w.text.find('=');
      if (eq == std::string::npos || eq == 0 || facts_.aliases.size() >= 256) {
        continue;
      }
      Word value = w;
      value.text = w.text.substr(eq + 1);
      const std::string name = w.text.substr(0, eq);
      facts_.functions.insert(name);  // what `name` prints is not known any more
      facts_.aliases.insert_or_assign(name, std::move(value));
    }
  }

  // The words of "grep -q" or "printf '%s\n'"; nullopt when the text is more
  // than one simple command.
  static std::optional<std::vector<std::string>> simple_words(std::string_view text) {
    std::vector<std::string> words;
    bool inside = false;
    char quote = 0;
    for (const char c : text) {
      if (quote != 0) {
        if (c == quote) {
          quote = 0;
        } else if (quote == '"' && (c == '$' || c == '`' || c == '\\')) {
          return std::nullopt;
        } else {
          words.back().push_back(c);
        }
        continue;
      }
      if (c == ' ' || c == '\t') {
        inside = false;
        continue;
      }
      if (std::string_view("\n;|&<>()$`\\*?[{~#!").find(c) != std::string_view::npos) {
        return std::nullopt;
      }
      if (!inside) {
        words.emplace_back();
        inside = true;
      }
      if (c == '\'' || c == '"') {
        quote = c;
      } else {
        words.back().push_back(c);
      }
    }
    return quote == 0 && !words.empty() ? std::optional(std::move(words)) : std::nullopt;
  }

  // Adds the command that `command` is when its name is an alias.
  void expand_alias(Command command) {
    for (int round = 0; round < 4; ++round) {
      const auto found = command.name.text.empty() ? facts_.aliases.end()
                                                   : facts_.aliases.find(command.name.text);
      if (found == facts_.aliases.end()) {
        break;
      }
      const auto words = found->second.is_static ? simple_words(found->second.text) : std::nullopt;
      if (!words.has_value()) {
        expand_complex_alias(command, found->second);
        return;
      }
      std::vector<Word> args;
      for (std::size_t i = 1; i < words->size(); ++i) {
        Word w = command.name;
        w.text = (*words)[i];
        args.push_back(std::move(w));
      }
      args.insert(args.end(), command.args.begin(), command.args.end());
      const bool same = words->front() == command.name.text;
      command.name.text = words->front();
      command.args = std::move(args);
      if (same) {
        break;  // alias grep='grep -q'
      }
    }
    const std::uint32_t idx = reserve_command();
    if (idx == kNone) {
      return;
    }
    identify(command);
    m_.commands[idx] = std::move(command);
    derive_file_ops(idx);
    extract_nested(idx);
  }

  void expand_complex_alias(const Command& c, Word code) {
    for (const Word& w : c.args) {
      code.is_static = code.is_static && w.is_static;
      code.text += " ";
      if (!w.is_static) {
        code.text += w.text;
        continue;
      }
      code.text += "'";
      for (const char ch : w.text) {
        code.text += ch == '\'' ? std::string("'\\''") : std::string(1, ch);
      }
      code.text += "'";
    }
    const std::uint32_t idx = reserve_command();
    if (idx != kNone) {
      m_.commands[idx] = c;
      m_.commands[idx].args.clear();
      enqueue_code(code, "alias " + c.name.text, idx);
    }
  }

  // --- static loop values (1.0.3) -----------------------------------------------------------

  // True when the raw text of a word has '*', '?', '[', '{' or a leading '~'
  // outside quotes and escapes: bash would expand it (pathname, brace or
  // tilde expansion), so its value is not the literal text.
  static bool has_unquoted_expansion_char(std::string_view raw) noexcept {
    enum class Q : std::uint8_t { None, Single, Double, AnsiC };
    Q q = Q::None;
    for (std::size_t i = 0; i < raw.size(); ++i) {
      const char c = raw[i];
      switch (q) {
        case Q::Single:
          if (c == '\'') {
            q = Q::None;
          }
          continue;
        case Q::AnsiC:
          if (c == '\\') {
            ++i;
          } else if (c == '\'') {
            q = Q::None;
          }
          continue;
        case Q::Double:
          if (c == '\\') {
            ++i;
          } else if (c == '"') {
            q = Q::None;
          }
          continue;
        case Q::None:
          break;
      }
      if (c == '\\') {
        ++i;
      } else if (c == '$' && i + 1 < raw.size() && raw[i + 1] == '\'') {
        q = Q::AnsiC;
        ++i;
      } else if (c == '\'') {
        q = Q::Single;
      } else if (c == '"') {
        q = Q::Double;
      } else if (c == '*' || c == '?' || c == '[' || c == '{' || (c == '~' && i == 0)) {
        return true;
      }
    }
    return false;
  }

  // A word made only of literal text: no parameter, command, process or
  // arithmetic expansion anywhere inside, and nothing bash would expand.
  bool is_literal_word(TSNode node) const {
    bash::TreeCursor cursor(node);
    for (;;) {
      const TSNode n = cursor.node();
      if (ts_node_is_named(n)) {
        switch (kind(n)) {
          case NodeKind::Word:
          case NodeKind::RawString:
          case NodeKind::String:
          case NodeKind::StringContent:
          case NodeKind::Concatenation:
          case NodeKind::AnsiCString:
          case NodeKind::Number:
            break;
          default:
            if (!is_literal_leaf(n)) {
              return false;
            }
            break;
        }
      }
      if (cursor.first_child()) {
        continue;
      }
      for (;;) {
        // Never step to a sibling of `node` itself: the cursor may.
        if (ts_node_eq(cursor.node(), node)) {
          return !has_unquoted_expansion_char(text(node));
        }
        if (cursor.next_sibling()) {
          break;
        }
        if (!cursor.parent()) {
          return !has_unquoted_expansion_char(text(node));
        }
      }
    }
  }

  // tree-sitter-bash gives a leading-dash argument ("-f") a hidden
  // test_operator child; it is literal text like the word around it.
  static bool is_literal_leaf(TSNode n) noexcept {
    return ts_node_child_count(n) == 0 && std::strcmp(ts_node_type(n), "test_operator") == 0;
  }

  // An eval argument whose value can be recomputed without side effects:
  // literal text, strings and parameter expansions that neither assign
  // (${X=..}, ${X:=..}) nor read indirectly (${!X}) nor index (${A[i]}).
  // Adds the names it expands to `refs`.
  bool is_replayable_word(TSNode node, std::set<std::string>& refs) const {
    bash::TreeCursor cursor(node);
    for (;;) {
      const TSNode n = cursor.node();
      if (ts_node_is_named(n)) {
        switch (kind(n)) {
          case NodeKind::Word:
          case NodeKind::RawString:
          case NodeKind::String:
          case NodeKind::StringContent:
          case NodeKind::Concatenation:
          case NodeKind::AnsiCString:
          case NodeKind::Number:
          case NodeKind::SimpleExpansion:
            break;
          case NodeKind::Expansion: {
            const std::string_view t = text(n);
            if (t.find('=') != std::string_view::npos || t.starts_with("${!")) {
              return false;
            }
            break;
          }
          case NodeKind::VariableName:
            refs.emplace(text(n));
            break;
          default:
            if (!is_literal_leaf(n)) {
              return false;
            }
            break;
        }
      }
      if (cursor.first_child()) {
        continue;
      }
      for (;;) {
        if (ts_node_eq(cursor.node(), node)) {
          return true;
        }
        if (cursor.next_sibling()) {
          break;
        }
        if (!cursor.parent()) {
          return true;
        }
      }
    }
  }

  // Nothing in the script so far rules out binding loop variables: no trap,
  // no nameref or attribute declaration, IFS never assigned. PKGBUILD evals
  // keep their split-package template handling.
  bool loop_binding_allowed() const {
    return kind_ != ScriptKind::ArchPkgbuild && !facts_.trap && !facts_.nameref_or_attributes &&
           !facts_.ifs && assigned_.count("IFS") == 0 && assigned_.count(std::string(kAnyName)) == 0;
  }

  // Builtins (and eval/source) that can write a shell variable without an
  // assignment the model records.
  static bool writes_variables(const Command& c) {
    static constexpr std::array<std::string_view, 17> kWriters = {
        "read",     "readarray", "mapfile", "getopts", "let",    "wait",
        "local",    "declare",   "typeset", "export",  "readonly", "unset",
        "eval",     "source",    ".",       "trap",    "coproc"};
    if (std::find(kWriters.begin(), kWriters.end(), c.base) != kWriters.end()) {
      return true;
    }
    if (c.base == "printf") {
      return std::any_of(c.args.begin(), c.args.end(),
                         [](const Word& w) { return !w.is_static || w.text.starts_with("-v"); });
    }
    return false;
  }

  // The binding still describes the variable when command `idx` runs: same
  // function scope, still unknown to the flow-insensitive environment (an
  // ${X:=..} or unset would have given it a value), no assignment and no
  // command that may write variables in the body before it, and no
  // arithmetic command, coprocess or assigning expansion in that source.
  bool binding_holds(const LoopBinding& b, std::uint32_t idx) const {
    if (b.function != function_) {
      return false;
    }
    const auto it = env_.find(b.name);
    if (it == env_.end() || it->second.value.has_value()) {
      return false;
    }
    for (std::size_t a = b.first_assignment; a < m_.assignments.size(); ++a) {
      if (m_.assignments[a].name == b.name) {
        return false;
      }
    }
    for (std::size_t k = b.first_command; k < idx && k < m_.commands.size(); ++k) {
      const Command& p = m_.commands[k];
      if (writes_variables(p) || facts_.functions.count(p.base) != 0) {
        return false;
      }
    }
    const std::uint32_t at = m_.commands[idx].offset;
    if (at < b.body_start) {
      return false;
    }
    const std::string_view body = s_.source().substr(b.body_start, at - b.body_start);
    return body.find("((") == std::string_view::npos &&
           body.find("coproc") == std::string_view::npos &&
           body.find("${" + b.name + "=") == std::string_view::npos &&
           body.find("${" + b.name + ":=") == std::string_view::npos;
  }

  // 1.0.3. `for f in modules.dep modules.\*.bin ...; do eval rm -f /lib/modules/$version/$f;
  // done` (the purge step of the Debian kernel's postrm): inside the body the
  // variable holds one of the literal words, so eval runs one of a few static
  // texts. Each text is parsed and analysed as nested code (Origin::how ==
  // kLoopEval), with every rule, instead of the eval being reported as
  // computed text. Only when the command is eval itself (no wrapper, no brace
  // expansion), its arguments are replayable words, every variable they
  // expand is static or bound by an enclosing loop of the same scope and
  // binding_holds(), and the texts fit kMaxLoopCombinations and the nested
  // budget. build_model() revokes the result when the complete model shows a
  // reason against it (see LoopFacts).
  bool resolve_loop_eval(std::uint32_t idx, const std::vector<Pieces>& nodes, bool braces) {
    if (loops_.empty() || braces || !loop_binding_allowed()) {
      return false;
    }
    const Command& c = m_.commands[idx];
    if (c.base != "eval" || !c.wrappers.empty() || c.args.empty() || all_static(c.args)) {
      return false;
    }
    std::set<std::string> refs;
    for (const Pieces& word : nodes) {
      for (const TSNode n : word) {
        if (!is_replayable_word(n, refs)) {
          return false;
        }
      }
    }
    std::vector<const LoopBinding*> bound;
    for (const std::string& r : refs) {
      for (auto it = loops_.rbegin(); it != loops_.rend(); ++it) {
        if (it->name == r) {
          bound.push_back(&*it);
          break;
        }
      }
    }
    if (bound.empty()) {
      return false;
    }
    std::size_t combinations = 1;
    std::size_t first_command = idx;
    for (const LoopBinding* b : bound) {
      if (!binding_holds(*b, idx)) {
        return false;
      }
      combinations *= b->values.size();
      if (combinations > kMaxLoopCombinations) {
        return false;
      }
      first_command = std::min(first_command, b->first_command);
    }
    if (queue_.known.size() + combinations > limits_.max_nested_scripts) {
      return false;
    }
    struct Text {
      std::string code;
      Env env;
      bool decoded;
    };
    std::vector<Text> texts;
    std::set<std::string> seen;
    const Env saved = env_;
    bool ok = true;
    for (std::size_t n = 0; n < combinations && ok; ++n) {
      std::size_t rest = n;
      for (const LoopBinding* b : bound) {
        env_[b->name] = Variable{b->values[rest % b->values.size()], {}, true};
        rest /= b->values.size();
      }
      replaying_ = true;
      std::string code;
      bool decoded = false;
      for (std::size_t a = 0; a < nodes.size(); ++a) {
        Word w;
        for (const TSNode piece : nodes[a]) {
          merge(w, eval_word(piece));
        }
        if (!w.is_static) {
          ok = false;
          break;
        }
        if (a > 0) {
          code.push_back(' ');  // eval joins its arguments with single spaces
        }
        code += w.text;
        decoded = decoded || w.decoded;
      }
      replaying_ = false;
      if (ok && seen.insert(code).second) {
        texts.push_back(Text{std::move(code), env_, decoded});
      }
    }
    env_ = saved;
    if (!ok || texts.empty()) {
      return false;
    }
    for (Text& t : texts) {
      env_ = std::move(t.env);
      enqueue(t.code, std::string(kLoopEval), idx, t.decoded);
    }
    env_ = saved;
    LoopResolution r;
    r.eval_command = idx;
    r.first_command = static_cast<std::uint32_t>(first_command);
    for (const LoopBinding* b : bound) {
      r.variables.push_back(b->name);
    }
    facts_.resolutions.push_back(std::move(r));
    return true;
  }

  // An unquoted word whose source has a brace group bash would expand.
  // True when the raw text has a brace group outside quotes and escapes
  // ("$url/x.tar.gz"{,.sig}), which bash expands inside array assignments.
  static bool has_unquoted_brace(std::string_view raw) noexcept {
    bool single = false;
    bool dbl = false;
    bool open = false;
    bool sep = false;
    for (std::size_t i = 0; i < raw.size(); ++i) {
      const char c = raw[i];
      if (c == '\\' && !single) {
        ++i;
        continue;
      }
      if (c == '\'' && !dbl) {
        single = !single;
      } else if (c == '"' && !single) {
        dbl = !dbl;
      } else if (!single && !dbl) {
        if (c == '{' && (i == 0 || raw[i - 1] != '$')) {
          open = true;
          sep = false;
        } else if (open && (c == ',' || (c == '.' && i + 1 < raw.size() && raw[i + 1] == '.'))) {
          sep = true;
        } else if (open && c == '}' && sep) {
          return true;
        }
      }
    }
    return false;
  }

  bool brace_candidate(TSNode node) const {
    const NodeKind k = kind(node);
    if (k != NodeKind::Word && k != NodeKind::Concatenation && k != NodeKind::BraceExpression) {
      return false;
    }
    const std::string_view t = text(node);
    return t.find('{') != std::string_view::npos && t.find('}') != std::string_view::npos &&
           (t.find(',') != std::string_view::npos || t.find("..") != std::string_view::npos) &&
           t.find_first_of("'\"\\$`") == std::string_view::npos;
  }

  // NAME=value, NAME+=value, NAME[...]=value
  static bool is_assignment(std::string_view word) noexcept {
    std::size_t i = 0;
    while (i < word.size() &&
           (std::isalnum(static_cast<unsigned char>(word[i])) != 0 || word[i] == '_')) {
      ++i;
    }
    if (i == 0 || std::isdigit(static_cast<unsigned char>(word[0])) != 0) {
      return false;
    }
    if (i < word.size() && word[i] == '[') {
      const std::size_t close = word.find(']', i);
      i = close == std::string_view::npos ? i : close + 1;
    }
    if (i < word.size() && word[i] == '+') {
      ++i;
    }
    return i < word.size() && word[i] == '=';
  }

  // Removes env's own options and assignments from the words of "env -S";
  // true when a command follows them.
  static bool drop_env_operands(std::vector<Word>& words) {
    std::size_t i = 0;
    while (i < words.size()) {
      const std::string& w = words[i].text;
      if (w == "-u" || w == "--unset" || w == "-C" || w == "--chdir") {
        i += 2;
      } else if ((w.size() > 1 && w[0] == '-') || w.find('=') != std::string::npos) {
        ++i;
      } else {
        break;
      }
    }
    words.erase(words.begin(),
                words.begin() + static_cast<std::ptrdiff_t>(std::min(i, words.size())));
    return !words.empty();
  }

  void unwrap(Command& c) {
    for (int round = 0; round < 8; ++round) {
      const std::string b(basename_of(c.name.text));
      std::optional<std::size_t> at;  // index of the wrapped command in args
      // Skips the wrapper's options (those listed take a value), then
      // `skip_operands` operands (timeout's DURATION, chroot's NEWROOT, ...);
      // returns the index of the wrapped command.
      const auto first_operand = [&](std::string_view short_with_value,
                                     std::initializer_list<std::string_view> long_with_value,
                                     std::size_t skip_operands) -> std::optional<std::size_t> {
        std::size_t i = 0;
        std::size_t operands = 0;
        bool options_done = false;
        while (i < c.args.size()) {
          const std::string& a = c.args[i].text;
          if (!options_done && a == "--") {
            options_done = true;
            ++i;
            continue;
          }
          if (!options_done && a.size() > 1 && a[0] == '-') {
            if (a.starts_with("--")) {
              const std::size_t eq = a.find('=');
              const std::string name =
                  a.substr(2, eq == std::string::npos ? std::string::npos : eq - 2);
              const bool takes = std::find(long_with_value.begin(), long_with_value.end(), name) !=
                                 long_with_value.end();
              i += (takes && eq == std::string::npos) ? 2 : 1;
              continue;
            }
            std::size_t step = 1;
            for (std::size_t k = 1; k < a.size(); ++k) {
              if (short_with_value.find(a[k]) != std::string_view::npos) {
                step = k + 1 == a.size() ? 2 : 1;  // value is the next word or attached
                break;
              }
            }
            i += step;
            continue;
          }
          if (operands == skip_operands) {
            return i;
          }
          ++operands;
          ++i;
        }
        return std::nullopt;
      };
      if (b == "sudo") {
        at = first_operand("ugCDhprtUT",
                           {"user", "group", "close-from", "chdir", "host", "prompt", "role",
                            "type", "other-user", "command-timeout"},
                           0);
      } else if (b == "doas") {
        at = first_operand("uC", {}, 0);
      } else if (b == "nohup" || b == "builtin" || b == "unbuffer" || b == "catchsegv" ||
                 b == "time" || b == "setsid" || b == "fakeroot" || b == "nocache" ||
                 b == "eatmydata" || b == "coproc") {
        at = first_operand("", {}, 0);
      } else if (b == "command") {
        if (has_opt(c.args, {"-v", "-V"})) {
          break;  // lookup, not execution
        }
        at = first_operand("", {}, 0);
      } else if (b == "exec") {
        at = first_operand("a", {}, 0);
      } else if (b == "nice") {
        at = first_operand("n", {"adjustment"}, 0);
      } else if (b == "ionice") {
        if (has_opt(c.args, {"-p", "-P", "-u"})) {
          break;
        }
        at = first_operand("cnt", {"class", "classdata"}, 0);
      } else if (b == "stdbuf") {
        at = first_operand("ioe", {"input", "output", "error"}, 0);
      } else if (b == "timeout") {
        at = first_operand("sk", {"signal", "kill-after"}, 1);
      } else if (b == "chrt") {
        if (has_opt(c.args, {"-p", "--pid"})) {
          break;
        }
        at = first_operand("T", {"sched-runtime", "sched-deadline", "sched-period"}, 1);
      } else if (b == "taskset") {
        if (has_opt(c.args, {"-p", "--pid"})) {
          break;
        }
        at = first_operand("", {}, 1);
      } else if (b == "chroot") {
        at = first_operand("", {"userspec", "groups"}, 1);
      } else if (b == "flock") {
        at = first_operand("wEc", {"timeout", "conflict-exit-code", "command"}, 1);
      } else if (b == "busybox") {
        at = c.args.empty() ? std::nullopt : std::optional<std::size_t>(0);
      } else if (b == "xargs") {
        at = first_operand("nIiPdaLsEeR",
                           {"max-args", "replace", "max-procs", "delimiter", "arg-file",
                            "max-lines", "max-chars", "eof"},
                           0);
      } else if (b == "runuser") {
        if (has_opt(c.args, {"-c", "--command"}) ||
            (!has_opt(c.args, {"-u"}) && !has_short_flag(c.args, 'u') &&
             std::none_of(c.args.begin(), c.args.end(),
                          [](const Word& w) { return w.text.starts_with("--user"); }))) {
          break;  // handled as nested code; without -u it is su
        }
        at = first_operand("ugG", {"user", "group", "supp-group"}, 0);
      } else if (b == "env") {
        std::size_t i = 0;
        std::vector<Word> split;
        while (i < c.args.size()) {
          const std::string& a = c.args[i].text;
          if (a == "-S" || a == "--split-string") {
            if (i + 1 < c.args.size() && c.args[i + 1].is_static) {
              for (std::string& f : split_fields(c.args[i + 1].text)) {
                Word w = c.args[i + 1];
                w.text = std::move(f);
                split.push_back(std::move(w));
              }
            }
            i += 2;
            if (drop_env_operands(split)) {
              break;  // the string names the command: the rest are its arguments
            }
            continue;
          }
          if (a.starts_with("--split-string=") || (a.starts_with("-S") && a.size() > 2)) {
            const std::string value = a.substr(a.starts_with("-S") ? 2 : 15);
            for (std::string& f : split_fields(value)) {
              Word w = c.args[i];
              w.text = std::move(f);
              split.push_back(std::move(w));
            }
            ++i;
            if (drop_env_operands(split)) {
              break;
            }
            continue;
          }
          if (a == "-u" || a == "--unset" || a == "-C" || a == "--chdir") {
            i += 2;
            continue;
          }
          if ((a.size() > 1 && a[0] == '-') || a.find('=') != std::string::npos) {
            ++i;
            continue;
          }
          break;
        }
        if (!split.empty()) {
          std::vector<Word> rest(c.args.begin() + static_cast<std::ptrdiff_t>(i), c.args.end());
          c.wrappers.push_back(b);
          c.name = split.front();
          c.name.obfuscated = true;
          c.args.assign(split.begin() + 1, split.end());
          c.args.insert(c.args.end(), rest.begin(), rest.end());
          continue;
        }
        at = i < c.args.size() ? std::optional<std::size_t>(i) : std::nullopt;
      } else {
        break;
      }
      if (b == "time" || b == "sudo") {
        // "time LC_ALL=C cmd", "sudo A=1 cmd": assignments, not the command.
        while (at.has_value() && *at < c.args.size() && is_assignment(c.args[*at].text)) {
          ++*at;
        }
      }
      if (!at.has_value() || *at >= c.args.size()) {
        break;
      }
      c.wrappers.push_back(b);
      c.name = c.args[*at];
      c.args.erase(c.args.begin(), c.args.begin() + static_cast<std::ptrdiff_t>(*at) + 1);
    }
  }

  // --- nested code -------------------------------------------------------------------------

  void enqueue(const std::string& code, std::string how, std::uint32_t command, bool decoded,
               bool partial = false) {
    std::vector<NestedRequest>& queue = partial || partial_ ? queue_.partial : queue_.known;
    if (!code.empty() && queue.size() < limits_.max_nested_scripts * 4) {
      queue.push_back(request(code, std::move(how), command, decoded, partial,
                              queue.size() >= limits_.max_nested_scripts));
    }
  }

  NestedRequest request(const std::string& code, std::string how, std::uint32_t command,
                        bool decoded, bool partial, bool over_budget) {
    NestedRequest r;
    r.over_budget = over_budget;
    r.code = code;
    r.how = std::move(how);
    r.outer_offset = origin_ != kNone    ? m_.origins[origin_].offset
                     : command == kNone ? 0
                                        : m_.commands[command].offset;
    r.depth = depth_ + 1;
    r.decoded = decoded || (origin_ != kNone && m_.origins[origin_].decoded);
    r.context = ctx_;
    r.function = function_;
    r.command = command;
    r.partial = partial || partial_;
    if (!over_budget) {
      r.env = env_;
      facts_.copied += env_.size();
      if (facts_.copied > kMaxCopiedVariables) {
        limit("too many variables for nested code");
      }
    }
    return r;
  }

  void enqueue_partial(std::string code, std::string how, std::uint32_t command) {
    if (code.size() >= limits_.max_word_bytes) {
      return;
    }
    if (const auto readable = with_unknown_values(std::move(code)); readable.has_value()) {
      enqueue(*readable, std::move(how), command, false, true);
    }
  }

  void read_written_files(std::uint32_t idx) {
    const auto [first, last] = queue_.runs.equal_range(idx);
    for (auto it = first; it != last; ++it) {
      const WrittenCode& w = queue_.files[it->second];
      queue_.written[it->second] =
          request(w.text, std::string(kWrittenFile) + w.file, idx, false, w.partial,
                  it->second >= limits_.max_nested_scripts);
    }
  }

  void enqueue_code(const Word& code, std::string how, std::uint32_t command) {
    if (code.is_static) {
      enqueue(code.text, std::move(how), command, code.decoded);
    } else {
      enqueue_partial(code.text, std::move(how), command);
    }
  }

  void extract_nested(std::uint32_t idx) {
    const Command& c = m_.commands[idx];
    const auto any_decoded = [&](const std::vector<Word>& words) {
      return std::any_of(words.begin(), words.end(), [](const Word& w) { return w.decoded; });
    };
    if (c.base == "eval" && kind_ == ScriptKind::ArchPkgbuild && !c.args.empty() &&
        !all_static(c.args)) {
      // eval "package_${_pkgname}() { _package ${_lang}; }" generates the
      // functions of split packages. Analyse the template with unresolved
      // parameters replaced by their names.
      std::string code;
      for (const Word& w : c.args) {
        if (!code.empty()) {
          code.push_back(' ');
        }
        code += w.text;
      }
      std::string tmpl;
      for (std::size_t i = 0; i < code.size(); ++i) {
        if (code.compare(i, 6, "$(...)") == 0) {
          i += 5;
          continue;
        }
        if (code.compare(i, 2, "${") == 0) {
          const std::size_t close = code.find('}', i + 2);
          if (close != std::string::npos && is_identifier(code.substr(i + 2, close - i - 2))) {
            tmpl += code.substr(i + 2, close - i - 2);
            i = close;
            continue;
          }
        }
        tmpl.push_back(code[i]);
      }
      std::size_t lead = 0;
      while (lead < tmpl.size() &&
             (tmpl[lead] == ' ' || tmpl[lead] == '\n' || tmpl[lead] == '\t')) {
        ++lead;
      }
      const std::string_view body = std::string_view(tmpl).substr(lead);
      const std::size_t paren = body.find("()");
      if (body.starts_with("package_") && paren != std::string_view::npos &&
          is_identifier(body.substr(0, paren))) {
        enqueue(tmpl, std::string(kTemplateEval), idx, false);
        return;
      }
    }
    if (c.base == "eval" && !c.args.empty()) {
      std::string code;
      for (const Word& w : c.args) {
        if (!code.empty()) {
          code.push_back(' ');
        }
        code += w.text;
      }
      if (all_static(c.args)) {
        enqueue(code, "eval", idx, any_decoded(c.args));
      } else {
        enqueue_partial(std::move(code), "eval", idx);
      }
      return;
    }
    if (const Word* s = shell_command_string(c); s != nullptr) {
      enqueue_code(*s, c.base + " -c", idx);
      return;
    }
    if (shell_reads_stdin(c) || is_job_scheduler(c.base)) {
      if (c.stdin_text.has_value()) {
        enqueue(*c.stdin_text, "here-document fed to " + c.base, idx, false);
        return;
      }
      for (const Redirect& r : c.redirects) {
        if (r.kind == RedirectKind::Heredoc && !r.content.text.empty()) {
          enqueue_partial(r.content.text, "here-document fed to " + c.base, idx);
          return;
        }
      }
    }
    if (c.base == "su" || c.base == "runuser") {
      for (std::size_t i = 0; i < c.args.size(); ++i) {
        const std::string& a = c.args[i].text;
        if ((a == "-c" || a == "--command") && i + 1 < c.args.size()) {
          enqueue_code(c.args[i + 1], c.base + " -c", idx);
          return;
        }
        if (a.starts_with("--command=")) {
          Word code = c.args[i];
          code.text.erase(0, 10);
          enqueue_code(code, c.base + " -c", idx);
          return;
        }
      }
      return;
    }
    extract_wrapped(idx);
  }

  // Code in the arguments of a command that runs it, or has a shell run it:
  // trap, setpriv ... sh -c, find -exec sh -c, start-stop-daemon --exec /bin/sh
  // -- -c, flock FILE -c (1.0.4).
  void extract_wrapped(std::uint32_t idx) {
    const Command& c = m_.commands[idx];
    if (extract_option_code(idx)) {
      return;
    }
    if (c.base == "trap") {
      const std::size_t first = !c.args.empty() && c.args[0].text == "--" ? 1 : 0;
      if (first < c.args.size() && !c.args[first].text.starts_with('-')) {
        enqueue_code(c.args[first], "trap", idx);
      }
      return;
    }
    if (is_shell(c.base) || c.base == "echo" || c.base == "printf") {
      return;
    }
    std::string how = c.base;
    auto flag = c.args.begin();
    if (c.base != "flock" && c.base != "script" && c.base != "sg" && c.base != "capsh") {
      flag = std::find_if(c.args.begin(), c.args.end(),
                          [](const Word& w) { return is_shell(basename_of(w.text)); });
      if (flag == c.args.end()) {
        return;
      }
      how += " " + std::string(basename_of(flag->text));
      ++flag;
    }
    // Every -c counts: the wrapper may have an option of that name too.
    for (; flag != c.args.end() && flag + 1 != c.args.end(); ++flag) {
      const std::string& f = flag->text;
      const Word& code = *(flag + 1);
      const bool takes_code = f == "--command" || (f.size() >= 2 && f.size() <= 8 && f[0] == '-' &&
                                                   f[1] != '-' && f.back() == 'c');
      if (takes_code) {
        enqueue_code(code, how + " -c", idx);
      }
    }
  }

  // Commands with an option, or a place, for a shell command. False: not one.
  bool extract_option_code(std::uint32_t idx) {
    const Command& c = m_.commands[idx];
    const std::string& b = c.base;
    if (b == "sg" && c.args.size() > 1 && !c.args[1].text.starts_with('-')) {
      enqueue_code(c.args[1], "sg", idx);  // sg GROUP CODE
      return true;
    }
    if (b == "watch") {
      Word code;
      for (std::size_t i = 0; i < c.args.size(); ++i) {
        const Word& w = c.args[i];
        if (code.text.empty() && w.text.starts_with('-')) {
          if (w.text == "-n" || w.text == "--interval") {
            ++i;
          }
          continue;
        }
        if (!code.text.empty()) {
          code.text.push_back(' ');
        }
        merge(code, w);
      }
      enqueue_code(code, "watch", idx);
      return true;
    }
    if (b == "csh" || b == "tcsh" || b == "fish") {  // simple commands look the same there
      for (std::size_t i = 0; i + 1 < c.args.size(); ++i) {
        if (c.args[i].text == "-c" || c.args[i].text == "--command") {
          enqueue_partial(c.args[i + 1].text, b + " -c", idx);
        }
      }
      return true;
    }
    if (b == "compgen" || b == "complete" || b == "mapfile" || b == "readarray") {
      for (std::size_t i = 0; i + 1 < c.args.size(); ++i) {
        if (c.args[i].text == "-C") {
          enqueue_code(c.args[i + 1], b + " -C", idx);
        }
      }
      return true;
    }
    const bool tar = b == "tar" || b == "bsdtar";
    if (!tar && b != "dpkg" && !b.starts_with("apt")) {
      return false;
    }
    for (std::size_t i = 0; i < c.args.size(); ++i) {
      const std::string& a = c.args[i].text;
      std::size_t from = std::string::npos;  // where the code starts in the word
      if (tar) {
        for (const std::string_view option :
             {"--checkpoint-action=exec=", "exec=", "--to-command=", "--use-compress-program=",
              "--info-script=", "--new-volume-script=", "--rsh-command="}) {
          from = from == std::string::npos && a.starts_with(option) ? option.size() : from;
        }
        if ((a == "-I" || a == "-F") && i + 1 < c.args.size()) {
          enqueue_code(c.args[i + 1], "tar " + a, idx);
        }
      } else if (a.starts_with("--pre-invoke=") || a.starts_with("--post-invoke=") ||
                 a.find("-Invoke") != std::string::npos) {
        const std::size_t equals = a.find('=');
        from = equals == std::string::npos ? equals : equals + 1;
      }
      if (from != std::string::npos) {
        Word code = c.args[i];
        code.text.erase(0, from);
        enqueue_code(code, b + " " + a.substr(0, std::min<std::size_t>(from, 40)), idx);
      }
    }
    return true;
  }

  // --- file operations -----------------------------------------------------------------------

  void add_op(rules::FileOperation op, const Word& target, std::string via,
              std::optional<std::string> content, std::uint32_t command, std::uint32_t offset) {
    if (m_.file_ops.size() >= kMaxFileOps || target.text.empty()) {
      return;
    }
    const NormalizedTarget n = normalize_target(target.text, kind_);
    FileOp f;
    f.kind = op;
    f.path = n.path;
    f.raw = target.text.substr(0, 4096);
    f.is_static = target.is_static;
    f.staged = n.staged;
    f.content = std::move(content);
    if (f.content.has_value() && f.content->size() > limits_.max_static_output) {
      f.content->resize(limits_.max_static_output);
    }
    f.via = std::move(via);
    f.command = command;
    f.offset = offset;
    f.context = ctx_;
    f.origin = origin_;
    m_.file_ops.push_back(std::move(f));
  }

  void add_redirect_op(const Redirect& r, std::uint32_t command,
                       const std::optional<std::string>& content) {
    if (r.kind != RedirectKind::Write && r.kind != RedirectKind::Append &&
        r.kind != RedirectKind::ReadWrite) {
      return;
    }
    if (r.target.text == "/dev/null" || r.target.text.empty()) {
      return;
    }
    add_op(
        r.kind == RedirectKind::Append ? rules::FileOperation::Append : rules::FileOperation::Write,
        r.target,
        r.kind == RedirectKind::Append ? ">>" : (r.kind == RedirectKind::ReadWrite ? "<>" : ">"),
        content, command, r.offset);
  }

  void derive_file_ops(std::uint32_t idx) {
    // Copy what is needed: add_op may grow vectors but never m_.commands.
    const Command& c = m_.commands[idx];
    const std::uint32_t at = c.offset;
    std::optional<std::string> produced;
    if (c.base == "echo" || c.base == "printf" || c.base == "cat") {
      produced = static_stdout(c, c.stdin_text, limits_.max_static_output);
    }
    for (const Redirect& r : c.redirects) {
      add_redirect_op(r, idx, produced);
    }
    const std::string& b = c.base;
    const auto& args = c.args;
    using Op = rules::FileOperation;
    if (b == "tee") {
      const Options o = parse_options(args, "", {"output-error"});
      const bool append = o.flags.count('a') != 0 || o.long_flags.count("append") != 0;
      for (const std::size_t i : o.operands) {
        add_op(append ? Op::Append : Op::Write, args[i], "tee", c.stdin_text, idx, at);
      }
    } else if (b == "cp" || b == "mv" || b == "install") {
      const Options o =
          b == "install" ? parse_options(args, "mogtS",
                                         {"mode", "owner", "group", "target-directory", "suffix"})
                         : parse_options(args, "tS", {"target-directory", "suffix"});
      if (b == "install" && (o.flags.count('d') != 0 || o.long_flags.count("directory") != 0)) {
        for (const std::size_t i : o.operands) {
          add_op(Op::Mkdir, args[i], "install -d", std::nullopt, idx, at);
        }
        return;
      }
      std::optional<Word> dest;
      if (const auto t = o.values.find('t'); t != o.values.end()) {
        Word w;
        w.text = t->second;
        dest = w;
      } else if (const auto lt = o.long_values.find("target-directory");
                 lt != o.long_values.end()) {
        Word w;
        w.text = lt->second;
        dest = w;
      } else if (o.operands.size() >= 2) {
        dest = args[o.operands.back()];
      }
      if (dest.has_value()) {
        std::optional<std::string> mode;
        if (const auto m = o.values.find('m'); m != o.values.end()) {
          mode = m->second;
        } else if (const auto lm = o.long_values.find("mode"); lm != o.long_values.end()) {
          mode = lm->second;
        }
        add_op(Op::Write, *dest, b, std::nullopt, idx, at);
        const std::size_t sources =
            o.operands.size() -
            (o.values.count('t') != 0 || o.long_values.count("target-directory") != 0 ? 0 : 1);
        if (sources == 1) {
          m_.file_ops.back().source = normalize_target(args[o.operands.front()].text, kind_).path;
        }
        if (mode.has_value()) {
          add_op(Op::Permission, *dest, b + " -m", mode, idx, at);
        }
      }
    } else if (b == "ln") {
      const Options o = parse_options(args, "tS", {"target-directory", "suffix"});
      const auto t = o.values.find('t');
      if (t != o.values.end() && !o.operands.empty()) {
        Word w;
        w.text = t->second;
        add_op(Op::Link, w, "ln", args[o.operands.front()].text, idx, at);
      } else if (o.operands.size() >= 2) {
        add_op(Op::Link, args[o.operands.back()], "ln", args[o.operands.front()].text, idx, at);
      }
    } else if (b == "sed" || b == "perl") {
      bool in_place = false;
      bool script_given = false;
      std::vector<std::size_t> operands;
      for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i].text;
        if (a == "--in-place" || a.starts_with("--in-place=")) {
          in_place = true;
          continue;
        }
        if (a == "--expression" || a == "--file") {
          script_given = true;
          ++i;
          continue;
        }
        if (a.starts_with("--expression=") || a.starts_with("--file=")) {
          script_given = true;
          continue;
        }
        if (a.size() > 1 && a[0] == '-' && a[1] != '-') {
          for (std::size_t k = 1; k < a.size(); ++k) {
            if (a[k] == 'i') {
              in_place = true;
              break;  // the rest is a backup suffix
            }
            if (a[k] == 'e' || a[k] == 'E' || a[k] == 'f') {
              if (b == "perl" && a[k] == 'E') {
                script_given = true;
              }
              script_given = true;
              if (k + 1 == a.size()) {
                ++i;
              }
              break;
            }
            if (a[k] == 'l' && b == "sed") {
              if (k + 1 == a.size()) {
                ++i;
              }
              break;
            }
          }
          continue;
        }
        operands.push_back(i);
      }
      if (in_place) {
        const std::size_t skip = script_given ? 0 : 1;
        for (std::size_t k = skip; k < operands.size(); ++k) {
          add_op(Op::Write, args[operands[k]], b + " -i", std::nullopt, idx, at);
        }
      }
    } else if (b == "dd") {
      for (const Word& w : args) {
        if (w.text.starts_with("of=")) {
          Word t = w;
          t.text = w.text.substr(3);
          add_op(Op::Write, t, "dd", std::nullopt, idx, at);
        }
      }
    } else if (b == "truncate") {
      const Options o = parse_options(args, "sr", {"size", "reference"});
      for (const std::size_t i : o.operands) {
        add_op(Op::Truncate, args[i], "truncate", std::nullopt, idx, at);
      }
    } else if (b == "rm" || b == "unlink" || b == "shred" || b == "srm" || b == "wipe") {
      // (rmdir is not modelled: it can only remove empty directories.)
      const Options o = parse_options(args, b == "shred" ? "ns" : "", {"iterations", "size"});
      for (const std::size_t i : o.operands) {
        add_op(Op::Delete, args[i], b, std::nullopt, idx, at);
      }
    } else if (b == "chmod" || b == "chown" || b == "chgrp" || b == "chattr" || b == "setfacl" ||
               b == "setcap" || b == "setfattr") {
      std::optional<std::string> spec;
      bool reference = false;
      std::vector<std::size_t> files;
      for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i].text;
        if (a.starts_with("--reference")) {
          reference = true;
          continue;
        }
        const bool mode_like =
            (b == "chmod" || b == "chattr") && a.size() > 1 &&
            (a[0] == '-' || a[0] == '+' || a[0] == '=') &&
            a.find_first_not_of("rwxXstugoaAcdeijsStTu+-=,", 1) == std::string::npos &&
            !spec.has_value() && a != "-R" && a != "-f" && a != "-v" && a != "-c";
        if (mode_like) {
          spec = a;
          continue;
        }
        if (a.size() > 1 && a[0] == '-') {
          if (b == "setfacl" && (a == "-m" || a == "-x" || a == "-M" || a == "-X") &&
              i + 1 < args.size()) {
            spec = args[++i].text;
          }
          continue;
        }
        if (!spec.has_value() && !reference && b != "setfacl") {
          spec = a;
          continue;
        }
        files.push_back(i);
        if (b == "setcap") {
          spec.reset();  // setcap CAPS FILE [CAPS FILE ...]
        }
      }
      for (const std::size_t i : files) {
        add_op(Op::Permission, args[i], b, spec, idx, at);
      }
    } else if (b == "mkdir") {
      // (touch is not modelled: it creates no content.)
      const Options o = parse_options(args, "m", {"mode"});
      for (const std::size_t i : o.operands) {
        add_op(Op::Mkdir, args[i], "mkdir", std::nullopt, idx, at);
      }
    } else if (b == "curl" || b == "wget" || b == "wget2") {
      const char flag = b == "curl" ? 'o' : 'O';
      const std::string_view long_name = b == "curl" ? "--output" : "--output-document";
      for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i].text;
        std::optional<Word> target;
        if (a == long_name && i + 1 < args.size()) {
          target = args[i + 1];
        } else if (a.starts_with(std::string(long_name) + "=")) {
          Word w = args[i];
          w.text = a.substr(long_name.size() + 1);
          target = w;
        } else if (a.size() > 1 && a[0] == '-' && a[1] != '-') {
          const std::size_t pos = a.find(flag);
          if (pos != std::string::npos) {
            if (pos + 1 < a.size()) {
              Word w = args[i];
              w.text = a.substr(pos + 1);
              target = w;
            } else if (i + 1 < args.size()) {
              target = args[i + 1];
            }
          }
        }
        if (target.has_value() && target->text != "-") {
          add_op(Op::Download, *target, b, std::nullopt, idx, at);
        }
      }
    } else if (b == "crontab") {
      const Options o = parse_options(args, "u", {"user"});
      if (o.flags.count('l') != 0 || o.flags.count('r') != 0 || o.flags.count('e') != 0) {
        return;
      }
      std::string user = "root";
      if (const auto u = o.values.find('u'); u != o.values.end()) {
        user = u->second;
      }
      Word target;
      target.text = "/var/spool/cron/crontabs/" + user;
      const bool from_stdin = o.operands.empty() || args[o.operands.front()].text == "-";
      add_op(Op::Write, target, "crontab", from_stdin ? c.stdin_text : std::optional<std::string>{},
             idx, at);
    }
  }

  // --- words -------------------------------------------------------------------------------

  Word eval_word(TSNode node) {
    if (word_depth_ == 0) {
      uncertain_.clear();
    }
    ++word_depth_;
    Word w = eval_word_inner(node);
    --word_depth_;
    w.offset = start(node);
    w.end = end(node);
    cap(w);
    if (word_depth_ == 0 && alternative_.values > 0 && uncertain_.size() > 1) {
      w.is_static = false;  // the other combinations of their values are not modelled
    }
    return w;
  }

  Word eval_word_inner(TSNode node) {
    Word w;
    switch (kind(node)) {
      case NodeKind::Word:
      case NodeKind::BraceExpression: {
        w.text = word_unescape(text(node), w.obfuscated);
        w.pattern = w.text.find_first_of("*?[") != std::string::npos &&
                    has_unquoted_expansion_char(text(node));
        record_literal(w.text, start(node));
        return w;
      }
      case NodeKind::Number:
      case NodeKind::ExtglobPattern:
      case NodeKind::Regex:
      case NodeKind::VariableName:
        w.text = std::string(text(node));
        return w;
      case NodeKind::RawString: {
        std::string_view raw = text(node);
        if (raw.size() >= 2 && raw.front() == '\'' && raw.back() == '\'') {
          raw = raw.substr(1, raw.size() - 2);
        }
        record_literal(raw, start(node));
        w.text = std::string(raw);
        return w;
      }
      case NodeKind::AnsiCString:
        return eval_ansi_string(node);
      case NodeKind::TranslatedString:
        for (const Child& c : children(node)) {
          if (kind(c.node) == NodeKind::String) {
            return eval_string(c.node);
          }
        }
        return eval_string(node);
      case NodeKind::String:
        return eval_string(node);
      case NodeKind::Concatenation:
        return eval_concatenation(node);
      case NodeKind::SimpleExpansion:
        return eval_simple_expansion(node);
      case NodeKind::Expansion:
        return eval_expansion(node);
      case NodeKind::CommandSubstitution:
        // In a here-document the grammar takes $((...)) for a subshell.
        if (bash::arithmetic_expansion_end(text(node), 0) == text(node).size()) {
          w.text = "$((...))";
          w.is_static = false;
          return w;
        }
        return eval_substitution(node);
      case NodeKind::ProcessSubstitution:
        return eval_substitution(node);
      case NodeKind::ArithmeticExpansion:
        visit_generic(node);
        w.text = "$((...))";
        w.is_static = false;
        return w;
      default:
        visit_generic(node);
        w.text = std::string(text(node).substr(0, 256));
        w.is_static = false;
        return w;
    }
  }

  void merge(Word& into, const Word& part) {
    const auto shift = static_cast<std::uint32_t>(into.text.size());
    for (const auto& [first, last] : part.unquoted) {
      into.unquoted.emplace_back(first + shift, last + shift);
    }
    into.text += part.text;
    into.pattern = into.pattern || part.pattern;
    into.is_static = into.is_static && part.is_static;
    into.has_substitution = into.has_substitution || part.has_substitution;
    into.obfuscated = into.obfuscated || part.obfuscated;
    into.decoded = into.decoded || part.decoded;
    into.substitutions.insert(into.substitutions.end(), part.substitutions.begin(),
                              part.substitutions.end());
  }

  Word eval_ansi_string(TSNode node) {
    Word w;
    std::string_view raw = text(node);
    if (raw.size() >= 3 && raw.starts_with("$'") && raw.back() == '\'') {
      raw = raw.substr(2, raw.size() - 3);
    }
    w.text = decode_ansi_c(raw);
    w.obfuscated = raw.find('\\') != std::string_view::npos;
    record_literal(w.text, start(node));
    return w;
  }

  Word eval_string(TSNode node) {
    Word w;
    std::uint32_t pos = start(node);
    const std::uint32_t stop = end(node);
    const std::string_view src = s_.source();
    // A pattern that the parser shows as a string to the grammar has its own
    // quotes, or none (see bash_rewrite.hpp).
    const bool pattern = s_.shown_as_string(node);
    const auto literal = [&](std::string_view s) {
      if (!pattern) {
        return dq_unescape(s);
      }
      std::string t = word_unescape(s, w.obfuscated);
      std::erase_if(t, [](char c) { return c == '"' || c == '\''; });
      return t;
    };
    std::uint32_t inner_end = stop;
    if (!pattern) {
      // Skip the opening quote (and the '$' of $"...").
      while (pos < stop && (src[pos] == '$' || src[pos] == '"')) {
        ++pos;
        if (src[pos - 1] == '"') {
          break;
        }
      }
      if (inner_end > pos && src[inner_end - 1] == '"') {
        --inner_end;
      }
    }
    for (const Child& c : children(node)) {
      const std::uint32_t cs = start(c.node);
      const std::uint32_t ce = end(c.node);
      if (!ts_node_is_named(c.node) || cs < pos || ce > inner_end) {
        continue;
      }
      if (cs > pos) {
        w.text += literal(src.substr(pos, cs - pos));
      }
      const NodeKind k = kind(c.node);
      if (k == NodeKind::String) {
        merge(w, eval_string(c.node));
      } else if (k == NodeKind::StringContent) {
        w.text += literal(text(c.node));
      } else if (is_word_kind(k)) {
        merge(w, eval_word(c.node));
      } else {
        w.text += literal(text(c.node));
      }
      pos = ce;
    }
    if (inner_end > pos) {
      w.text += literal(src.substr(pos, inner_end - pos));
    }
    w.unquoted.clear();
    w.pattern = false;
    record_literal(w.text, start(node));
    return w;
  }

  Word eval_concatenation(TSNode node) {
    Word w;
    std::size_t parts = 0;
    bool empty_quote = false;
    bool resolved_expansion = false;
    bool all_literal = true;
    for (const Child& c : children(node)) {
      if (!ts_node_is_named(c.node)) {
        continue;  // e.g. the '$' of $"..."
      }
      ++parts;
      const Word part = eval_word(c.node);
      const NodeKind k = kind(c.node);
      const bool quoted =
          k == NodeKind::String || k == NodeKind::RawString || k == NodeKind::AnsiCString;
      if (quoted && part.text.empty()) {
        empty_quote = true;
      }
      if ((k == NodeKind::SimpleExpansion || k == NodeKind::Expansion) && part.is_static) {
        resolved_expansion = true;
      }
      all_literal = all_literal && (quoted || k == NodeKind::Word);
      merge(w, part);
    }
    // b""a""s""h, 'c''u''r''l', c"u"rl and $a$b all spell a plain word in
    // pieces: the classic ways to hide a command name from text matching.
    if (parts >= 2 && is_plain_token(w.text) &&
        (empty_quote || resolved_expansion || all_literal)) {
      w.obfuscated = true;
    }
    if (parts >= 2) {
      record_literal(w.text, start(node));  // the assembled value, for string rules
    }
    return w;
  }

  std::optional<std::string> lookup(std::string_view name) {
    const auto it = env_.find(std::string(name));
    // Before the script changes it, IFS has blanks: curl${IFS}URL (1.0.4).
    const std::optional<std::string> initial =
        name == "IFS" ? std::optional<std::string>(kBlanks) : std::nullopt;
    if (it == env_.end()) {
      return initial;
    }
    const Variable& v = it->second;
    if (v.others.empty()) {
      return v.assigned ? v.value : initial;
    }
    m_.alternatives =
        std::max(m_.alternatives, static_cast<std::uint32_t>(std::min(v.others.size(), kMaxOthers)));
    if (std::find(uncertain_.begin(), uncertain_.end(), name) == uncertain_.end()) {
      uncertain_.emplace_back(name);
    }
    const Possible* other = chosen(v);
    if (other == nullptr || other->kind == Possible::Kind::Unset) {
      return v.assigned ? v.value : initial;  // unset matters to ${x:-word} only
    }
    return other->kind == Possible::Kind::Known ? std::optional(other->value) : std::nullopt;
  }

  // The other value this model uses for a variable; null: that of the text.
  const Possible* chosen(const Variable& v) const {
    const std::size_t which = alternative_.values;
    return which == 0 || which > v.others.size() ? nullptr : &v.others[which - 1];
  }

  bool may_be_unset(std::string_view name) const {
    const auto it = env_.find(std::string(name));
    const Possible* other = it == env_.end() ? nullptr : chosen(it->second);
    return other != nullptr && other->kind == Possible::Kind::Unset;
  }

  Word placeholder(std::string_view name) const {
    Word w;
    w.text = "${" + std::string(name.substr(0, 128)) + "}";
    w.is_static = false;
    all_unquoted(w);
    return w;
  }

  Word eval_simple_expansion(TSNode node) {
    std::string_view name = text(node);
    // "$a $b": for the grammar, the blank is part of the second one (1.0.4).
    const std::string blanks(name.substr(0, std::min(name.find('$'), name.size())));
    name.remove_prefix(blanks.size());
    if (name.starts_with("$")) {
      name.remove_prefix(1);
    }
    std::string suffix;
    if (!name.empty() && std::isdigit(static_cast<unsigned char>(name[0])) != 0 &&
        name.size() > 1) {
      suffix = std::string(name.substr(1));  // $1b is ${1}b
      name = name.substr(0, 1);
    }
    Word w;
    if (const auto v = lookup(name); v.has_value()) {
      w.text = *v;
      all_unquoted(w);
    } else {
      w = placeholder(name);
    }
    w.text = blanks + w.text + suffix;
    for (auto& [first, last] : w.unquoted) {
      first += static_cast<std::uint32_t>(blanks.size());
      last += static_cast<std::uint32_t>(blanks.size());
    }
    return w;
  }

  // The value of an expansion or a substitution, as if it had no quotes
  // around it; eval_string() knows when it has.
  static void all_unquoted(Word& w) {
    w.unquoted.assign(1, {0U, static_cast<std::uint32_t>(w.text.size())});
    w.pattern = w.is_static && w.text.find_first_of("*?[") != std::string::npos;
  }

  Word eval_expansion(TSNode node) {
    Word w = expansion_value(node);
    all_unquoted(w);
    return w;
  }

  // ${...} through a small parser of the parameter-expansion operators.
  Word expansion_value(TSNode node) {
    visit_generic(node);  // command substitutions inside ${x:-$(cmd)} still run
    std::string_view raw = text(node);
    if (raw.starts_with("$") && !raw.starts_with("${")) {
      return eval_simple_expansion(node);  // "$1_x", read as "${1}_x"
    }
    if (!raw.starts_with("${") || !raw.ends_with("}")) {
      Word w;
      w.text = std::string(raw.substr(0, 256));
      w.is_static = false;
      return w;
    }
    std::string_view inner = raw.substr(2, raw.size() - 3);
    if (inner.starts_with("#") && inner.size() > 1 && is_identifier(inner.substr(1))) {
      const auto v = lookup(inner.substr(1));
      if (v.has_value()) {
        Word w;
        w.text = std::to_string(v->size());
        return w;
      }
      return placeholder(inner);
    }
    if (inner.starts_with("!")) {
      return placeholder(inner);
    }
    std::size_t n = 0;
    while (n < inner.size() &&
           (std::isalnum(static_cast<unsigned char>(inner[n])) != 0 || inner[n] == '_')) {
      ++n;
    }
    if (n == 0) {
      if (inner.starts_with("@:") || inner.starts_with("*:")) {
        return placeholder(inner);  // the arguments from the second one on: ${@:2}
      }
      if (!inner.empty() && std::string_view("@*#?-$!0").find(inner[0]) != std::string_view::npos) {
        return placeholder(inner.substr(0, 1));
      }
      return placeholder(inner);
    }
    const std::string_view name = inner.substr(0, n);
    const std::string_view op = inner.substr(n);
    std::optional<std::string> value = lookup(name);
    if (op.empty()) {
      if (value.has_value()) {
        Word w;
        w.text = *value;
        return w;
      }
      return placeholder(name);
    }
    if (op.starts_with("[")) {
      return placeholder(inner);
    }
    const auto literal_word = [](std::string_view s) -> std::optional<std::string> {
      if (s.find_first_of("$`") != std::string_view::npos) {
        return std::nullopt;
      }
      if (s.size() >= 2 &&
          ((s.front() == '"' && s.back() == '"') || (s.front() == '\'' && s.back() == '\''))) {
        return std::string(s.substr(1, s.size() - 2));
      }
      if (s.find_first_of("\"'\\") != std::string_view::npos) {
        return std::nullopt;
      }
      return std::string(s);
    };
    Word out;
    const auto with = [&](std::optional<std::string> v) -> Word {
      if (!v.has_value()) {
        return placeholder(name);
      }
      Word r;
      r.text = std::move(*v);
      r.obfuscated = true;
      return r;
    };
    // Defaults and alternatives. A name the script never assigns is unset
    // (maintainer scripts and PKGBUILDs run in an environment the package
    // does not control), so ${X:-word} is `word`: "${Z:-cu}${Z:-rl}" is curl.
    const auto known = env_.find(std::string(name));
    bool never_set = !value.has_value() && (known == env_.end() || !known->second.assigned) &&
                     std::isdigit(static_cast<unsigned char>(name[0])) == 0 &&
                     assigned_.count(std::string(name)) == 0 &&
                     assigned_.count(std::string(kAnyName)) == 0;
    if (may_be_unset(name) && std::string_view(":-=+").find(op[0]) != std::string_view::npos) {
      never_set = true;
      value.reset();
    }
    const auto assign_default = [&](const std::optional<std::string>& word) {
      if (word.has_value()) {
        set_variable(std::string(name), *word);
      }
      return with(word);
    };
    for (const std::string_view o : {":-", ":=", ":+", ":?"}) {
      if (op.starts_with(o)) {
        const auto word = literal_word(op.substr(2));
        const bool set = value.has_value() && !value->empty();
        if (o == ":+") {
          if (never_set) {
            return with(std::string{});
          }
          return value.has_value() ? with(set ? word : std::optional<std::string>(std::string{}))
                                   : placeholder(name);
        }
        if (o == ":?") {
          return value.has_value() ? with(value) : placeholder(name);
        }
        if (value.has_value()) {
          return set ? with(value) : (o == ":=" ? assign_default(word) : with(word));
        }
        if (never_set) {
          return o == ":=" ? assign_default(word) : with(word);
        }
        return placeholder(name);
      }
    }
    if (op[0] == '-' || op[0] == '=' || op[0] == '+' || op[0] == '?') {
      if (never_set && op[0] != '?') {
        if (op[0] == '+') {
          return with(std::string{});
        }
        const auto word = literal_word(op.substr(1));
        return op[0] == '=' ? assign_default(word) : with(word);
      }
      return value.has_value() ? with(op[0] == '+' ? literal_word(op.substr(1)) : value)
                               : placeholder(name);
    }
    if (!value.has_value()) {
      return placeholder(name);
    }
    const std::string& v = *value;
    if (op == "^^" || op == ",," || op == "^" || op == ",") {
      std::string r = v;
      if (op == "^^") {
        std::transform(r.begin(), r.end(), r.begin(), [](char c) {
          return static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        });
      } else if (op == ",,") {
        std::transform(r.begin(), r.end(), r.begin(), [](char c) {
          return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        });
      } else if (!r.empty()) {
        r[0] = op == "^" ? static_cast<char>(std::toupper(static_cast<unsigned char>(r[0])))
                         : static_cast<char>(std::tolower(static_cast<unsigned char>(r[0])));
      }
      return with(r);
    }
    if (op[0] == ':') {
      // ${v:offset} / ${v:offset:length}
      std::string_view spec = op.substr(1);
      const std::size_t colon = spec.find(':');
      const auto parse = [](std::string_view s, long long& out_value) {
        while (!s.empty() && s.front() == ' ') {
          s.remove_prefix(1);
        }
        return !s.empty() &&
               std::from_chars(s.data(), s.data() + s.size(), out_value).ptr == s.data() + s.size();
      };
      long long offset = 0;
      long long length = static_cast<long long>(v.size());
      if (!parse(spec.substr(0, colon), offset) ||
          (colon != std::string_view::npos && !parse(spec.substr(colon + 1), length))) {
        return placeholder(name);
      }
      const auto size = static_cast<long long>(v.size());
      if (offset < 0) {
        offset = std::max(0LL, size + offset);
      }
      if (offset > size) {
        return with(std::string{});
      }
      if (length < 0) {
        length = std::max(0LL, size - offset + length);
      }
      length = std::min(length, size - offset);
      return with(v.substr(static_cast<std::size_t>(offset), static_cast<std::size_t>(length)));
    }
    if (op[0] == '#' || op[0] == '%') {
      const bool longest = op.size() > 1 && op[1] == op[0];
      std::string_view pat = op.substr(longest ? 2 : 1);
      const auto lit = literal_word(pat);
      if (!lit.has_value()) {
        return placeholder(name);
      }
      std::string p = *lit;
      if (op[0] == '#') {
        if (p.find_first_of("*?[") == std::string::npos) {
          return with(v.starts_with(p) ? v.substr(p.size()) : v);
        }
        if (p.size() >= 2 && p.back() == '*' && p.find_first_of("*?[") == p.size() - 1) {
          const std::string stem = p.substr(0, p.size() - 1);
          if (!v.starts_with(stem)) {
            return with(v);
          }
          return with(longest ? std::string{} : v.substr(stem.size()));
        }
        if (p.size() >= 2 && p.front() == '*' && p.find_first_of("*?[", 1) == std::string::npos) {
          const std::string tail = p.substr(1);
          const std::size_t at = longest ? v.rfind(tail) : v.find(tail);
          return with(at == std::string::npos ? v : v.substr(at + tail.size()));
        }
        return placeholder(name);
      }
      if (p.find_first_of("*?[") == std::string::npos) {
        return with(v.ends_with(p) ? v.substr(0, v.size() - p.size()) : v);
      }
      if (p.size() >= 2 && p.front() == '*' && p.find_first_of("*?[", 1) == std::string::npos) {
        const std::string tail = p.substr(1);
        if (!v.ends_with(tail)) {
          return with(v);
        }
        return with(longest ? std::string{} : v.substr(0, v.size() - tail.size()));
      }
      if (p.size() >= 2 && p.back() == '*' && p.find_first_of("*?[") == p.size() - 1) {
        const std::string head = p.substr(0, p.size() - 1);
        const std::size_t at = longest ? v.find(head) : v.rfind(head);
        return with(at == std::string::npos ? v : v.substr(0, at));
      }
      return placeholder(name);
    }
    if (op[0] == '/') {
      std::string_view rest = op.substr(1);
      bool all = false;
      bool anchor_start = false;
      bool anchor_end = false;
      if (!rest.empty() && rest[0] == '/') {
        all = true;
        rest.remove_prefix(1);
      } else if (!rest.empty() && rest[0] == '#') {
        anchor_start = true;
        rest.remove_prefix(1);
      } else if (!rest.empty() && rest[0] == '%') {
        anchor_end = true;
        rest.remove_prefix(1);
      }
      const std::size_t slash = rest.find('/');
      const auto pat = literal_word(rest.substr(0, slash));
      const auto rep = slash == std::string_view::npos ? std::optional<std::string>(std::string{})
                                                       : literal_word(rest.substr(slash + 1));
      if (!pat.has_value() || !rep.has_value() || pat->empty() ||
          pat->find_first_of("*?[") != std::string::npos) {
        return placeholder(name);
      }
      std::string r = v;
      if (anchor_start) {
        if (r.starts_with(*pat)) {
          r = *rep + r.substr(pat->size());
        }
      } else if (anchor_end) {
        if (r.ends_with(*pat)) {
          r = r.substr(0, r.size() - pat->size()) + *rep;
        }
      } else {
        std::size_t at = 0;
        while ((at = r.find(*pat, at)) != std::string::npos) {
          r.replace(at, pat->size(), *rep);
          at += rep->size();
          if (!all || r.size() > limits_.max_word_bytes) {
            break;
          }
        }
      }
      return with(r);
    }
    return placeholder(name);
  }

  enum class Quoting : std::uint8_t { None, Double, Unclear };

  // Is `node` directly inside "..."? Inside "${x:-...}" shells disagree, and in
  // a pattern shown as a string it depends on its own quotes.
  [[nodiscard]] Quoting quoting_of(TSNode node) const {
    bool expansion = false;
    for (TSNode p = ts_node_parent(node); !ts_node_is_null(p); p = ts_node_parent(p)) {
      switch (kind(p)) {
        case NodeKind::String:
          return expansion || s_.shown_as_string(p) ? Quoting::Unclear : Quoting::Double;
        case NodeKind::Expansion:
          expansion = true;
          break;
        case NodeKind::Concatenation:
          break;
        default:
          return Quoting::None;
      }
    }
    return Quoting::None;
  }

  void enqueue_substitution(const std::string& code, std::uint32_t substitution) {
    if (code.find_first_not_of(" \t\n") == std::string::npos) {
      return;
    }
    std::vector<NestedRequest>& queue = partial_ ? queue_.partial : queue_.known;
    const std::size_t before = queue.size();
    enqueue(code, "`...`", subst_owner_, false);
    if (queue.size() > before) {
      queue.back().substitution = substitution;
      if (origin_ == kNone) {
        queue.back().outer_offset = m_.substitutions[substitution].offset;
      }
    }
  }

  // $(<file): the statement is only a redirection (1.0.4).
  std::optional<Word> file_content(TSNode statement) {
    TSNode redirect = statement;
    if (kind(redirect) == NodeKind::RedirectedStatement &&
        ts_node_named_child_count(redirect) == 1) {
      redirect = ts_node_named_child(redirect, 0);
    }
    if (kind(redirect) != NodeKind::FileRedirect || ts_node_named_child_count(redirect) != 1 ||
        !text(redirect).starts_with('<')) {
      return std::nullopt;
    }
    Trailing none;
    Redirect r = eval_file_redirect(redirect, none);
    return r.kind == RedirectKind::Read ? std::optional(std::move(r.target)) : std::nullopt;
  }

  Word eval_substitution(TSNode node) {
    const bool process = kind(node) == NodeKind::ProcessSubstitution;
    const auto sidx = static_cast<std::uint32_t>(m_.substitutions.size());
    m_.substitutions.push_back(
        Substitution{process, {}, {}, std::nullopt, start(node), std::nullopt});
    open_substitutions_.push_back(sidx);
    const std::size_t mark = log_.size();
    const std::size_t word_depth = std::exchange(word_depth_, 0);
    std::vector<std::string> uncertain = std::exchange(uncertain_, {});
    ++subst_depth_;
    std::vector<TSNode> statements;
    for (const Child& c : children(node)) {
      if (ts_node_is_named(c.node) && kind(c.node) != NodeKind::Comment && !s_.hidden(node)) {
        statements.push_back(c.node);
      }
    }
    Outline shape;
    if (const auto file = statements.size() == 1 ? file_content(statements[0]) : std::nullopt;
        file.has_value()) {
      m_.substitutions[sidx].file = file;
    } else {
      for (const TSNode st : statements) {
        shape = visit_statement(st);
      }
    }
    --subst_depth_;
    word_depth_ = word_depth;
    uncertain_ = std::move(uncertain);
    undo(mark);
    open_substitutions_.pop_back();

    Word w;
    w.has_substitution = true;
    w.substitutions.push_back(sidx);
    const std::string_view raw = text(node);
    if (!process && raw.size() > 2 && raw.starts_with('`') && raw.ends_with('`')) {
      const std::string_view inner = raw.substr(1, raw.size() - 2);
      const Quoting quoting = quoting_of(node);
      if (s_.hidden(node) || has_old_style_escape(inner, quoting != Quoting::None)) {
        // The tree shows the text before the shell removes the backslashes, or
        // no text at all when the grammar cannot read it. What it lists stays
        // in the model; what the shell runs is added.
        enqueue_substitution(old_style_unescape(inner, quoting != Quoting::None), sidx);
        if (quoting == Quoting::Unclear) {
          enqueue_substitution(old_style_unescape(inner, false), sidx);
        }
        w.text = "$(...)";
        w.is_static = false;
        return w;
      }
    }
    if (statements.size() == 1 &&
        std::all_of(shape.begin(), shape.end(), [](const auto& s) { return s.size() == 1; }) &&
        !shape.empty()) {
      m_.substitutions[sidx].stages = shape;
      if (!process) {
        bool decoded = false;
        const auto value = pipeline_output(shape, shape.size(), decoded);
        if (value.has_value()) {
          w.text = strip_trailing_newlines(*value);
          w.obfuscated = true;
          w.decoded = decoded;
          all_unquoted(w);
          m_.substitutions[sidx].value = w.text;
          record_literal(w.text, start(node));
          return w;
        }
      }
    }
    w.text = process ? std::string(text(node).substr(0, 2)) + "...)" : "$(...)";
    w.is_static = false;
    return w;
  }

  // "<<< word" after another redirection: the grammar does not know it and
  // reads "<" (bash_rewrite.hpp).
  [[nodiscard]] bool is_herestring(TSNode node) const {
    std::uint32_t at = start(node);
    const std::string_view src = s_.source();
    while (at < src.size() && std::isdigit(static_cast<unsigned char>(src[at])) != 0) {
      ++at;
    }
    return kind(node) == NodeKind::HerestringRedirect || src.substr(at, 3) == "<<<";
  }

  // Digits directly in front of '<' or '>'.
  [[nodiscard]] bool is_descriptor(TSNode node) const {
    const std::string_view t = text(node);
    const std::string_view src = s_.source();
    const std::uint32_t after = end(node);
    return !t.empty() && after < src.size() && (src[after] == '<' || src[after] == '>') &&
           std::all_of(t.begin(), t.end(),
                       [](char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0; });
  }

  // Any redirection except a here-document.
  std::optional<int> descriptor_number(TSNode node) const {
    int fd = 0;
    const std::string_view t = text(node);
    const bool number = std::from_chars(t.data(), t.data() + t.size(), fd).ptr == t.data() + t.size();
    return number ? std::optional<int>(fd) : std::nullopt;
  }

  void eval_redirect(TSNode node, Pending& pending, Trailing& trailing) {
    if (is_herestring(node)) {
      eval_herestring(node, pending, trailing);
    } else {
      pending.redirects.push_back(eval_file_redirect(node, trailing));
    }
  }

  Redirect eval_file_redirect(TSNode node, Trailing& trailing) {
    Redirect r;
    r.offset = start(node);
    std::string op;
    bool have_target = false;
    const std::size_t known = trailing.words.size();
    for (const Child& c : children(node)) {
      const NodeKind k = kind(c.node);
      if (!ts_node_is_named(c.node)) {
        op += std::string(text(c.node));  // original bytes, robust to repairs
        continue;
      }
      if (k == NodeKind::FileDescriptor) {
        r.fd = descriptor_number(c.node);
        continue;
      }
      if (is_word_kind(k)) {
        if (have_target && is_descriptor(c.node)) {
          continue;  // ">a 2>b": the "2" belongs to the next redirection
        }
        Word w = eval_word(c.node);
        if (!have_target) {
          r.target = std::move(w);
          have_target = true;
        } else if (trailing.words.size() == known && w.offset == r.target.end) {
          const std::uint32_t stop = w.end;
          merge(r.target, w);  // one word that the grammar cut in two
          r.target.end = stop;
        } else {
          trailing.words.push_back(std::move(w));
          trailing.nodes.push_back(c.node);
        }
      }
    }
    if (op == ">>" || op == "&>>") {
      r.kind = RedirectKind::Append;
    } else if (op == "<") {
      r.kind = RedirectKind::Read;
    } else if (op == "<>") {
      r.kind = RedirectKind::ReadWrite;
    } else if (op == ">&" || op == "<&" || op == ">&-" || op == "<&-") {
      const bool number = !r.target.text.empty() &&
                          std::all_of(r.target.text.begin(), r.target.text.end(), [](char c) {
                            return std::isdigit(static_cast<unsigned char>(c)) != 0 || c == '-';
                          });
      r.kind = number || op[0] == '<' ? RedirectKind::Duplicate : RedirectKind::Write;
      r.input = op[0] == '<';
    } else {
      r.kind = RedirectKind::Write;
    }
    return r;
  }

  void eval_herestring(TSNode node, Pending& pending, Trailing& trailing) {
    Redirect r;
    r.kind = RedirectKind::Herestring;
    r.offset = start(node);
    bool have_target = false;
    for (const Child& c : children(node)) {
      if (ts_node_is_named(c.node) && is_word_kind(kind(c.node))) {
        Word w = eval_word(c.node);
        if (have_target) {
          trailing.words.push_back(std::move(w));
          trailing.nodes.push_back(c.node);
        } else {
          r.target = std::move(w);
          have_target = true;
        }
      }
    }
    if (r.target.is_static) {
      pending.stdin_text = r.target.text + "\n";
    } else {
      pending.stdin_text.reset();
      pending.stdin_dynamic = true;
    }
    pending.redirects.push_back(std::move(r));
  }

  void eval_heredoc(TSNode node, Pending& pending, std::optional<TSNode>& pipeline,
                    std::vector<TSNode>& tail, Trailing& trailing) {
    bool strip = false;
    std::optional<int> fd;
    std::optional<TSNode> start_node;
    std::optional<TSNode> body;
    for (const Child& c : children(node)) {
      const NodeKind k = kind(c.node);
      if (!ts_node_is_named(c.node)) {
        strip = strip || text(c.node) == "<<-";
        continue;
      }
      switch (k) {
        case NodeKind::FileDescriptor:
          fd = descriptor_number(c.node);
          break;
        case NodeKind::HeredocStart:
          start_node = c.node;
          break;
        case NodeKind::HeredocBody:
          body = c.node;
          break;
        case NodeKind::HeredocEnd:
        case NodeKind::Comment:
          break;
        case NodeKind::FileRedirect:
          eval_redirect(c.node, pending, trailing);
          break;
        case NodeKind::Pipeline:
          pipeline = c.node;
          break;
        default:
          if (is_statement_kind(k)) {
            tail.push_back(c.node);
          } else if (is_word_kind(k)) {
            trailing.words.push_back(eval_word(c.node));  // cat <<EOF file
            trailing.nodes.push_back(c.node);
          }
          break;
      }
    }
    Redirect r;
    r.kind = RedirectKind::Heredoc;
    r.offset = start(node);
    r.fd = fd;
    const std::string_view delimiter =
        start_node.has_value() ? text(*start_node) : std::string_view{};
    r.target.text = std::string(delimiter.substr(0, 256));
    const bool quoted = delimiter.find_first_of("'\"\\") != std::string_view::npos;
    Word content;
    if (body.has_value()) {
      if (quoted) {
        content.text = std::string(text(*body));
      } else {
        content = eval_heredoc_body(*body);
      }
    }
    if (strip) {
      content.text = strip_heredoc_tabs(content.text);
    }
    record_literal(content.text, body.has_value() ? start(*body) : r.offset);
    if (fd.value_or(0) != 0) {
      r.content = std::move(content);  // cat <&3 3<<EOF
    } else if (content.is_static) {
      pending.stdin_text = content.text;
      pending.stdin_dynamic = false;
    } else {
      pending.stdin_text.reset();
      pending.stdin_dynamic = true;
      r.content = std::move(content);
    }
    pending.redirects.push_back(std::move(r));
  }

  // `...` in a here-document: the grammar leaves it in the text (1.0.4).
  void read_backquotes(TSNode body, Word& w) {
    const std::string_view src = s_.source();
    const std::uint32_t stop = end(body);
    std::vector<std::pair<std::uint32_t, std::uint32_t>> inner;  // read by the grammar
    for (const Child& c : children(body)) {
      if (kind(c.node) == NodeKind::CommandSubstitution) {
        inner.emplace_back(start(c.node), end(c.node));
      }
    }
    std::optional<std::uint32_t> open;
    auto next = inner.begin();
    for (std::uint32_t i = start(body); i < stop; ++i) {
      if (!open.has_value()) {
        while (next != inner.end() && next->second <= i) {
          ++next;
        }
        if (next != inner.end() && i >= next->first) {
          i = next->second - 1;
          continue;
        }
      }
      if (src[i] == '\\') {
        ++i;
      } else if (src[i] == '`') {
        if (!open.has_value()) {
          open = i;
          continue;
        }
        const auto sidx = static_cast<std::uint32_t>(m_.substitutions.size());
        m_.substitutions.push_back(
            Substitution{false, {}, {}, std::nullopt, *open, std::nullopt});
        w.has_substitution = true;
        w.is_static = false;
        w.substitutions.push_back(sidx);
        enqueue_substitution(old_style_unescape(src.substr(*open + 1, i - *open - 1), false), sidx);
        open.reset();
      }
    }
  }

  Word eval_heredoc_body(TSNode node) {
    Word w;
    read_backquotes(node, w);
    std::uint32_t pos = start(node);
    const std::uint32_t stop = end(node);
    const std::string_view src = s_.source();
    for (const Child& c : children(node)) {
      const std::uint32_t cs = start(c.node);
      const std::uint32_t ce = end(c.node);
      if (!ts_node_is_named(c.node) || cs < pos || ce > stop) {
        continue;
      }
      if (cs > pos) {
        w.text += heredoc_unescape(src.substr(pos, cs - pos));
      }
      const NodeKind k = kind(c.node);
      if (k == NodeKind::HeredocContent) {
        w.text += heredoc_unescape(text(c.node));
      } else if (is_word_kind(k)) {
        merge(w, eval_word(c.node));
      } else {
        w.text += heredoc_unescape(text(c.node));
      }
      pos = ce;
    }
    if (stop > pos) {
      w.text += heredoc_unescape(src.substr(pos, stop - pos));
    }
    return w;
  }

  const ParsedScript& s_;
  ScriptKind kind_;
  const ModelLimits& limits_;
  ScriptModel& m_;
  std::vector<std::uint32_t>& subst_depth_of_;
  NestedQueue& queue_;
  const std::set<std::string>& assigned_;
  LoopFacts& facts_;
  std::uint32_t origin_;
  std::uint32_t depth_;
  Env env_;
  Context ctx_;
  std::string function_;
  bool partial_;  // reading code with unknown values (NestedRequest::partial)
  std::uint32_t subst_depth_{0};
  std::uint32_t subst_owner_{kNone};
  std::vector<std::uint32_t> open_substitutions_;
  std::string assign_target_;
  std::optional<std::string> failure_;
  std::vector<LoopBinding> loops_;  // enclosing loops over literal words (1.0.3)
  std::optional<Attachment> attached_;
  bool replaying_{false};  // re-evaluating eval arguments: record nothing
  std::size_t branches_{0};  // around the current statement, in its function
  std::size_t rounds_{0};    // the same for loops
  std::size_t pipes_{0};     // pipelines around the current statement
  // Values variables may have (1.0.4).
  struct Change {
    std::string name;
    std::optional<Variable> before;
  };
  std::vector<Change> log_;                  // changes of env_, undone at the end of a scope
  Alternative alternative_;                  // which of the other values this model uses
  std::vector<Write> writes_;                // assignments of this script, by offset
  std::vector<std::string> uncertain_;       // variables with other values in the current word
  std::size_t word_depth_{0};
  std::map<std::string, std::string> references_;  // declare -n NAME=TARGET
};

// tee / crontab - content comes from the previous pipeline stage.
void resolve_stdin_content(ScriptModel& m, const ModelLimits& limits) {
  for (FileOp& f : m.file_ops) {
    if (f.content.has_value() || f.command == kNone || (f.via != "tee" && f.via != "crontab")) {
      continue;
    }
    const Command& c = m.commands[f.command];
    if (c.pipeline == kNone || c.stage == 0) {
      continue;
    }
    const std::vector<std::uint32_t>& before = m.pipelines[c.pipeline].stages[c.stage - 1];
    if (before.size() == 1) {
      f.content = known_output(m, m.commands[before.front()], limits.max_static_output);
    }
  }
}

// 1.0.3: a loop resolution stands only if the complete model, nested code
// included, shows no trap, nameref or attribute, no assignment of IFS, and no
// call to a script function (one defined in nested code too) in the loop body
// before the eval. Otherwise its nested code stays in the model, but the
// eval is again computed text for the analyzer (Origin::how is renamed).
void revoke_loop_resolutions(ScriptModel& m, const LoopFacts& facts,
                             const std::set<std::string>& assigned) {
  const bool all = facts.trap || facts.nameref_or_attributes || facts.ifs ||
                   assigned.count("IFS") != 0 || assigned.count(std::string(kAnyName)) != 0;
  for (const LoopResolution& r : facts.resolutions) {
    bool revoke = all;
    for (std::uint32_t k = r.first_command; !revoke && k < r.eval_command && k < m.commands.size();
         ++k) {
      revoke = facts.functions.count(m.commands[k].base) != 0;
    }
    if (!revoke) {
      continue;
    }
    for (Origin& o : m.origins) {
      if (o.command == r.eval_command && o.how == kLoopEval) {
        o.how = std::string(kLoopEvalRevoked);
      }
    }
    for (OpaqueCode& o : m.opaque) {
      if (o.command == r.eval_command && o.how == kLoopEval) {
        o.how = std::string(kLoopEvalRevoked);
      }
    }
  }
}

}  // namespace

bool is_job_scheduler(std::string_view base) noexcept {
  return base == "at" || base == "batch";
}

std::optional<std::string> known_output(const ScriptModel& model, const Command& command,
                                        std::size_t max_bytes) {
  if (command.pipeline == kNone) {
    return static_stdout(command, command.stdin_text, max_bytes);
  }
  const Pipeline& p = model.pipelines[command.pipeline];
  std::optional<std::string> data;
  for (std::size_t s = 0; s <= command.stage && s < p.stages.size(); ++s) {
    if (p.stages[s].size() != 1) {
      return std::nullopt;
    }
    const Command& stage = model.commands[p.stages[s].front()];
    data = static_stdout(stage, s == 0 ? stage.stdin_text : data, max_bytes);
    if (!data.has_value()) {
      return std::nullopt;
    }
  }
  return data;
}

std::optional<std::string> with_unknown_values(std::string text) {
  for (const std::string_view unknown : {"$((...))", "$(...)"}) {
    for (std::size_t at = text.find(unknown); at != std::string::npos;
         at = text.find(unknown, at)) {
      text.replace(at, unknown.size(), kUnknownValue);
    }
  }
  return text.find("(...)") == std::string::npos ? std::optional(std::move(text)) : std::nullopt;
}

std::vector<std::uint32_t> feeding_commands(const ScriptModel& model, const Command& command) {
  std::vector<std::uint32_t> out;
  std::uint32_t stage = command.stage;
  for (std::uint32_t p = command.pipeline; p != kNone;) {
    const Pipeline& pipeline = model.pipelines[p];
    for (std::uint32_t s = 0; s < stage && s < pipeline.stages.size(); ++s) {
      out.insert(out.end(), pipeline.stages[s].begin(), pipeline.stages[s].end());
    }
    stage = pipeline.parent_stage;
    p = pipeline.parent;
  }
  return out;
}

std::vector<std::uint32_t> previous_stage(const ScriptModel& model, const Command& command) {
  std::uint32_t stage = command.stage;
  for (std::uint32_t p = command.pipeline; p != kNone;) {
    const Pipeline& pipeline = model.pipelines[p];
    if (stage > 0 && stage <= pipeline.stages.size()) {
      return pipeline.stages[stage - 1];
    }
    stage = pipeline.parent_stage;
    p = pipeline.parent;
  }
  return {};
}

bool feeds_a_pipe(const ScriptModel& model, const Command& command) noexcept {
  std::uint32_t stage = command.stage;
  for (std::uint32_t p = command.pipeline; p != kNone;) {
    const Pipeline& pipeline = model.pipelines[p];
    if (std::size_t{stage} + 1 < pipeline.stages.size()) {
      return true;
    }
    stage = pipeline.parent_stage;
    p = pipeline.parent;
  }
  return false;
}

std::vector<std::uint32_t> fed_commands(const ScriptModel& model, const Command& command) {
  std::vector<std::uint32_t> out;
  std::uint32_t stage = command.stage;
  for (std::uint32_t p = command.pipeline; p != kNone;) {
    const Pipeline& pipeline = model.pipelines[p];
    for (std::size_t s = std::size_t{stage} + 1; s < pipeline.stages.size(); ++s) {
      out.insert(out.end(), pipeline.stages[s].begin(), pipeline.stages[s].end());
    }
    stage = pipeline.parent_stage;
    p = pipeline.parent;
  }
  return out;
}

std::vector<Alternative> further_models(const ScriptModel& first) {
  std::vector<Alternative> out;
  for (std::uint32_t v = 1; v <= first.alternatives; ++v) {
    out.emplace_back(v);
  }
  for (std::uint32_t v = 0; first.dash_differs && v <= first.alternatives; ++v) {
    out.emplace_back(v, true);
  }
  return out;
}

Result<ScriptModel> build_model(const ParsedScript& script, ScriptKind kind,
                                bash::BashParser& parser, const ModelLimits& limits,
                                Alternative alternative, std::span<const WrittenCode> written) {
  ScriptModel model;
  model.kind = kind;
  std::vector<std::uint32_t> subst_depth_of;
  NestedQueue queue;
  queue.files = written;
  queue.written.resize(written.size());
  for (std::size_t i = 0; i < written.size(); ++i) {
    queue.runs.emplace(written[i].command, i);
  }
  std::set<std::string> assigned;
  LoopFacts facts;
  {
    collect_assigned_names(script, assigned);
    collect_loop_facts(script, facts);
    Builder b(script, kind, limits, model, subst_depth_of, queue, assigned, facts, kNone, 0, Env{},
              Context::TopLevel, std::string{}, alternative);
    b.run();
    if (b.failure().has_value()) {
      return fail(ErrorCode::InternalAnalyzerUnavailable, "script model limit: " + *b.failure());
    }
  }
  struct Budget {
    std::size_t next{0};
    std::size_t scripts{0};
    std::size_t bytes{0};
  };
  Budget known;
  Budget partial;
  Budget files;
  KeptWords kept_words;
  // Adds the commands whose words are kept elsewhere: false when there are none.
  const auto add_kept_words = [&]() -> Result<bool> {
    const std::vector<KeptCommand> found = kept_words.next(model);
    for (const KeptCommand& kept : found) {
      const Command& runner = model.commands[kept.runner];
      const std::uint32_t depth =
          runner.origin == kNone ? 0 : model.origins[runner.origin].depth;
      const auto origin = static_cast<std::uint32_t>(model.origins.size());
      const std::uint32_t offset =
          runner.origin == kNone ? runner.offset : model.origins[runner.origin].offset;
      Builder b(script, kind, limits, model, subst_depth_of, queue, assigned, facts, origin, depth,
                Env{}, runner.context, runner.function, alternative);
      model.origins.push_back(Origin{kept.how, offset, depth, false, kept.runner,
                                     !kept.command.name.is_static || !all_static(kept.command.args)});
      const std::uint32_t idx = b.add_kept(kept.command);
      if (b.failure().has_value()) {
        return fail(ErrorCode::InternalAnalyzerUnavailable, "script model limit: " + *b.failure());
      }
      kept_words.placed(kept, idx);
    }
    return !found.empty();
  };
  for (;;) {
    if (known.next == queue.known.size() && partial.next == queue.partial.size()) {
      const Result<bool> more = add_kept_words();
      if (!more) {
        return fail(more.error());
      }
      if (*more) {
        continue;
      }
      if (files.next == queue.written.size()) {
        break;
      }
    }
    Budget& budget = known.next < queue.known.size()       ? known
                     : partial.next < queue.partial.size() ? partial
                                                           : files;
    NestedRequest req;
    if (&budget != &files) {
      req = std::move((&budget == &known ? queue.known : queue.partial)[budget.next++]);
    } else if (std::optional<NestedRequest>& file = queue.written[budget.next++];
               file.has_value()) {
      req = std::move(*file);
    } else {
      continue;
    }
    const auto opaque = [&](std::string reason) {
      if (!req.partial) {
        model.opaque.push_back(
            OpaqueCode{req.how, req.outer_offset, std::move(reason), req.decoded, req.command});
      }
    };
    if (req.depth > limits.max_nesting) {
      opaque("nested code exceeds the nesting limit of " + std::to_string(limits.max_nesting));
      continue;
    }
    if (req.over_budget || budget.scripts >= limits.max_nested_scripts ||
        req.code.size() > limits.max_nested_bytes - budget.bytes) {
      opaque("nested code exceeds the analysis budget");
      continue;
    }
    ++budget.scripts;
    budget.bytes += req.code.size();
    bash::ParseLimits plimits;
    plimits.max_bytes = limits.max_nested_bytes;
    plimits.timeout = std::chrono::milliseconds(2'000);
    auto parsed = parser.parse(req.code, plimits);
    if (!parsed) {
      opaque(std::string(bash::to_string(parsed.error().kind)) + ": " + parsed.error().detail);
      continue;
    }
    const auto origin = static_cast<std::uint32_t>(model.origins.size());
    model.origins.push_back(
        Origin{req.how, req.outer_offset, req.depth, req.decoded, req.command, req.partial});
    collect_assigned_names(*parsed, assigned);
    collect_loop_facts(*parsed, facts);
    Builder nested(*parsed, kind, limits, model, subst_depth_of, queue, assigned, facts, origin,
                   req.depth, std::move(req.env), req.context, std::move(req.function),
                   alternative, req.partial);
    if (req.substitution != kNone) {
      nested.run_substitution(req.substitution, req.command);
    } else {
      nested.run();
    }
    if (nested.failure().has_value()) {
      return fail(ErrorCode::InternalAnalyzerUnavailable,
                  "script model limit: " + *nested.failure());
    }
  }
  if (!kept_words.complete()) {
    model.opaque.push_back(OpaqueCode{"a command kept in variables or arguments", 0,
                                      std::string(kKeptTooComplex), false, kNone});
  }
  revoke_loop_resolutions(model, facts, assigned);
  resolve_stdin_content(model, limits);
  return model;
}

}  // namespace packguard::analyzers::shell
