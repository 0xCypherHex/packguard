// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <array>
#include <cstdio>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <utility>

#include <packguard/analyzers/perl_analyzer.hpp>
#include <packguard/analyzers/text_scan.hpp>

namespace packguard::analyzers {

namespace {

using perl::kNoIndex;
using perl::Quote;
using perl::QuoteKind;
using perl::Token;
using perl::TokenKind;
using perl::Unit;

struct RuleText {
  std::string_view id;
  std::string_view rationale;
  std::string_view remediation;
};

constexpr RuleText kUniText{
    kRuleInvisibleUnicode,
    "The script contains bidirectional control or zero-width characters. Editors, terminals and "
    "code review tools render such text differently from how perl executes it (\"Trojan "
    "Source\"), so the code a reviewer sees is not the code that runs.",
    "Do not install the package. Inspect the exact bytes at the reported line and column (for "
    "example with `cat -A` or a hex viewer); legitimate maintainer scripts never need these "
    "characters."};
constexpr RuleText kEntropyText{
    kRuleHighEntropy,
    "A long string literal has the statistical profile of encoded or encrypted data (Shannon "
    "entropy above 4.8 bits per character). Embedded blobs are how payloads are smuggled past "
    "review before being decoded and run.",
    "Decode the literal in isolation and check what it contains and where it is used."};
constexpr RuleText kDynText{
    kRulePerlDynamicCode,
    "The maintainer script evaluates Perl code that is only known at run time (string eval of "
    "computed text, s///ee, do/require of a computed or writable file, modules loaded from a "
    "writable or computed directory). That code cannot be reviewed and may be fetched or "
    "assembled from attacker-controlled data while dpkg runs the script as root.",
    "Review where the evaluated text or loaded file comes from. Maintainer scripts should only "
    "run fixed, reviewable code from the package and the distribution's Perl modules."};
constexpr RuleText kCmdText{
    kRulePerlCommand,
    "The maintainer script starts an external program whose name or command line is computed at "
    "run time (system, exec, backticks, qx, readpipe, a piped open, IPC modules, syscall) or "
    "feeds code to an interpreter through a pipe. The command that runs as root cannot be "
    "reviewed from the package.",
    "Check which values reach the command. Maintainer scripts should run fixed programs with "
    "list-form arguments (system('/usr/sbin/foo', $arg))."};
constexpr RuleText kNetText{
    kRulePerlNetwork,
    "The maintainer script uses network modules or socket functions (IO::Socket, LWP, "
    "HTTP::Tiny, Net::*, Socket, socket()). Packages must be self-contained: network access "
    "during installation bypasses signature and checksum verification, and receiving data that "
    "is then evaluated or executed runs unreviewed remote code as root.",
    "Do not install the package. Files a package needs belong in the package itself; report the "
    "package to its distributor."};
constexpr RuleText kDecodeText{
    kRulePerlDecodeExec,
    "Encoded, packed or otherwise transformed data (pack/unpack, MIME::Base64, uncompress, "
    "chr/reverse assembly, tr/// rotation) is evaluated as Perl code, run as a command or piped "
    "into an interpreter. Decode-to-exec hides the real payload from reviewers and from "
    "scanners; legitimate maintainer scripts have no reason to ship code they only reveal at "
    "run time.",
    "Do not install the package. Decode the payload in isolation (without executing it) and "
    "review what it does; report the package to its distributor."};

std::string clip(std::string_view s, std::size_t max) {
  return printable_excerpt(s, max);
}

bool is_word_char(char c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

template <std::size_t N>
bool in(const std::array<std::string_view, N>& set, std::string_view value) noexcept {
  return std::find(set.begin(), set.end(), value) != set.end();
}

// --- values ------------------------------------------------------------------------

// A string whose parts are statically known text or run-time values. Unknown
// parts carry the shell variable name used as their placeholder.
struct Piece {
  bool known{true};
  std::string text;
};

struct Value {
  std::vector<Piece> pieces;
  bool list{false};  // an array or list with unknown elements

  [[nodiscard]] bool constant() const noexcept {
    return !list && std::all_of(pieces.begin(), pieces.end(), [](const Piece& p) { return p.known; });
  }
  [[nodiscard]] std::string literal() const {
    std::string out;
    for (const Piece& p : pieces) {
      if (p.known) {
        out += p.text;
      }
    }
    return out;
  }
  [[nodiscard]] std::size_t size() const noexcept {
    std::size_t n = 0;
    for (const Piece& p : pieces) {
      n += p.text.size();
    }
    return n;
  }
  void text(std::string_view t) {
    if (t.empty()) {
      return;
    }
    if (!pieces.empty() && pieces.back().known) {
      pieces.back().text += t;
    } else {
      pieces.push_back(Piece{true, std::string(t)});
    }
  }
  void unknown(std::string name) { pieces.push_back(Piece{false, std::move(name)}); }
  void append(const Value& v) {
    for (const Piece& p : v.pieces) {
      if (p.known) {
        text(p.text);
      } else {
        pieces.push_back(p);
      }
    }
    list = list || v.list;
  }
};

std::string shell_name(std::string_view perl_name) {
  std::string out = "perl_";
  for (const char c : perl_name) {
    if (is_word_char(c)) {
      out.push_back(c);
    } else if (c == ':') {
      out.push_back('_');
    }
    if (out.size() >= 48) {
      break;
    }
  }
  if (out == "perl_") {
    out += "expr";
  }
  return out;
}

Value unknown_value(std::string name, bool list = false) {
  Value v;
  v.unknown(std::move(name));
  v.list = list;
  return v;
}

// Single-quoted shell word. Text after a NUL byte is dropped (execve and
// open(2) stop there too).
std::string sq(std::string_view s) {
  s = s.substr(0, s.find('\0'));
  std::string out = "'";
  for (const char c : s) {
    if (c == '\'') {
      out += "'\\''";
    } else {
      out.push_back(c);
    }
  }
  out.push_back('\'');
  return out;
}

// One shell word for a command argument or path: known text quoted, unknown
// parts as "${name}".
std::string shell_word(const Value& v) {
  if (v.pieces.empty()) {
    return "''";
  }
  std::string out;
  for (const Piece& p : v.pieces) {
    if (p.known) {
      out += sq(p.text);
    } else {
      out += "\"${" + p.text + "}\"";
    }
  }
  return out;
}

// Shell code (the argument of sh -c): known text verbatim, unknown parts as ${name}.
std::string shell_code(const Value& v) {
  std::string out;
  for (const Piece& p : v.pieces) {
    if (p.known) {
      out += std::string_view(p.text).substr(0, p.text.find('\0'));
    } else {
      out += "${" + p.text + "}";
    }
  }
  return out;
}

// True when the program word of a shell command line is not statically known.
// Leading NAME=value assignments are skipped; the first other word is the
// program.
bool program_dynamic(const Value& v) {
  struct Word {
    std::string prefix;  // known text before the first unknown part
    bool unknown{false};
  };
  std::vector<Word> words;
  bool active = false;
  const auto blank = [](char c) { return c == ' ' || c == '\t' || c == '\n'; };
  for (const Piece& p : v.pieces) {
    if (!p.known) {
      if (!active) {
        words.emplace_back();
        active = true;
      }
      words.back().unknown = true;
      continue;
    }
    for (const char c : p.text) {
      if (blank(c)) {
        active = false;
        continue;
      }
      if (!active) {
        words.emplace_back();
        active = true;
      }
      if (!words.back().unknown) {
        words.back().prefix.push_back(c);
      }
    }
    if (words.size() > 256) {
      break;
    }
  }
  for (const Word& w : words) {
    const std::size_t eq = w.prefix.find('=');
    if (eq != std::string::npos && eq > 0 &&
        std::all_of(w.prefix.begin(), w.prefix.begin() + static_cast<std::ptrdiff_t>(eq),
                    is_word_char)) {
      continue;
    }
    return w.unknown;
  }
  return false;
}

std::string base_program(std::string_view word) {
  const std::size_t slash = word.rfind('/');
  return std::string(slash == std::string_view::npos ? word : word.substr(slash + 1));
}

bool is_interpreter_program(std::string_view base) {
  constexpr std::array<std::string_view, 12> kShells = {"sh",   "bash", "dash",    "zsh",
                                                        "ksh",  "mksh", "ash",     "busybox",
                                                        "node", "nodejs", "tclsh", "wish"};
  constexpr std::array<std::string_view, 5> kPrefixes = {"perl", "python", "ruby", "php", "lua"};
  if (in(kShells, base)) {
    return true;
  }
  return std::any_of(kPrefixes.begin(), kPrefixes.end(),
                     [&](std::string_view p) { return base.starts_with(p); });
}

// First word of a known command line ("" when unknown).
std::string first_word(const Value& v) {
  if (v.pieces.empty() || !v.pieces.front().known) {
    return {};
  }
  std::string_view t = v.pieces.front().text;
  while (!t.empty() && (t.front() == ' ' || t.front() == '\t')) {
    t.remove_prefix(1);
  }
  const std::size_t e = t.find_first_of(" \t\n;|&");
  return std::string(t.substr(0, e));
}

// --- module tables -----------------------------------------------------------------------

bool module_matches(std::string_view module, std::string_view prefix) {
  return module == prefix ||
         (module.size() > prefix.size() + 2 && module.starts_with(prefix) &&
          module.substr(prefix.size(), 2) == "::");
}

constexpr std::array<std::string_view, 33> kNetworkModules = {
    "IO::Socket",     "Socket",        "Socket6",       "LWP",           "HTTP::Tiny",
    "HTTP::Lite",     "HTTP::GHTTP",   "HTTP::Async",   "HTTP::Client",  "Net::HTTP",
    "Net::HTTPS",     "Net::FTP",      "Net::SFTP",     "Net::SSH",      "Net::SSH2",
    "Net::OpenSSH",   "Net::Telnet",   "Net::SMTP",     "Net::POP3",     "Net::IMAP",
    "Net::DNS",       "Net::Ping",     "Net::IRC",      "Net::Curl",     "Net::SSLeay",
    "Net::LDAP",      "Net::Server",   "WWW::Curl",     "WWW::Mechanize", "Mojo::UserAgent",
    "AnyEvent::HTTP", "File::Fetch",   "URI::Fetch",
};

bool is_network_module(std::string_view m) {
  if (module_matches(m, "IO::Socket::UNIX")) {
    return false;  // local IPC
  }
  return std::any_of(kNetworkModules.begin(), kNetworkModules.end(),
                     [&](std::string_view p) { return module_matches(m, p); }) ||
         module_matches(m, "Furl") || module_matches(m, "Mojo::IOLoop") ||
         module_matches(m, "AnyEvent::Socket");
}

// Modules that rewrite the source or extend the grammar before perl compiles
// it: what the lexer sees is not what runs.
std::optional<std::string_view> grammar_changer(std::string_view m) {
  constexpr std::array<std::string_view, 12> kPrefixes = {
      "Filter",         "Acme",           "Inline",        "Devel::Declare", "Keyword",
      "Module::Compile", "B::Hooks::Parser", "Spiffy",      "Switch",         "Syntax::Feature",
      "Text::Balanced::Filter", "Perl6::Rules",
  };
  for (const std::string_view p : kPrefixes) {
    if (module_matches(m, p)) {
      return p;
    }
  }
  return std::nullopt;
}

constexpr std::array<std::string_view, 19> kDecodeFunctions = {
    "pack",       "unpack",        "decode_base64", "decode_base64url", "decode_base32",
    "decode_b64", "b64decode",     "from_base64",   "uncompress",       "inflate",
    "memGunzip",  "memInflate",    "gunzip",        "uudecode",         "decompress",
    "chr",        "reverse",       "unxz",          "decode_qp",
};

// Core and common modules whose functions run external commands.
constexpr std::array<std::string_view, 7> kRunnerModules = {
    "IPC::Cmd", "IPC::Run", "IPC::Run3", "IPC::Open2", "IPC::Open3", "IPC::System::Simple",
    "IO::Pipe",
};
constexpr std::array<std::string_view, 13> kRunnerFunctions = {
    "open2", "open3",    "run",   "runx",    "capture", "capturex", "systemx",
    "run3",  "run_forked", "start", "harness", "reader",  "writer",
};

constexpr std::array<std::string_view, 9> kSocketBuiltins = {
    "socket",        "connect",       "bind",        "listen",     "accept",
    "gethostbyname", "gethostbyaddr", "getaddrinfo", "getnameinfo",
};

// Builtins and trusted module functions that never alias-modify their
// scalar arguments.
constexpr std::array<std::string_view, 96> kPureFunctions = {
    "print",     "printf",    "say",        "die",       "warn",      "sprintf",   "join",
    "length",    "defined",   "exists",     "lc",        "uc",        "lcfirst",   "ucfirst",
    "index",     "rindex",    "ref",        "scalar",    "return",    "system",    "exec",
    "unlink",    "chmod",     "chown",      "rename",    "link",      "symlink",   "mkdir",
    "rmdir",     "readlink",  "utime",      "stat",      "lstat",     "abs",       "int",
    "hex",       "oct",       "chr",        "ord",       "sqrt",      "exit",      "kill",
    "sleep",     "quotemeta", "split",      "keys",      "values",    "each",      "eval",
    "require",   "do",        "glob",       "pack",      "unpack",    "crypt",     "push",
    "unshift",   "delete",    "close",      "binmode",   "readpipe",  "if",        "unless",
    "while",     "until",     "elsif",      "input",     "go",        "get",       "set",
    "fset",      "fget",      "metaget",    "title",     "subst",     "version",   "capb",
    "beginblock", "endblock", "stop",       "register",  "unregister", "purge",    "settitle",
    "info",      "progress",  "data",       "x_loadtemplatefile", "copy", "move",  "cp",
    "mv",        "make_path", "mkpath",     "remove_tree", "rmtree",
};

constexpr std::array<std::string_view, 9> kModifyingFunctions = {
    "chomp", "chop", "undef", "substr", "vec", "tie", "lock", "pos", "select",
};

// Builtins that store into one argument only: (name, argument index).
// open(my $fh, '<', $path) assigns $fh but only reads $path.
constexpr std::array<std::pair<std::string_view, std::size_t>, 11> kStoringFunctions = {{
    {"open", 0},    {"sysopen", 0}, {"opendir", 0}, {"socket", 0}, {"socketpair", 0},
    {"accept", 0},  {"pipe", 0},    {"read", 1},    {"sysread", 1}, {"recv", 1},
    {"binmode", 99},
}};

constexpr std::array<std::string_view, 10> kAliasingFunctions = {
    "map", "grep", "sort", "first", "any", "all", "none", "for", "foreach", "local",
};

constexpr std::array<std::string_view, 16> kAssignOps = {
    "=",  ".=",  "+=",  "-=",  "*=",  "/=",  "%=",  "x=",
    "||=", "&&=", "//=", "|=",  "&=",  "^=",  "<<=", ">>=",
};

constexpr std::array<std::string_view, 8> kWritableDirs = {
    "/tmp", "/var/tmp", "/dev/shm", "/run/user", "/home", "/var/crash", "/run/lock", "/var/lock",
};

bool under_writable_dir(std::string_view path) {
  return std::any_of(kWritableDirs.begin(), kWritableDirs.end(), [&](std::string_view d) {
    return path == d || (path.starts_with(d) && path.size() > d.size() && path[d.size()] == '/');
  });
}

std::string_view base_name(std::string_view ident) {
  if (ident.starts_with("CORE::") && !ident.starts_with("CORE::GLOBAL::")) {
    ident.remove_prefix(6);
  }
  return ident;
}

std::string var_name(std::string_view text) {
  // $x ${x} ${ x } @x %x &x *x $#x $::x $main::x ${^NAME}
  std::size_t i = 0;
  while (i < text.size() && (text[i] == '$' || text[i] == '@' || text[i] == '%' ||
                             text[i] == '&' || text[i] == '*' || text[i] == '#')) {
    ++i;
    if (i == 2 && text[0] == '$' && text[1] == '#') {
      break;
    }
  }
  std::string_view name = text.substr(i);
  if (name.starts_with("{") && name.ends_with("}")) {
    name = name.substr(1, name.size() - 2);
  }
  while (!name.empty() && (name.front() == ' ' || name.front() == '\t' || name.front() == '\n')) {
    name.remove_prefix(1);
  }
  while (!name.empty() && (name.back() == ' ' || name.back() == '\t' || name.back() == '\n')) {
    name.remove_suffix(1);
  }
  std::string out(name);
  for (std::size_t k = 0; k < out.size(); ++k) {
    if (out[k] == '\'') {
      out.replace(k, 1, "::");
    }
  }
  if (out.starts_with("main::")) {
    out.erase(0, 6);
  } else if (out.starts_with("::")) {
    out.erase(0, 2);
  }
  return out;
}

char sigil_of(std::string_view text) {
  return text.empty() ? '\0' : text.front();
}

bool is_op(const Token& t, std::string_view s) noexcept {
  return t.kind == TokenKind::Operator && t.text == s;
}
bool is_ident(const Token& t, std::string_view s) noexcept {
  return t.kind == TokenKind::Identifier && t.text == s;
}

struct Range {
  std::uint32_t b{0};
  std::uint32_t e{0};
  [[nodiscard]] bool empty() const noexcept { return b >= e; }
};

struct Call {
  Range all;
  std::vector<Range> args;
  bool parens{false};
};

std::optional<std::uint64_t> parse_number(std::string_view text) {
  std::string digits;
  for (const char c : text) {
    if (c != '_') {
      digits.push_back(c);
    }
  }
  if (digits.empty()) {
    return std::nullopt;
  }
  std::uint64_t v = 0;
  const auto accumulate = [&](std::string_view d, unsigned base) -> bool {
    if (d.empty()) {
      return false;
    }
    for (const char c : d) {
      unsigned digit = 0;
      if (c >= '0' && c <= '9') {
        digit = static_cast<unsigned>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        digit = static_cast<unsigned>(c - 'a' + 10);
      } else if (c >= 'A' && c <= 'F') {
        digit = static_cast<unsigned>(c - 'A' + 10);
      } else {
        return false;
      }
      if (digit >= base || v > (UINT64_MAX - digit) / base) {
        return false;
      }
      v = v * base + digit;
    }
    return true;
  };
  bool okay = false;
  if (digits.size() > 2 && digits[0] == '0' && (digits[1] == 'x' || digits[1] == 'X')) {
    okay = accumulate(std::string_view(digits).substr(2), 16);
  } else if (digits.size() > 2 && digits[0] == '0' && (digits[1] == 'b' || digits[1] == 'B')) {
    okay = accumulate(std::string_view(digits).substr(2), 2);
  } else if (digits.size() > 2 && digits[0] == '0' && (digits[1] == 'o' || digits[1] == 'O')) {
    okay = accumulate(std::string_view(digits).substr(2), 8);
  } else if (digits.size() > 1 && digits[0] == '0') {
    okay = accumulate(std::string_view(digits).substr(1), 8);
  } else {
    okay = accumulate(digits, 10);
  }
  return okay ? std::optional<std::uint64_t>(v) : std::nullopt;
}

std::string octal(std::uint64_t v) {
  std::array<char, 32> buf{};
  std::snprintf(buf.data(), buf.size(), "%llo", static_cast<unsigned long long>(v));
  return buf.data();
}

// Encoded payloads consist only of their alphabet (see ast_analyzer.cpp).
bool encoded_alphabet(std::string_view s) noexcept {
  std::size_t slashes = 0;
  std::size_t i = 0;
  for (; i < s.size(); ++i) {
    const char c = s[i];
    if (is_word_char(c) || c == '+' || c == '-') {
      continue;
    }
    if (c == '/') {
      ++slashes;
      continue;
    }
    break;
  }
  const std::size_t padding_start = i;
  while (i < s.size() && s[i] == '=') {
    ++i;
  }
  if (i != s.size() || s.size() - padding_start > 2) {
    return false;
  }
  return slashes <= std::max<std::size_t>(2, s.size() / 24);
}

bool is_hex_text(std::string_view s) noexcept {
  return std::all_of(s.begin(), s.end(), [](char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
  });
}

// --- finding collection -------------------------------------------------------------

struct Pending {
  std::string rule_id;
  Severity severity{Severity::High};
  Confidence confidence{Confidence::High};
  double weight{1.0};
  SourceLocation where;
  std::string evidence;
  std::string rationale;
  std::string remediation;
};

class Collector {
 public:
  explicit Collector(const ScriptInput& input) : input_(input) {}

  void add(Pending p) {
    if (p.evidence.size() > kMaxScriptEvidenceBytes) {
      p.evidence.resize(kMaxScriptEvidenceBytes - 3);
      p.evidence += "...";
    }
    const std::string key = p.rule_id + '\x1f' + std::to_string(p.where.line) + ':' +
                            std::to_string(p.where.column) + '\x1f' + p.evidence;
    if (!seen_.insert(key).second) {
      return;
    }
    auto& bucket = by_rule_[p.rule_id];
    if (bucket.size() >= kMaxScriptFindingsPerRulePerScript) {
      ++omitted_[p.rule_id];
      return;
    }
    Finding f;
    f.rule_id = p.rule_id;
    f.category = Category::Script;
    f.severity = p.severity;
    f.confidence = p.confidence;
    f.score_weight = p.weight;
    f.artifact_path = input_.artifact_path;
    f.location = p.where;
    f.evidence = std::move(p.evidence);
    f.rationale = p.rationale.substr(0, kMaxRationaleLength);
    f.remediation = p.remediation.substr(0, kMaxRemediationLength);
    f.artifact_sha256 = input_.digest;
    bucket.push_back(std::move(f));
  }

  std::vector<Finding> take() {
    std::vector<Finding> out;
    for (auto& [rule, bucket] : by_rule_) {
      if (const auto it = omitted_.find(rule); it != omitted_.end() && !bucket.empty()) {
        Finding& last = bucket.back();
        const std::string note =
            " [+" + std::to_string(it->second) + " more " + rule + " occurrences omitted]";
        if (last.evidence.size() + note.size() > kMaxEvidenceLength) {
          last.evidence.resize(kMaxEvidenceLength - note.size());
        }
        last.evidence += note;
      }
      for (Finding& f : bucket) {
        out.push_back(std::move(f));
      }
    }
    return out;
  }

 private:
  const ScriptInput& input_;
  std::set<std::string> seen_;
  std::map<std::string, std::vector<Finding>> by_rule_;
  std::map<std::string, std::size_t> omitted_;
};

// --- effects -------------------------------------------------------------------------

enum class EffectKind : std::uint8_t { Text, Write, Append, PipeTo };

struct Effect {
  EffectKind kind{EffectKind::Text};
  std::uint32_t offset{0};  // original-source offset of the Perl statement
  std::string what;         // "system()", "open '>'", ...
  std::string text;         // Text: shell command; PipeTo: the command
  Value path;               // Write / Append
  Value content;            // written / piped data
  bool has_content{false};
  bool content_decoded{false};
  bool interpreter{false};  // PipeTo an interpreter
};

struct VarInfo {
  std::size_t assignments{0};
  bool modified{false};
  bool declared_my{false};
  const Unit* unit{nullptr};
  Range rhs;
};

struct UnitToken {
  const Unit* unit{nullptr};
  std::uint32_t token{0};
  friend bool operator<(const UnitToken& a, const UnitToken& b) {
    return a.unit != b.unit ? std::less<const Unit*>()(a.unit, b.unit) : a.token < b.token;
  }
};

// --- the analysis ----------------------------------------------------------------------

class PerlAnalysis {
 public:
  PerlAnalysis(const ScriptInput& input, const CompiledRulePack& rules,
               const ScriptAnalysisOptions& options, bash::BashParser* parser)
      : in_(input), rules_(rules), options_(options), parser_(parser),
        limits_(options.perl_limits), index_(input.source),
        token_budget_(options.perl_limits.max_tokens) {}

  ScriptResult run() {
    ScriptResult result;
    scan_unicode();
    if (check_shebang()) {
      lex_all();
      if (main_lexed_) {
        collect_facts();
        detect();
        finish_pipes();
        analyze_effects();
        scan_entropy();
        escalate();
      }
    }
    Collector out(in_);
    for (Pending& p : pending_) {
      out.add(std::move(p));
    }
    result.findings = out.take();
    if (gap_.has_value()) {
      std::string detail = "perl script not verifiable: " + *gap_;
      if (detail.size() > kMaxCoverageDetailBytes) {
        detail.resize(kMaxCoverageDetailBytes - 3);
        detail += "...";
      }
      result.detail = std::move(detail);
      result.status = CoverageStatus::Unanalyzable;
    } else {
      result.status = CoverageStatus::Analyzed;
    }
    return result;
  }

 private:
  // --- locations, findings, gaps ----------------------------------------------------

  [[nodiscard]] SourceLocation where(const Unit& u, std::uint32_t offset) const {
    return index_.locate(u.original(offset));
  }

  [[nodiscard]] std::string line_excerpt(const Unit& u, std::uint32_t offset) const {
    return clip(index_.line_at(u.original(offset)), 200);
  }

  void gap_at(std::uint32_t original, std::string reason) {
    if (gap_.has_value()) {
      return;
    }
    const SourceLocation at = index_.locate(original);
    gap_ = std::move(reason) + " (line " + std::to_string(at.line) + ", column " +
           std::to_string(at.column) + ")";
  }
  void gap(const Unit& u, std::uint32_t offset, std::string reason) {
    gap_at(u.original(offset), std::move(reason));
  }

  void report(const RuleText& rule, Severity severity, Confidence confidence, const Unit& u,
              std::uint32_t offset, std::string what) {
    Pending p;
    p.rule_id = std::string(rule.id);
    p.severity = severity;
    p.confidence = confidence;
    p.where = where(u, offset);
    std::string context = line_excerpt(u, offset);
    p.evidence = std::move(what) + ": " + context;
    if (!u.how.empty()) {
      p.evidence += " [inside " + std::string(u.how) + "]";
    }
    p.rationale = std::string(rule.rationale);
    p.remediation = std::string(rule.remediation);
    pending_.push_back(std::move(p));
  }

  // --- Unicode (Phase 3 text scanner) ------------------------------------------------

  void scan_unicode() {
    std::size_t total = 0;
    const auto hits =
        find_invisible_characters(in_.source, kMaxScriptFindingsPerRulePerScript, total);
    for (const InvisibleChar& h : hits) {
      const SourceLocation at = index_.locate(h.offset);
      Pending p;
      p.rule_id = std::string(kUniText.id);
      p.severity = Severity::Critical;
      p.confidence = Confidence::High;
      p.where = at;
      p.evidence = codepoint_label(h.codepoint) + " " + std::string(unicode_name(h.codepoint)) +
                   " at line " + std::to_string(at.line) + ", column " +
                   std::to_string(at.column) + ": " +
                   printable_excerpt(index_.line_at(h.offset), 200);
      p.rationale = std::string(kUniText.rationale);
      p.remediation = std::string(kUniText.remediation);
      pending_.push_back(std::move(p));
    }
  }

  // --- #! line ---------------------------------------------------------------------------

  bool check_shebang() {
    std::string_view src = in_.source;
    if (!src.starts_with("#!")) {
      gap_at(0, "no #! line names perl");
      return false;
    }
    std::string_view line = src.substr(2, src.find('\n') == std::string_view::npos
                                              ? std::string_view::npos
                                              : src.find('\n') - 2);
    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    std::vector<std::string_view> words;
    std::size_t i = 0;
    while (i < line.size()) {
      while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) {
        ++i;
      }
      std::size_t k = i;
      while (k < line.size() && line[k] != ' ' && line[k] != '\t') {
        ++k;
      }
      if (k > i) {
        words.push_back(line.substr(i, k - i));
      }
      i = k;
    }
    if (words.empty()) {
      gap_at(0, "empty #! line");
      return false;
    }
    const auto perl_name = [](std::string_view name) {
      if (name == "perl") {
        return true;
      }
      if (!name.starts_with("perl5")) {
        return false;
      }
      return std::all_of(name.begin() + 4, name.end(),
                         [](char c) { return (c >= '0' && c <= '9') || c == '.'; });
    };
    std::size_t k = 0;
    const std::string_view interp = words[0];
    if (interp == "/usr/bin/env" || interp == "/bin/env") {
      k = 1;
      if (k < words.size() && words[k] == "-S") {
        ++k;
      }
      if (k >= words.size() || !perl_name(words[k])) {
        gap_at(0, "#! line runs env with something other than perl");
        return false;
      }
      ++k;
    } else {
      const std::size_t slash = interp.rfind('/');
      const std::string_view dir = slash == std::string_view::npos ? "" : interp.substr(0, slash);
      const std::string_view name =
          slash == std::string_view::npos ? interp : interp.substr(slash + 1);
      if (!perl_name(name) || (dir != "/usr/bin" && dir != "/bin")) {
        gap_at(0, "#! line names '" + clip(interp, 64) +
                      "', not the distribution's perl (/usr/bin/perl)");
        return false;
      }
      k = 1;
    }
    for (; k < words.size(); ++k) {
      const std::string_view w = words[k];
      if (w == "--") {
        break;
      }
      if (!w.starts_with("-") || w.size() < 2) {
        gap_at(0, "unexpected argument '" + clip(w, 64) + "' on the #! line");
        return false;
      }
      std::size_t c = 1;
      while (c < w.size()) {
        const char s = w[c];
        if (std::string_view("wWXTtnpasSUchvV").find(s) != std::string_view::npos) {
          ++c;
          continue;
        }
        if (s == 'l' || s == '0') {
          ++c;
          while (c < w.size() && ((w[c] >= '0' && w[c] <= '9') || (w[c] >= 'a' && w[c] <= 'f') ||
                                  (w[c] >= 'A' && w[c] <= 'F') || w[c] == 'x')) {
            ++c;
          }
          continue;
        }
        if (s == 'C') {
          ++c;
          while (c < w.size() && std::string_view("0123456789IOEioSADaL").find(w[c]) !=
                                     std::string_view::npos) {
            ++c;
          }
          continue;
        }
        if (s == 'i' || s == 'F') {
          break;  // the rest of the word is an extension / a split pattern
        }
        if (s == 'M' || s == 'm' || s == 'I') {
          std::string_view arg = w.substr(c + 1);
          if (arg.empty() && k + 1 < words.size()) {
            arg = words[++k];
          }
          if (s == 'I') {
            shebang_libs_.push_back(std::string(arg));
          } else {
            std::string_view module = arg;
            if (module.starts_with("-")) {
              module.remove_prefix(1);
            }
            module = module.substr(0, module.find_first_of("= "));
            shebang_modules_.push_back(std::string(module));
          }
          break;
        }
        gap_at(0, std::string("#! switch -") + s + " is not supported");
        return false;
      }
    }
    return true;
  }

  // --- lexing ------------------------------------------------------------------------------

  void lex_all() {
    subs_ = perl::declared_subs(in_.source);
    Unit main;
    main.text = in_.source;
    main.begin = 0;
    main.end = static_cast<std::uint32_t>(in_.source.size());
    units_.push_back(std::move(main));
    std::deque<std::size_t> queue{0};
    while (!queue.empty()) {
      const std::size_t idx = queue.front();
      queue.pop_front();
      Unit& u = units_[idx];
      lexed_bytes_ += u.end - u.begin;
      if (lexed_bytes_ > limits_.max_lexed_bytes) {
        gap(u, u.begin, "nested code regions exceed " + std::to_string(limits_.max_lexed_bytes) +
                            " bytes in total");
        if (idx == 0) {
          return;
        }
        u.tokens.clear();
        u.quotes.clear();
        continue;
      }
      std::vector<perl::NestedRegion> nested;
      const auto problem = perl::lex(u, subs_, limits_, token_budget_, nested);
      if (problem.has_value()) {
        if (u.lenient) {
          u.tokens.clear();
          u.quotes.clear();
          continue;
        }
        gap(u, problem->offset, problem->message);
        u.tokens.clear();
        u.quotes.clear();
        if (idx == 0) {
          return;
        }
        continue;
      }
      if (idx == 0) {
        main_lexed_ = true;
      }
      for (const perl::NestedRegion& r : nested) {
        if (units_.size() >= limits_.max_units) {
          gap(u, r.begin, "more than " + std::to_string(limits_.max_units) + " code regions");
          return;
        }
        Unit child;
        child.text = u.text;
        child.begin = r.begin;
        child.end = r.end;
        child.anchor = u.anchor;
        child.depth = u.depth;
        child.lenient = r.lenient;
        child.how = r.how;
        // An s///e replacement is a block of statements; interpolated
        // subscripts and ${ } blocks are expressions.
        child.statements = r.how.starts_with("s///");
        units_.push_back(std::move(child));
        queue.push_back(units_.size() - 1);
      }
      find_constant_evals(idx, queue);
    }
  }

  void add_owned_unit(const Unit& parent, std::uint32_t offset, std::string text,
                      std::string_view how, std::deque<std::size_t>& queue) {
    if (parent.depth + 1 > limits_.max_nesting) {
      gap(parent, offset,
          "string eval nested deeper than " + std::to_string(limits_.max_nesting) + " levels");
      return;
    }
    if (owned_bytes_ + text.size() > limits_.max_nested_bytes || units_.size() >= limits_.max_units) {
      gap(parent, offset, "too much code evaluated from constant strings");
      return;
    }
    owned_bytes_ += text.size();
    owned_.push_back(std::move(text));
    Unit child;
    child.text = owned_.back();
    child.begin = 0;
    child.end = static_cast<std::uint32_t>(owned_.back().size());
    child.anchor = parent.original(offset);
    child.depth = parent.depth + 1;
    child.how = how;
    units_.push_back(std::move(child));
    queue.push_back(units_.size() - 1);
  }

  void find_constant_evals(std::size_t idx, std::deque<std::size_t>& queue) {
    const Unit& u = units_[idx];
    if (u.how == "s///ee replacement") {
      const Value v = fold(u, Range{0, static_cast<std::uint32_t>(u.tokens.size())}, false);
      if (!u.tokens.empty() && v.constant()) {
        constant_ee_.insert(&u);
        add_owned_unit(u, u.begin, v.literal(), "s///ee of a constant string", queue);
      }
    }
    for (std::uint32_t i = 0; i < u.tokens.size(); ++i) {
      const Token& t = u.tokens[i];
      if (t.kind != TokenKind::Identifier || base_name(t.text) != "eval" || after_arrow(u, i) ||
          fat_comma_after(u, i)) {
        continue;
      }
      if (i + 1 < u.tokens.size() && is_op(u.tokens[i + 1], "{")) {
        continue;
      }
      const Call call = call_args(u, i, true);
      if (call.all.empty()) {
        continue;
      }
      const Value v = fold(u, call.all, false);
      if (v.constant()) {
        constant_evals_.insert(UnitToken{&u, i});
        add_owned_unit(u, t.offset, v.literal(), "eval of a constant string", queue);
      }
    }
  }

  // --- token helpers -----------------------------------------------------------------------

  static bool after_arrow(const Unit& u, std::uint32_t i) {
    return i > 0 && is_op(u.tokens[i - 1], "->");
  }
  static bool fat_comma_after(const Unit& u, std::uint32_t i) {
    return i + 1 < u.tokens.size() && is_op(u.tokens[i + 1], "=>");
  }
  static bool hash_key(const Unit& u, std::uint32_t i) {
    return i > 0 && i + 1 < u.tokens.size() && is_op(u.tokens[i - 1], "{") &&
           is_op(u.tokens[i + 1], "}");
  }

  static bool is_open_bracket(const Token& t) {
    return t.kind == TokenKind::Operator && (t.text == "(" || t.text == "[" || t.text == "{");
  }
  static bool is_close_bracket(const Token& t) {
    return t.kind == TokenKind::Operator && (t.text == ")" || t.text == "]" || t.text == "}");
  }

  // Arguments of the call whose name is token `i`.
  static Call call_args(const Unit& u, std::uint32_t i, bool named_unary,
                        std::uint32_t limit = kNoIndex) {
    Call c;
    const auto n = std::min(static_cast<std::uint32_t>(u.tokens.size()), limit);
    std::uint32_t j = i + 1;
    if (j < n && is_op(u.tokens[j], "(") && u.tokens[j].match != kNoIndex) {
      c.parens = true;
      c.all = Range{j + 1, u.tokens[j].match};
    } else {
      std::uint32_t k = j;
      while (k < n) {
        const Token& t = u.tokens[k];
        if (is_open_bracket(t) && t.match != kNoIndex) {
          k = t.match + 1;
          continue;
        }
        if (is_close_bracket(t) || is_op(t, ";")) {
          break;
        }
        if (t.kind == TokenKind::Identifier &&
            (t.text == "and" || t.text == "or" || t.text == "xor" || t.text == "if" ||
             t.text == "unless" || t.text == "while" || t.text == "until" || t.text == "foreach" ||
             t.text == "for")) {
          break;
        }
        if (named_unary && t.kind == TokenKind::Operator) {
          constexpr std::array<std::string_view, 26> kStop = {
              "<",  ">",  "<=", ">=", "==", "!=", "<=>", "~~", "&",  "|",  "^",   "&&", "||",
              "//", "..", "...", "?", ":",  "=",  ",",   "=>", "+=", "-=", ".=",  "||=", "//="};
          if (in(kStop, t.text)) {
            break;
          }
        }
        if (named_unary && t.kind == TokenKind::Identifier &&
            (t.text == "lt" || t.text == "gt" || t.text == "le" || t.text == "ge" ||
             t.text == "eq" || t.text == "ne" || t.text == "cmp")) {
          break;
        }
        ++k;
      }
      c.all = Range{j, k};
    }
    // Split at top-level commas.
    std::uint32_t start = c.all.b;
    std::uint32_t k = c.all.b;
    while (k < c.all.e) {
      const Token& t = u.tokens[k];
      if (is_open_bracket(t) && t.match != kNoIndex && t.match < c.all.e) {
        k = t.match + 1;
        continue;
      }
      if (is_op(t, ",") || is_op(t, "=>")) {
        if (k > start) {
          c.args.push_back(Range{start, k});
        }
        start = k + 1;
      }
      ++k;
    }
    if (c.all.e > start) {
      c.args.push_back(Range{start, c.all.e});
    }
    return c;
  }

  // --- folding ---------------------------------------------------------------------------

  Value quote_value(const Unit& u, const Quote& q, bool env) {
    Value v;
    if (q.kind == QuoteKind::Words) {
      std::string joined;
      for (std::size_t k = 0; k < q.words.size(); ++k) {
        if (k != 0) {
          joined.push_back(' ');
        }
        joined += q.words[k];
      }
      v.text(joined);
      v.list = q.words.size() != 1;
      return v;
    }
    for (const perl::Part& p : q.parts) {
      if (p.literal) {
        v.text(p.text);
        continue;
      }
      const perl::Interpolation& ip = q.interpolations[p.interpolation];
      if (ip.env_key.has_value()) {
        v.unknown(*ip.env_key);
      } else if (ip.simple && ip.sigil == '$') {
        v.append(scalar_value(var_name(ip.name), env));
      } else if (ip.simple) {
        v.unknown(shell_name(ip.name));
      } else {
        v.unknown(ip.name.empty() ? std::string("perl_expr") : shell_name(ip.name));
      }
      if (v.size() > limits_.max_value_bytes) {
        return unknown_value("perl_expr");
      }
    }
    (void)u;
    return v;
  }

  Value scalar_value(const std::string& name, bool env) {
    if (!env) {
      return unknown_value(shell_name(name));
    }
    const auto it = scalars_.find(name);
    if (it == scalars_.end() || !constant_candidate(name, it->second)) {
      return unknown_value(shell_name(name));
    }
    if (const auto m = memo_.find(name); m != memo_.end()) {
      return m->second;
    }
    if (visiting_.count(name) != 0 || visiting_.size() > 64) {
      return unknown_value(shell_name(name));
    }
    visiting_.insert(name);
    Value v = fold(*it->second.unit, it->second.rhs, true);
    visiting_.erase(name);
    if (v.list) {
      v = unknown_value(shell_name(name));
    }
    memo_[name] = v;
    return v;
  }

  [[nodiscard]] bool constant_candidate(const std::string& name, const VarInfo& v) const {
    if (constants_disabled_ || v.assignments != 1 || v.modified || v.unit == nullptr ||
        v.rhs.empty()) {
      return false;
    }
    if (!v.declared_my && (globals_unstable_ || !strict_refs())) {
      return false;
    }
    (void)name;
    return true;
  }

  // Folds an expression of string literals, numbers, constant variables,
  // `use constant` names, concatenation, repetition and a few pure builtins.
  Value fold(const Unit& u, Range r, bool env, int depth = 0) {
    if (r.empty()) {
      return Value{};
    }
    if (depth > 32) {
      return unknown_value("perl_expr");
    }
    // Split at top-level '.'; anything else at the top level makes the
    // expression opaque.
    std::vector<Range> terms;
    std::uint32_t start = r.b;
    for (std::uint32_t k = r.b; k < r.e; ++k) {
      const Token& t = u.tokens[k];
      if (is_open_bracket(t) && t.match != kNoIndex && t.match < r.e) {
        k = t.match;
        continue;
      }
      if (is_op(t, ".")) {
        terms.push_back(Range{start, k});
        start = k + 1;
        continue;
      }
      if (t.kind == TokenKind::Operator && t.text != "->" && t.text != "x" && t.text != "\\" &&
          !(k == r.b && (t.text == "(" || t.text == "["))) {
        if (!(is_open_bracket(t) || is_close_bracket(t))) {
          return unknown_value(placeholder(u, r));
        }
      }
    }
    terms.push_back(Range{start, r.e});
    Value out;
    for (const Range& term : terms) {
      out.append(fold_term(u, term, env, depth + 1));
      if (out.size() > limits_.max_value_bytes) {
        return unknown_value("perl_expr");
      }
    }
    return out;
  }

  std::string placeholder(const Unit& u, Range r) {
    if (r.e == r.b + 1 && u.tokens[r.b].kind == TokenKind::Variable) {
      return shell_name(var_name(u.tokens[r.b].text));
    }
    if (r.e >= r.b + 4 && u.tokens[r.b].kind == TokenKind::Variable &&
        var_name(u.tokens[r.b].text) == "ENV" && is_op(u.tokens[r.b + 1], "{")) {
      const Token& key = u.tokens[r.b + 2];
      if (key.kind == TokenKind::Identifier && is_op(u.tokens[r.b + 3], "}")) {
        return std::string(key.text);
      }
    }
    if (u.tokens[r.b].kind == TokenKind::Identifier) {
      return shell_name(u.tokens[r.b].text);
    }
    return "perl_expr";
  }

  Value fold_term(const Unit& u, Range r, bool env, int depth) {
    if (r.empty()) {
      return unknown_value("perl_expr");
    }
    const Token& first = u.tokens[r.b];
    // ( EXPR )
    if (is_op(first, "(") && first.match == r.e - 1) {
      const Range inner{r.b + 1, r.e - 1};
      for (std::uint32_t k = inner.b; k < inner.e; ++k) {
        const Token& t = u.tokens[k];
        if (is_open_bracket(t) && t.match != kNoIndex && t.match < inner.e) {
          k = t.match;
          continue;
        }
        if (is_op(t, ",")) {
          return unknown_value("perl_list", true);
        }
      }
      return fold(u, inner, env, depth + 1);
    }
    // TERM x N
    for (std::uint32_t k = r.b + 1; k + 1 < r.e; ++k) {
      if (is_op(u.tokens[k], "x") && k + 2 == r.e && u.tokens[k + 1].kind == TokenKind::Number) {
        const Value base = fold_term(u, Range{r.b, k}, env, depth + 1);
        const auto count = parse_number(u.tokens[k + 1].text);
        if (!base.constant() || !count.has_value() || *count > limits_.max_value_bytes ||
            base.size() * *count > limits_.max_value_bytes) {
          return unknown_value("perl_expr");
        }
        Value v;
        std::string s;
        for (std::uint64_t n = 0; n < *count; ++n) {
          s += base.literal();
        }
        v.text(s);
        return v;
      }
    }
    if (r.e == r.b + 1) {
      switch (first.kind) {
        case TokenKind::Quote: {
          const Quote& q = u.quotes[first.quote];
          if (q.kind == QuoteKind::Single || q.kind == QuoteKind::Double ||
              q.kind == QuoteKind::Heredoc || q.kind == QuoteKind::Words) {
            if (q.indented && q.interpolates) {
              return unknown_value("perl_heredoc");
            }
            return quote_value(u, q, env);
          }
          return unknown_value("perl_expr");
        }
        case TokenKind::Number: {
          const auto n = parse_number(first.text);
          if (n.has_value() && first.text.find_first_of(".eE") == std::string_view::npos) {
            Value v;
            v.text(std::to_string(*n));
            return v;
          }
          return unknown_value("perl_number");
        }
        case TokenKind::Variable: {
          const char sigil = sigil_of(first.text);
          const std::string name = var_name(first.text);
          if (sigil == '$') {
            return scalar_value(name, env);
          }
          return unknown_value(shell_name(name), sigil == '@' || sigil == '%');
        }
        case TokenKind::Identifier: {
          if (const auto c = constants_.find(std::string(first.text)); c != constants_.end()) {
            return c->second;
          }
          return unknown_value(shell_name(first.text));
        }
        default:
          return unknown_value("perl_expr");
      }
    }
    // $ENV{KEY}
    if (first.kind == TokenKind::Variable && var_name(first.text) == "ENV" &&
        sigil_of(first.text) == '$' && r.e == r.b + 4 && is_op(u.tokens[r.b + 1], "{")) {
      const Token& key = u.tokens[r.b + 2];
      std::string k;
      if (key.kind == TokenKind::Identifier) {
        k = std::string(key.text);
      } else if (key.kind == TokenKind::Quote) {
        const Value kv = quote_value(u, u.quotes[key.quote], false);
        if (kv.constant()) {
          k = kv.literal();
        }
      }
      if (!k.empty() && std::all_of(k.begin(), k.end(), is_word_char)) {
        return unknown_value(k);
      }
      return unknown_value("perl_env");
    }
    // File::Spec->catfile(A, B) / catdir: components joined by '/'.
    if (first.kind == TokenKind::Identifier &&
        (first.text == "File::Spec" || first.text == "File::Spec::Unix") && r.e >= r.b + 5 &&
        is_op(u.tokens[r.b + 1], "->") && u.tokens[r.b + 2].kind == TokenKind::Identifier &&
        (u.tokens[r.b + 2].text == "catfile" || u.tokens[r.b + 2].text == "catdir") &&
        is_op(u.tokens[r.b + 3], "(") && u.tokens[r.b + 3].match == r.e - 1) {
      return join_path(u, call_args(u, r.b + 2, false, r.e), env, depth);
    }
    // NAME(ARGS) for a few pure builtins.
    if (first.kind == TokenKind::Identifier) {
      const std::string_view fn = base_name(first.text);
      const Call call = call_args(u, r.b, false, r.e);
      const std::uint32_t call_end = call.parens ? u.tokens[r.b + 1].match + 1 : call.all.e;
      if (call_end == r.e) {
        if (const auto c = constants_.find(std::string(first.text));
            c != constants_.end() && call.all.empty()) {
          return c->second;
        }
        if (fn == "join" && !call.args.empty()) {
          const Value sep = fold(u, call.args[0], env, depth + 1);
          if (!sep.constant()) {
            return unknown_value("perl_join");
          }
          Value out;
          bool first_item = true;
          for (std::size_t a = 1; a < call.args.size(); ++a) {
            const Range arg = call.args[a];
            std::vector<Value> items;
            if (arg.e == arg.b + 1 && u.tokens[arg.b].kind == TokenKind::Quote &&
                u.quotes[u.tokens[arg.b].quote].kind == QuoteKind::Words) {
              for (const std::string& w : u.quotes[u.tokens[arg.b].quote].words) {
                Value wv;
                wv.text(w);
                items.push_back(std::move(wv));
              }
            } else {
              Value item = fold(u, arg, env, depth + 1);
              if (item.list) {
                return unknown_value("perl_join");
              }
              items.push_back(std::move(item));
            }
            for (const Value& item : items) {
              if (!first_item) {
                out.text(sep.literal());
              }
              first_item = false;
              out.append(item);
            }
          }
          return out;
        }
        if ((fn == "lc" || fn == "uc" || fn == "lcfirst" || fn == "ucfirst") &&
            call.args.size() == 1) {
          const Value a = fold(u, call.args[0], env, depth + 1);
          if (!a.constant()) {
            return unknown_value(shell_name(fn));
          }
          std::string s = a.literal();
          for (std::size_t k = 0; k < s.size(); ++k) {
            if ((fn == "lc" || (fn == "lcfirst" && k == 0)) && s[k] >= 'A' && s[k] <= 'Z') {
              s[k] = static_cast<char>(s[k] + 32);
            } else if ((fn == "uc" || (fn == "ucfirst" && k == 0)) && s[k] >= 'a' && s[k] <= 'z') {
              s[k] = static_cast<char>(s[k] - 32);
            }
          }
          Value v;
          v.text(s);
          return v;
        }
        if ((fn == "oct" || fn == "hex") && call.args.size() == 1) {
          const Value a = fold(u, call.args[0], env, depth + 1);
          if (a.constant()) {
            std::string s = a.literal();
            if (fn == "hex" && !s.starts_with("0x") && !s.starts_with("0X")) {
              s = "0x" + s;
            } else if (fn == "oct" && !s.starts_with("0")) {
              s = "0" + s;
            }
            if (const auto n = parse_number(s); n.has_value()) {
              Value v;
              v.text(std::to_string(*n));
              return v;
            }
          }
          return unknown_value(shell_name(fn));
        }
        if ((fn == "catfile" || fn == "catdir") &&
            (module_loaded("File::Spec::Functions") || first.text.starts_with("File::Spec"))) {
          return join_path(u, call, env, depth);
        }
        if (fn == "sprintf" && !call.args.empty()) {
          return fold_sprintf(u, call, env, depth);
        }
        if (fn == "chr" && call.args.size() == 1) {
          const Value a = fold(u, call.args[0], env, depth + 1);
          if (a.constant()) {
            if (const auto n = parse_number(a.literal()); n.has_value() && *n < 256) {
              Value v;
              v.text(std::string(1, static_cast<char>(*n)));
              return v;
            }
          }
          return unknown_value("perl_chr");
        }
        return unknown_value(shell_name(fn));
      }
    }
    // \ EXPR (a reference) and anything else: unknown.
    return unknown_value(placeholder(u, r));
  }

  [[nodiscard]] bool module_loaded(std::string_view m) const {
    return modules_.count(std::string(m)) != 0;
  }

  Value join_path(const Unit& u, const Call& call, bool env, int depth) {
    Value out;
    for (std::size_t a = 0; a < call.args.size(); ++a) {
      Value part = fold(u, call.args[a], env, depth + 1);
      if (part.list) {
        return unknown_value("perl_path");
      }
      if (a != 0) {
        out.text("/");
      }
      out.append(part);
    }
    return out;
  }

  // sprintf with %s, %d/%i/%u and %%; any other conversion is opaque.
  Value fold_sprintf(const Unit& u, const Call& call, bool env, int depth) {
    const Value format = fold(u, call.args[0], env, depth + 1);
    if (!format.constant()) {
      return unknown_value("perl_sprintf");
    }
    const std::string f = format.literal();
    Value out;
    std::size_t next = 1;
    for (std::size_t k = 0; k < f.size(); ++k) {
      if (f[k] != '%') {
        out.text(std::string_view(&f[k], 1));
        continue;
      }
      if (k + 1 >= f.size()) {
        return unknown_value("perl_sprintf");
      }
      const char conv = f[++k];
      if (conv == '%') {
        out.text("%");
        continue;
      }
      if ((conv != 's' && conv != 'd' && conv != 'i' && conv != 'u') ||
          next >= call.args.size()) {
        return unknown_value("perl_sprintf");
      }
      Value arg = fold(u, call.args[next++], env, depth + 1);
      if (arg.list) {
        return unknown_value("perl_sprintf");
      }
      if (conv != 's') {
        const std::string digits = arg.literal();
        const bool number = arg.constant() && !digits.empty() &&
                            std::all_of(digits.begin(), digits.end(),
                                        [](char c) { return c >= '0' && c <= '9'; });
        if (!number) {
          arg = unknown_value("perl_number");
        }
      }
      out.append(arg);
    }
    return out;
  }

  // Number of a numeric expression (chmod modes, sysopen flags).
  std::optional<std::uint64_t> number_value(const Unit& u, Range r) {
    if (r.e == r.b + 1 && u.tokens[r.b].kind == TokenKind::Number) {
      return parse_number(u.tokens[r.b].text);
    }
    const Value v = fold(u, r, true);
    if (!v.constant()) {
      return std::nullopt;
    }
    const std::string s = v.literal();
    if (s.empty() || !std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; })) {
      return std::nullopt;
    }
    // A string used as a number is decimal ("0755" + 0 == 755).
    std::uint64_t n = 0;
    for (const char c : s) {
      if (n > UINT64_MAX / 10 - 9) {
        return std::nullopt;
      }
      n = n * 10 + static_cast<std::uint64_t>(c - '0');
    }
    return n;
  }

  // Does the expression contain decoders or decoded variables?
  bool decodes(const Unit& u, Range r) const {
    for (std::uint32_t k = r.b; k < r.e && k < u.tokens.size(); ++k) {
      const Token& t = u.tokens[k];
      if (t.kind == TokenKind::Identifier) {
        std::string_view fn = base_name(t.text);
        const std::size_t sep = fn.rfind("::");
        if (sep != std::string_view::npos) {
          fn = fn.substr(sep + 2);
        }
        if ((in(kDecodeFunctions, fn) || t.text == "MIME::Base64::decode" ||
             t.text == "MIME::Base32::decode") &&
            !after_arrow(u, k) && !fat_comma_after(u, k)) {
          return true;
        }
      } else if (t.kind == TokenKind::Variable && sigil_of(t.text) == '$' &&
                 decoded_vars_.count(var_name(t.text)) != 0) {
        return true;
      } else if (t.kind == TokenKind::Quote) {
        const Quote& q = u.quotes[t.quote];
        for (const perl::Interpolation& ip : q.interpolations) {
          if (ip.sigil == '$' && decoded_vars_.count(var_name(ip.name)) != 0) {
            return true;
          }
        }
      }
    }
    return false;
  }

  // --- facts ---------------------------------------------------------------------------

  [[nodiscard]] bool strict_refs() const noexcept { return use_strict_ && !no_strict_; }

  void collect_facts() {
    for (const std::string& m : shebang_modules_) {
      note_module(units_[0], 0, m);
    }
    for (const std::string& dir : shebang_libs_) {
      Value v;
      v.text(dir);
      check_module_dir(units_[0], 0, v, "-I on the #! line");
    }
    for (const Unit& u : units_) {
      for (std::uint32_t i = 0; i < u.tokens.size(); ++i) {
        facts_for_token(u, i);
      }
      if (u.how == "s///ee replacement" && constant_ee_.count(&u) == 0) {
        constants_disabled_ = true;
      }
    }
    // Decoded-data taint flows through assignments in any order.
    for (std::size_t round = 0; round < 16; ++round) {
      bool changed = false;
      for (const Assignment& a : assignments_) {
        if (decoded_vars_.count(a.name) == 0 && decodes(*a.unit, a.rhs)) {
          decoded_vars_.insert(a.name);
          changed = true;
        }
      }
      if (!changed) {
        break;
      }
    }
    // Symbolic code references are only resolvable statically under strict refs.
    if (!strict_refs()) {
      for (const UnitToken& s : symbolic_sites_) {
        gap(*s.unit, s.unit->tokens[s.token].offset,
            "symbolic code reference without 'use strict' (refs); the code that runs is chosen "
            "at run time");
        break;
      }
    }
  }

  void facts_for_token(const Unit& u, std::uint32_t i) {
    const Token& t = u.tokens[i];
    const auto n = static_cast<std::uint32_t>(u.tokens.size());
    switch (t.kind) {
      case TokenKind::Identifier: {
        if (t.text.find("CORE::GLOBAL") != std::string_view::npos) {
          gap(u, t.offset, "CORE::GLOBAL:: overrides perl's builtin functions");
          return;
        }
        if (after_arrow(u, i) || fat_comma_after(u, i) || hash_key(u, i)) {
          return;
        }
        const std::string_view base = base_name(t.text);
        if ((t.text == "use" || t.text == "no") && i + 1 < n) {
          parse_use(u, i);
          return;
        }
        if (base == "require" && i + 1 < n) {
          const Token& next = u.tokens[i + 1];
          if (next.kind == TokenKind::Identifier) {
            note_module(u, next.offset, std::string(next.text));
          } else if (next.kind != TokenKind::Number) {
            const Call call = call_args(u, i, true);
            if (!fold(u, call.all, false).constant()) {
              globals_unstable_ = true;  // a loaded file can change package variables
            }
          }
          return;
        }
        if (base == "do" && i + 1 < n && !is_op(u.tokens[i + 1], "{")) {
          const Call call = call_args(u, i, true);
          if (!fold(u, call.all, false).constant()) {
            globals_unstable_ = true;
          }
          return;
        }
        if (base == "eval" && i + 1 < n && !is_op(u.tokens[i + 1], "{") &&
            constant_evals_.count(UnitToken{&u, i}) == 0) {
          constants_disabled_ = true;  // computed code can change any variable
          return;
        }
        if (base == "eval" && i + 1 >= n) {
          constants_disabled_ = true;
          return;
        }
        if (is_network_module_name(t.text) && i + 1 < n && is_op(u.tokens[i + 1], "->")) {
          network_sites_.push_back({&u, t.offset, "uses " + clip(t.text, 64)});
        }
        if (t.text == "sub" && i + 1 < n && u.tokens[i + 1].kind == TokenKind::Identifier) {
          std::string_view name = u.tokens[i + 1].text;
          const std::size_t sep = name.rfind("::");
          user_subs_.insert(std::string(sep == std::string_view::npos ? name : name.substr(sep + 2)));
        }
        return;
      }
      case TokenKind::Variable: {
        const char sigil = sigil_of(t.text);
        const std::string name = var_name(t.text);
        if (name.find("CORE::GLOBAL") != std::string::npos) {
          gap(u, t.offset, "CORE::GLOBAL:: overrides perl's builtin functions");
          return;
        }
        if (sigil == '$' && t.text.size() > 1 && t.text[1] != '#') {
          scalar_occurrence(u, i, name);
        } else if (sigil == '@' && name == "INC") {
          inc_modification(u, i);
        } else if (sigil == '&') {
          const std::string_view b = base_name(name);
          if (b == "system" || b == "exec" || b == "readpipe" || b == "syscall" ||
              (b == "open" && name.starts_with("CORE::"))) {
            command_refs_.push_back({&u, t.offset,
                                     "reference to the command builtin " + clip(name, 64)});
          } else {
            code_refs_.push_back({&u, t.offset, name});  // judged once modules are known
          }
        }
        if (sigil == '$' || sigil == '@' || sigil == '%') {
          if (i > 0 && u.tokens[i - 1].kind == TokenKind::Identifier &&
              (u.tokens[i - 1].text == "my" || u.tokens[i - 1].text == "state")) {
            scalars_[name].declared_my = scalars_[name].declared_my || sigil == '$';
          }
        }
        // $x =~ tr/// (rotation ciphers) taints $x.
        if (sigil == '$' && i + 2 < n && is_op(u.tokens[i + 1], "=~") &&
            u.tokens[i + 2].kind == TokenKind::Quote &&
            u.quotes[u.tokens[i + 2].quote].kind == QuoteKind::Transliterate) {
          decoded_vars_.insert(name);
        }
        // Code-reference calls: $code->(...)
        if (i + 2 < n && is_op(u.tokens[i + 1], "->") && is_op(u.tokens[i + 2], "(")) {
          symbolic_sites_.push_back(UnitToken{&u, i});
        }
        return;
      }
      case TokenKind::Cast: {
        if (t.text == "&") {
          symbolic_sites_.push_back(UnitToken{&u, i});
        } else if (t.text == "*" && i + 1 < n &&
                   (is_op(u.tokens[i + 1], "{") || u.tokens[i + 1].kind == TokenKind::Variable)) {
          symbolic_sites_.push_back(UnitToken{&u, i});
        }
        return;
      }
      case TokenKind::Operator: {
        // (my $c = '...') =~ tr/a-z/n-za-m/: the first scalar of the group is rotated.
        if (t.text == ")" && t.match != kNoIndex && i + 2 < n && is_op(u.tokens[i + 1], "=~") &&
            u.tokens[i + 2].kind == TokenKind::Quote &&
            u.quotes[u.tokens[i + 2].quote].kind == QuoteKind::Transliterate) {
          for (std::uint32_t k = t.match + 1; k < i; ++k) {
            const Token& v = u.tokens[k];
            if (v.kind == TokenKind::Variable && sigil_of(v.text) == '$') {
              decoded_vars_.insert(var_name(v.text));
              break;
            }
          }
        }
        // (EXPR)->(...), $h{x}->(...), $a[0]->(...)
        if (t.text == "->" && i > 0 && i + 1 < n && is_op(u.tokens[i + 1], "(") &&
            (is_op(u.tokens[i - 1], "}") || is_op(u.tokens[i - 1], "]") ||
             is_op(u.tokens[i - 1], ")"))) {
          symbolic_sites_.push_back(UnitToken{&u, i});
        }
        return;
      }
      default:
        return;
    }
  }

  [[nodiscard]] static bool is_network_module_name(std::string_view ident) {
    return ident.find("::") != std::string_view::npos && is_network_module(ident);
  }

  void note_module(const Unit& u, std::uint32_t offset, const std::string& module) {
    modules_.insert(module);
    if (const auto g = grammar_changer(module); g.has_value()) {
      gap(u, offset,
          "module " + clip(module, 64) + " rewrites or extends Perl syntax before compilation");
    }
    if (is_network_module(module)) {
      network_sites_.push_back({&u, offset, "loads the network module " + clip(module, 64)});
    }
  }

  void parse_use(const Unit& u, std::uint32_t i) {
    const bool use = u.tokens[i].text == "use";
    const auto n = static_cast<std::uint32_t>(u.tokens.size());
    const Token& next = u.tokens[i + 1];
    // Statement range.
    std::uint32_t end = i + 2;
    while (end < n && !is_op(u.tokens[end], ";")) {
      if (is_open_bracket(u.tokens[end]) && u.tokens[end].match != kNoIndex) {
        end = u.tokens[end].match;
      }
      ++end;
    }
    if (next.kind == TokenKind::Number) {
      // use VERSION: 5.12 and later enable strict.
      const std::string_view v = next.text;
      std::uint64_t minor = 0;
      bool modern = false;
      if (v.starts_with("v5.") || v.starts_with("5.")) {
        const std::string_view rest = v.substr(v.find('.') + 1);
        if (v.starts_with("v") || std::count(v.begin(), v.end(), '.') > 1) {
          minor = parse_number(rest.substr(0, rest.find('.'))).value_or(0);
        } else {
          // 5.012 / 5.012001: three digits of minor version.
          const std::string digits(rest.substr(0, 3));
          minor = parse_number(digits.empty() ? "0" : digits).value_or(0);
          if (digits.size() < 3) {
            minor *= digits.size() == 1 ? std::uint64_t{100} : std::uint64_t{10};
          }
        }
        modern = minor >= 12 && minor <= 99;
      }
      if (use && modern) {
        use_strict_ = true;
      }
      return;
    }
    if (next.kind != TokenKind::Identifier) {
      return;
    }
    const std::string module(next.text);
    const Range args{i + 2, end};
    const auto args_mention = [&](std::string_view word) {
      for (std::uint32_t k = args.b; k < args.e; ++k) {
        const Token& t = u.tokens[k];
        if (t.kind == TokenKind::Quote) {
          const Quote& q = u.quotes[t.quote];
          for (const std::string& w : q.words) {
            if (w == word) {
              return true;
            }
          }
          for (const perl::Part& p : q.parts) {
            if (p.literal && p.text.find(word) != std::string::npos) {
              return true;
            }
          }
        } else if (t.kind == TokenKind::Identifier && t.text == word) {
          return true;
        }
      }
      return false;
    };
    if (module == "strict") {
      const bool all = args.empty() || args_mention("refs");
      if (use && all && u.anchor == std::nullopt && &u == &units_[0] &&
          enclosing_open(u, i) == kNoIndex) {
        use_strict_ = true;
      } else if (!use && all) {
        no_strict_ = true;
      }
      return;
    }
    if (!use) {
      return;
    }
    if (module == "constant") {
      parse_constants(u, args);
      return;
    }
    if (module == "lib") {
      const Call c = list_of(u, args);
      for (const Range& a : c.args) {
        check_module_dir(u, u.tokens[a.b].offset, fold(u, a, true), "use lib");
      }
      return;
    }
    if (module == "re" && args_mention("eval")) {
      gap(u, next.offset, "use re 'eval' lets interpolated patterns run code");
      return;
    }
    if (module == "subs") {
      gap(u, next.offset, "use subs overrides perl's builtin functions");
      return;
    }
    if (module == "encoding") {
      gap(u, next.offset, "use encoding changes how the source is decoded");
      return;
    }
    if (module == "parent" || module == "base") {
      const Call c = list_of(u, args);
      for (const Range& a : c.args) {
        const Value v = fold(u, a, false);
        if (v.constant()) {
          const std::string words = v.literal();
          std::size_t p = 0;
          while (p < words.size()) {
            while (p < words.size() && words[p] == ' ') {
              ++p;
            }
            std::size_t q = p;
            while (q < words.size() && words[q] != ' ') {
              ++q;
            }
            if (q > p && words.substr(p, q - p) != "-norequire") {
              note_module(u, u.tokens[a.b].offset, std::string(words.substr(p, q - p)));
            }
            p = q;
          }
        }
      }
      note_module(u, next.offset, module);
      return;
    }
    if (module == "if") {
      const Call c = list_of(u, args);
      if (c.args.size() >= 2) {
        const Value m = fold(u, c.args[1], false);
        if (m.constant()) {
          note_module(u, u.tokens[c.args[1].b].offset, m.literal());
        } else {
          dynamic_loads_.push_back({&u, next.offset, "use if loads a module chosen at run time"});
        }
      }
      return;
    }
    note_module(u, next.offset, module);
  }

  // The comma-separated list in [args).
  static Call list_of(const Unit& u, Range args) {
    Call c;
    c.all = args;
    std::uint32_t start = args.b;
    for (std::uint32_t k = args.b; k < args.e; ++k) {
      const Token& t = u.tokens[k];
      if (is_open_bracket(t) && t.match != kNoIndex && t.match < args.e) {
        // A parenthesised or bracketed list: descend into it when it is the whole list.
        if (k == args.b && t.match == args.e - 1 && (t.text == "(" || t.text == "[")) {
          return list_of(u, Range{args.b + 1, args.e - 1});
        }
        k = t.match;
        continue;
      }
      if (is_op(t, ",") || is_op(t, "=>")) {
        if (k > start) {
          c.args.push_back(Range{start, k});
        }
        start = k + 1;
      }
    }
    if (args.e > start) {
      c.args.push_back(Range{start, args.e});
    }
    // Expand qw() into one range per... keep the token; callers fold words.
    return c;
  }

  void parse_constants(const Unit& u, Range args) {
    if (args.empty()) {
      return;
    }
    // use constant { A => 1, B => 'x' };
    if (is_op(u.tokens[args.b], "{") && u.tokens[args.b].match == args.e - 1) {
      const Call c = list_of(u, Range{args.b + 1, args.e - 1});
      for (std::size_t k = 0; k + 1 < c.args.size(); k += 2) {
        const Range key = c.args[k];
        if (key.e == key.b + 1 && u.tokens[key.b].kind == TokenKind::Identifier) {
          constants_[std::string(u.tokens[key.b].text)] = fold(u, c.args[k + 1], false);
        }
      }
      return;
    }
    // use constant NAME => EXPR;
    const Call c = list_of(u, args);
    if (c.args.size() == 2 && c.args[0].e == c.args[0].b + 1 &&
        u.tokens[c.args[0].b].kind == TokenKind::Identifier) {
      constants_[std::string(u.tokens[c.args[0].b].text)] = fold(u, c.args[1], false);
    }
  }

  void check_module_dir(const Unit& u, std::uint32_t offset, const Value& dir, std::string how) {
    if (!dir.constant()) {
      dynamic_loads_.push_back({&u, offset, how + " adds a directory computed at run time to the "
                                                  "module search path"});
      return;
    }
    const std::string d = dir.literal();
    if (d.empty() || d.front() != '/' || under_writable_dir(d)) {
      dynamic_loads_.push_back({&u, offset, how + " loads modules from the relative or writable "
                                                  "directory '" +
                                                  clip(d, 128) + "'"});
    }
  }

  void inc_modification(const Unit& u, std::uint32_t i) {
    // push @INC, DIR / unshift @INC, DIR / @INC = (...)
    const auto n = static_cast<std::uint32_t>(u.tokens.size());
    std::uint32_t k = i;
    if (k > 0 && is_op(u.tokens[k - 1], "(")) {
      --k;
    }
    const bool pushed = k > 0 && (is_ident(u.tokens[k - 1], "push") ||
                                  is_ident(u.tokens[k - 1], "unshift"));
    const bool assigned = i + 1 < n && is_op(u.tokens[i + 1], "=");
    if (!pushed && !assigned) {
      return;
    }
    const Call c = call_args(u, pushed ? k - 1 : i, false);
    for (std::size_t a = pushed ? 1 : 0; a < c.args.size(); ++a) {
      Range r = c.args[a];
      if (assigned && a == 0) {
        r.b = std::min<std::uint32_t>(r.b + 2, r.e);
      }
      if (!r.empty()) {
        check_module_dir(u, u.tokens[r.b].offset, fold(u, r, false), "@INC");
      }
    }
  }

  // --- scalar occurrences ------------------------------------------------------------

  // Innermost bracket token that encloses token i, or kNoIndex (computed
  // once per unit with a stack, so lookups are O(1)).
  std::uint32_t enclosing_open(const Unit& u, std::uint32_t i) {
    auto it = parents_.find(&u);
    if (it == parents_.end()) {
      std::vector<std::uint32_t> parent(u.tokens.size(), kNoIndex);
      std::vector<std::uint32_t> stack;
      for (std::uint32_t k = 0; k < u.tokens.size(); ++k) {
        const Token& t = u.tokens[k];
        if (is_close_bracket(t) && !stack.empty()) {
          stack.pop_back();
        }
        parent[k] = stack.empty() ? kNoIndex : stack.back();
        if (is_open_bracket(t)) {
          stack.push_back(k);
        }
      }
      it = parents_.emplace(&u, std::move(parent)).first;
    }
    return i < it->second.size() ? it->second[i] : kNoIndex;
  }

  static bool statement_boundary(const Unit& u, std::uint32_t i) {
    if (i == kNoIndex) {
      return true;
    }
    const Token& t = u.tokens[i];
    return is_op(t, ";") || is_op(t, "{") || is_op(t, "}");
  }

  // Index of the top-level argument that contains token `pos` in the
  // argument list starting at token `first` (kNoIndex when undecidable).
  static std::size_t argument_index(const Unit& u, std::uint32_t first, std::uint32_t pos) {
    std::size_t index = 0;
    std::size_t steps = 0;
    for (std::uint32_t k = first; k < pos && k < u.tokens.size(); ++k) {
      if (++steps > 512) {
        return kNoIndex;
      }
      const Token& t = u.tokens[k];
      if (is_open_bracket(t) && t.match != kNoIndex && t.match < pos) {
        k = t.match;
        continue;
      }
      if (is_op(t, ",") || is_op(t, "=>")) {
        ++index;
      }
    }
    return index;
  }

  // Does the call of `fn` whose arguments start at token `first` modify (or
  // alias) the scalar at token `pos`?
  bool call_modifies(std::string_view fn, const Unit& u, std::uint32_t first,
                     std::uint32_t pos) const {
    const std::string_view b = base_name(fn);
    for (const auto& [name, arg] : kStoringFunctions) {
      if (b == name && user_subs_.count(std::string(b)) == 0) {
        const std::size_t index = argument_index(u, first, pos);
        if (b == "pipe") {
          return index == kNoIndex || index <= 1;
        }
        return index == kNoIndex || index == arg;
      }
    }
    return modifies_arguments(fn);
  }

  // Is the function `fn` one that may modify (or alias) a scalar argument?
  bool modifies_arguments(std::string_view fn) const {
    const std::string_view b = base_name(fn);
    if (in(kModifyingFunctions, b) || in(kAliasingFunctions, b)) {
      return true;
    }
    for (const auto& entry : kStoringFunctions) {
      if (b == entry.first) {
        return true;
      }
    }
    if (in(kPureFunctions, b) && user_subs_.count(std::string(b)) == 0) {
      return false;
    }
    if (b.starts_with("db_")) {
      return false;
    }
    return true;  // user subs and unknown functions see their arguments through @_
  }

  void scalar_occurrence(const Unit& u, std::uint32_t i, const std::string& name) {
    const auto n = static_cast<std::uint32_t>(u.tokens.size());
    const Token* next = i + 1 < n ? &u.tokens[i + 1] : nullptr;
    const Token* prev = i > 0 ? &u.tokens[i - 1] : nullptr;
    VarInfo& info = scalars_[name];
    // $x[0] / $x{k}: an element of @x / %x.
    if (next != nullptr && (is_op(*next, "[") || is_op(*next, "{"))) {
      return;
    }
    if (prev != nullptr && prev->kind == TokenKind::Cast) {
      return;  // $$x: dereference, $x itself is read
    }
    // Decoded-data taint: $x = <expression with decoders>.
    if (next != nullptr && next->kind == TokenKind::Operator && in(kAssignOps, next->text)) {
      std::uint32_t e = i + 2;
      while (e < n && !is_op(u.tokens[e], ";") && !is_close_bracket(u.tokens[e]) &&
             !is_op(u.tokens[e], ",")) {
        if (is_open_bracket(u.tokens[e]) && u.tokens[e].match != kNoIndex) {
          e = u.tokens[e].match;
        }
        ++e;
      }
      assignments_.push_back(Assignment{name, &u, Range{i + 2, e}});
      if (decodes(u, Range{i + 2, e})) {
        decoded_vars_.insert(name);
      }
      const bool declared = prev != nullptr && prev->kind == TokenKind::Identifier &&
                            (prev->text == "my" || prev->text == "our" || prev->text == "state");
      const std::uint32_t before = declared ? (i >= 2 ? i - 2 : kNoIndex) : (i >= 1 ? i - 1 : kNoIndex);
      const bool statement = next->text == "=" && statement_boundary(u, before) &&
                             (e >= n || is_op(u.tokens[e], ";") || is_op(u.tokens[e], "}"));
      if (statement) {
        ++info.assignments;
        info.unit = &u;
        info.rhs = Range{i + 2, e};
        if (declared && prev->text != "our") {
          info.declared_my = true;
        }
      } else {
        info.modified = true;
      }
      return;
    }
    // my ($x) = EXPR; declares and assigns one scalar (EXPR in list context:
    // a list value folds to "unknown", a string to itself).
    if (prev != nullptr && next != nullptr && is_op(*prev, "(") && is_op(*next, ")") && i >= 2 &&
        i + 2 < n && is_op(u.tokens[i + 2], "=") && u.tokens[i - 2].kind == TokenKind::Identifier &&
        (u.tokens[i - 2].text == "my" || u.tokens[i - 2].text == "state") &&
        statement_boundary(u, i >= 3 ? i - 3 : kNoIndex)) {
      std::uint32_t e = i + 3;
      while (e < n && !is_op(u.tokens[e], ";") && !is_close_bracket(u.tokens[e])) {
        if (is_open_bracket(u.tokens[e]) && u.tokens[e].match != kNoIndex) {
          e = u.tokens[e].match;
        }
        ++e;
      }
      assignments_.push_back(Assignment{name, &u, Range{i + 3, e}});
      if (decodes(u, Range{i + 3, e})) {
        decoded_vars_.insert(name);
      }
      if (e >= n || is_op(u.tokens[e], ";") || is_op(u.tokens[e], "}")) {
        ++info.assignments;
        info.unit = &u;
        info.rhs = Range{i + 3, e};
        info.declared_my = true;
      } else {
        info.modified = true;
      }
      return;
    }
    if (prev != nullptr && (is_op(*prev, "\\") || is_op(*prev, "++") || is_op(*prev, "--"))) {
      info.modified = true;
      return;
    }
    if (next != nullptr && (is_op(*next, "++") || is_op(*next, "--"))) {
      info.modified = true;
      return;
    }
    if (next != nullptr && (is_op(*next, "=~") || is_op(*next, "!~")) && i + 2 < n &&
        u.tokens[i + 2].kind == TokenKind::Quote) {
      const Quote& q = u.quotes[u.tokens[i + 2].quote];
      if ((q.kind == QuoteKind::Substitute || q.kind == QuoteKind::Transliterate) &&
          q.flags.find('r') == std::string::npos) {
        info.modified = true;
      }
      return;
    }
    if (prev != nullptr && prev->kind == TokenKind::Identifier &&
        (prev->text == "my" || prev->text == "our" || prev->text == "local" ||
         prev->text == "state" || prev->text == "for" || prev->text == "foreach")) {
      info.modified = true;  // declaration without a value, local, loop variable
      return;
    }
    // Enclosing groups.
    std::uint32_t pos = i;
    for (int guard = 0; guard < 256; ++guard) {
      const std::uint32_t open = enclosing_open(u, pos);
      // Paren-less calls before the occurrence in the same statement.
      if (scan_back_for_call(u, pos, open)) {
        info.modified = true;
        return;
      }
      if (open == kNoIndex) {
        return;
      }
      const Token& o = u.tokens[open];
      if (o.text == "{") {
        return;  // a block, a subscript or an anonymous hash: copies
      }
      if (o.text == "[") {
        pos = open;  // anonymous array (copies) or a slice: keep looking outward
        continue;
      }
      // '('
      if (o.match != kNoIndex && o.match + 1 < n && is_op(u.tokens[o.match + 1], "=")) {
        info.modified = true;  // list assignment
        return;
      }
      if (open > 0) {
        const Token& before = u.tokens[open - 1];
        if (before.kind == TokenKind::Identifier) {
          if (before.text == "my" || before.text == "our" || before.text == "local" ||
              before.text == "state" || before.text == "for" || before.text == "foreach") {
            info.modified = true;
            return;
          }
          if (open >= 2 && u.tokens[open - 2].kind == TokenKind::Identifier &&
              (u.tokens[open - 2].text == "for" || u.tokens[open - 2].text == "foreach")) {
            info.modified = true;  // for my $i ($x, ...): aliases
            return;
          }
          if (before.text == "if" || before.text == "unless" || before.text == "while" ||
              before.text == "until" || before.text == "elsif" || before.text == "return" ||
              before.text == "and" || before.text == "or" || before.text == "not") {
            pos = open;
            continue;
          }
          if (call_modifies(before.text, u, open + 1, i)) {
            info.modified = true;
            return;
          }
          // A pure call: the value is copied; the call itself may be an
          // argument of something else.
          pos = open - 1;
          continue;
        }
        if (is_op(before, "->") || before.kind == TokenKind::Variable || is_op(before, "}")) {
          info.modified = true;  // method / code-ref call, &name(...), map {...} (...)
          return;
        }
      }
      pos = open;  // grouping parentheses
    }
  }

  // Looks back from token `pos` to the start of its statement (or `open`)
  // for a paren-less call that receives the token as an argument.
  bool scan_back_for_call(const Unit& u, std::uint32_t pos, std::uint32_t open) const {
    std::uint32_t k = pos;
    const std::uint32_t stop = open == kNoIndex ? 0 : open + 1;
    std::size_t steps = 0;
    while (k > stop) {
      if (++steps > 512) {
        return true;  // too far to decide: treat the variable as modified
      }
      --k;
      const Token& t = u.tokens[k];
      if (is_close_bracket(t) && t.match != kNoIndex && t.match < k) {
        k = t.match;
        continue;
      }
      if (is_op(t, ";") || is_op(t, "=") || (t.kind == TokenKind::Operator && in(kAssignOps, t.text))) {
        return false;
      }
      if (t.kind != TokenKind::Identifier || after_arrow(u, k) || fat_comma_after(u, k)) {
        continue;
      }
      const std::string_view w = t.text;
      if (w == "if" || w == "unless" || w == "while" || w == "until" || w == "and" || w == "or" ||
          w == "xor" || w == "not" || w == "return" || w == "eq" || w == "ne" || w == "lt" ||
          w == "gt" || w == "le" || w == "ge" || w == "cmp" || w == "x" || w == "my" ||
          w == "our") {
        if (w == "if" || w == "unless" || w == "while" || w == "until" || w == "and" ||
            w == "or" || w == "xor") {
          return false;
        }
        continue;
      }
      if (w == "for" || w == "foreach") {
        return true;
      }
      // A bareword followed directly by '(' is a call whose parentheses were
      // skipped above; it does not take this token unless it is the callee.
      if (k + 1 < u.tokens.size() && is_op(u.tokens[k + 1], "(")) {
        continue;
      }
      if (call_modifies(w, u, k + 1, pos)) {
        // Filehandles and constants are barewords too: STDERR, FH, PI.
        const bool upper = std::all_of(w.begin(), w.end(), [](char c) {
          return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == ':';
        });
        if (upper) {
          continue;
        }
        return true;
      }
    }
    return false;
  }

  // --- detection -------------------------------------------------------------------------

  bool imported(std::string_view module, std::string_view fn) const {
    if (user_subs_.count(std::string(fn)) != 0) {
      return false;
    }
    return modules_.count(std::string(module)) != 0;
  }

  void detect() {
    // Module-level facts become findings.
    for (const Site& s : network_sites_) {
      add_network(*s.unit, s.offset, s.what);
    }
    for (const Site& s : dynamic_loads_) {
      report(kDynText, Severity::High, Confidence::Medium, *s.unit, s.offset, s.what);
      dynamic_code_ = true;
    }
    for (const Site& s : command_refs_) {
      report(kCmdText, Severity::High, Confidence::Medium, *s.unit, s.offset, s.what);
      dynamic_command_ = true;
    }
    // \&IPC::Cmd::run, &open3 (imported): a command runner called through a
    // reference runs a command line the analyzer cannot see.
    for (const Site& s : code_refs_) {
      std::string_view fn = s.what;
      std::string_view module;
      if (const std::size_t sep = fn.rfind("::"); sep != std::string_view::npos) {
        module = fn.substr(0, sep);
        fn = fn.substr(sep + 2);
      }
      const bool runner =
          in(kRunnerFunctions, fn) &&
          (in(kRunnerModules, module) ||
           (module.empty() && user_subs_.count(std::string(fn)) == 0 &&
            std::any_of(kRunnerModules.begin(), kRunnerModules.end(), [&](std::string_view m) {
              return modules_.count(std::string(m)) != 0;
            })));
      if (runner) {
        report(kCmdText, Severity::High, Confidence::Medium, *s.unit, s.offset,
               "reference to the command runner " + clip(s.what, 64));
        dynamic_command_ = true;
      }
    }
    for (const Unit& u : units_) {
      if ((u.how == "s///ee replacement") && constant_ee_.count(&u) == 0) {
        if (decodes(u, Range{0, static_cast<std::uint32_t>(u.tokens.size())})) {
          decode_exec(u, u.begin, "s///ee evaluates decoded data as Perl code");
        } else {
          report(kDynText, Severity::High, Confidence::High, u, u.begin,
                 "s///ee evaluates computed text as Perl code");
          dynamic_code_ = true;
        }
      }
      for (std::uint32_t i = 0; i < u.tokens.size(); ++i) {
        detect_token(u, i);
      }
    }
  }

  void add_network(const Unit& u, std::uint32_t offset, std::string what) {
    network_ = true;
    network_findings_.push_back(pending_.size());
    report(kNetText, Severity::High, Confidence::High, u, offset, std::move(what));
  }

  void decode_exec(const Unit& u, std::uint32_t offset, std::string what) {
    report(kDecodeText, Severity::Critical, Confidence::High, u, offset, what);
    gap(u, offset, what + "; the payload cannot be verified statically");
  }

  void detect_token(const Unit& u, std::uint32_t i) {
    const Token& t = u.tokens[i];
    const auto n = static_cast<std::uint32_t>(u.tokens.size());
    if (t.kind == TokenKind::Quote) {
      const Quote& q = u.quotes[t.quote];
      if (q.kind == QuoteKind::Command || q.kind == QuoteKind::HeredocCommand) {
        const Value v = quote_value(u, q, true);
        bool decoded = false;
        for (const perl::Interpolation& ip : q.interpolations) {
          decoded = decoded || (ip.sigil == '$' && decoded_vars_.count(var_name(ip.name)) != 0);
        }
        command(u, t.offset, {v}, {decoded},
                q.kind == QuoteKind::HeredocCommand ? "<<`EOF` command" : "backticks/qx");
      }
      return;
    }
    if (t.kind == TokenKind::Operator && t.text == "->" && i > 0 && i + 1 < n &&
        u.tokens[i + 1].kind == TokenKind::Identifier) {
      method_call(u, i);
      return;
    }
    if (t.kind != TokenKind::Identifier || after_arrow(u, i) || fat_comma_after(u, i) ||
        hash_key(u, i) || (i > 0 && is_ident(u.tokens[i - 1], "sub"))) {
      return;
    }
    const std::string_view full = t.text;
    std::string_view fn = base_name(full);
    std::string_view module;
    if (const std::size_t sep = fn.rfind("::"); sep != std::string_view::npos) {
      module = fn.substr(0, sep);
      fn = fn.substr(sep + 2);
    }
    const bool builtin = module.empty();
    if (builtin) {
      if (fn == "eval") {
        detect_eval(u, i);
      } else if (fn == "do" || fn == "require") {
        detect_load(u, i, fn);
      } else if (fn == "system" || fn == "exec") {
        detect_system(u, i, fn);
      } else if (fn == "readpipe") {
        const Call c = call_args(u, i, true);
        const Value v = c.all.empty() ? unknown_value("perl__") : fold(u, c.all, true);
        command(u, t.offset, {v}, {decodes(u, c.all)}, "readpipe()");
      } else if (fn == "open") {
        detect_open(u, i);
      } else if (fn == "sysopen") {
        detect_sysopen(u, i);
      } else if (fn == "syscall") {
        report(kCmdText, Severity::High, Confidence::High, u, t.offset,
               "syscall() invokes raw system calls");
        dynamic_command_ = true;
      } else if (fn == "print" || fn == "printf" || fn == "say") {
        detect_print(u, i, fn == "printf");
      } else if (fn == "syswrite") {
        const Call c = call_args(u, i, false);
        if (c.args.size() >= 2) {
          append_content(handle_key(u, c.args[0]), fold(u, c.args[1], true),
                         decodes(u, c.args[1]));
        }
      } else if (fn == "close") {
        const Call c = call_args(u, i, true);
        if (!c.args.empty()) {
          handles_.erase(handle_key(u, c.args[0]));
        }
      } else if (in(kSocketBuiltins, fn) && user_subs_.count(std::string(fn)) == 0) {
        add_network(u, t.offset, std::string(fn) + "() uses network sockets");
      } else if (fn == "unlink" || fn == "rename" || fn == "link" || fn == "symlink" ||
                 fn == "chmod" || fn == "chown" || fn == "mkdir" || fn == "rmdir" ||
                 fn == "truncate") {
        detect_file_builtin(u, i, fn);
      }
    }
    // Module functions (imported or fully qualified).
    const auto from = [&](std::string_view mod) {
      return module == mod || (builtin && imported(mod, fn));
    };
    if ((fn == "copy" || fn == "cp" || fn == "syscopy" || fn == "move" || fn == "mv") &&
        from("File::Copy")) {
      const Call c = call_args(u, i, false);
      if (c.args.size() >= 2) {
        const bool move = fn == "move" || fn == "mv";
        add_text(u, t.offset, std::string(module.empty() ? "" : "File::Copy::") + std::string(fn) +
                                  "()",
                 std::string(move ? "mv " : "cp ") + shell_path(fold(u, c.args[0], true)) + " " +
                     shell_path(fold(u, c.args[1], true)));
      }
    } else if ((fn == "make_path" || fn == "mkpath" || fn == "remove_tree" || fn == "rmtree") &&
               from("File::Path")) {
      const Call c = call_args(u, i, false);
      std::string words;
      for (const Range& a : c.args) {
        if (is_op(u.tokens[a.b], "{") || (u.tokens[a.b].kind == TokenKind::Operator &&
                                          u.tokens[a.b].text == "\\")) {
          continue;  // options
        }
        words += " " + shell_path(fold(u, a, true));
      }
      if (!words.empty()) {
        const bool remove = fn == "remove_tree" || fn == "rmtree";
        add_text(u, t.offset, std::string(fn) + "()",
                 std::string(remove ? "rm -rf" : "mkdir -p") + words);
      }
    } else if ((fn == "write_file" || fn == "append_file" || fn == "overwrite_file") &&
               from("File::Slurp")) {
      const Call c = call_args(u, i, false);
      if (!c.args.empty()) {
        Value content;
        bool decoded = false;
        for (std::size_t a = 1; a < c.args.size(); ++a) {
          const Token& first = u.tokens[c.args[a].b];
          if (a == 1 && (is_op(first, "{") || is_op(first, "\\"))) {
            continue;
          }
          content.append(fold(u, c.args[a], true));
          decoded = decoded || decodes(u, c.args[a]);
        }
        add_write(u, t.offset, std::string(fn) + "()", fn == "append_file",
                  fold(u, c.args[0], true), &content, decoded, {});
      }
    } else if ((fn == "write_text" || fn == "write_binary") && from("File::Slurper")) {
      const Call c = call_args(u, i, false);
      if (c.args.size() >= 2) {
        Value content = fold(u, c.args[1], true);
        add_write(u, t.offset, std::string(fn) + "()", false, fold(u, c.args[0], true), &content,
                  false, {});
      }
    } else if ((fn == "open2" && from("IPC::Open2")) || (fn == "open3" && from("IPC::Open3"))) {
      const Call c = call_args(u, i, false);
      const std::size_t skip = fn == "open2" ? 2 : 3;
      if (c.args.size() > skip) {
        command_args(u, t.offset, c, skip, std::string(fn) + "()");
      }
    } else if ((fn == "run" || fn == "runx" || fn == "capture" || fn == "capturex" ||
                fn == "systemx") &&
               from("IPC::System::Simple")) {
      Call c = call_args(u, i, false);
      std::size_t skip = 0;
      if (!c.args.empty() && (is_op(u.tokens[c.args[0].b], "[") ||
                              is_ident(u.tokens[c.args[0].b], "EXIT_ANY"))) {
        skip = 1;
      }
      if (c.args.size() > skip) {
        command_args(u, t.offset, c, skip, std::string(fn) + "()");
      }
    } else if ((fn == "run" || fn == "run_forked") && from("IPC::Cmd")) {
      detect_ipc_cmd(u, i, fn);
    } else if ((fn == "run" || fn == "start" || fn == "harness") && from("IPC::Run")) {
      detect_ipc_run(u, i, fn);
    } else if (fn == "run3" && from("IPC::Run3")) {
      detect_ipc_run(u, i, fn);
    } else if (fn == "dl_load_file" || fn == "dl_install_xsub") {
      report(kDynText, Severity::High, Confidence::Medium, u, t.offset,
             std::string(fn) + "() loads native code");
      dynamic_code_ = true;
    } else if (fn == "path" && from("Path::Tiny")) {
      detect_path_tiny(u, i);
    }
  }

  // --- eval / do / require ------------------------------------------------------------------

  void detect_eval(const Unit& u, std::uint32_t i) {
    const auto n = static_cast<std::uint32_t>(u.tokens.size());
    if (i + 1 < n && is_op(u.tokens[i + 1], "{")) {
      return;  // block eval: exception handling, the code is right here
    }
    if (constant_evals_.count(UnitToken{&u, i}) != 0) {
      return;  // the constant text was analysed as code
    }
    const Call c = call_args(u, i, true);
    if (c.all.empty()) {
      report(kDynText, Severity::High, Confidence::High, u, u.tokens[i].offset,
             "eval of $_ (text computed at run time)");
      dynamic_code_ = true;
      return;
    }
    if (decodes(u, c.all)) {
      decode_exec(u, u.tokens[i].offset, "eval of decoded or packed data");
      return;
    }
    report(kDynText, Severity::High, Confidence::High, u, u.tokens[i].offset,
           "string eval of text computed at run time");
    dynamic_code_ = true;
  }

  void detect_load(const Unit& u, std::uint32_t i, std::string_view fn) {
    const auto n = static_cast<std::uint32_t>(u.tokens.size());
    if (i + 1 >= n) {
      return;
    }
    const Token& next = u.tokens[i + 1];
    if (fn == "do" && (is_op(next, "{") ||
                       (next.kind == TokenKind::Identifier && i + 2 < n &&
                        is_op(u.tokens[i + 2], "(")))) {
      return;
    }
    if (fn == "require" && (next.kind == TokenKind::Identifier || next.kind == TokenKind::Number)) {
      return;  // a module name or a version
    }
    const Call c = call_args(u, i, true);
    if (c.all.empty()) {
      return;
    }
    const Value v = fold(u, c.all, true);
    if (v.constant()) {
      const std::string path = v.literal();
      if (path.starts_with("./") || path.starts_with("../") || under_writable_dir(path)) {
        report(kDynText, Severity::High, Confidence::High, u, u.tokens[i].offset,
               std::string(fn) + " loads Perl code from the relative or writable path '" +
                   clip(path, 128) + "'");
        dynamic_code_ = true;
      }
      return;
    }
    if (decodes(u, c.all)) {
      decode_exec(u, u.tokens[i].offset, std::string(fn) + " of a decoded file name");
      return;
    }
    report(kDynText, Severity::High, Confidence::Medium, u, u.tokens[i].offset,
           std::string(fn) + " loads Perl code from a path computed at run time");
    dynamic_code_ = true;
  }

  // --- commands ---------------------------------------------------------------------------

  void detect_system(const Unit& u, std::uint32_t i, std::string_view fn) {
    const auto n = static_cast<std::uint32_t>(u.tokens.size());
    std::uint32_t k = i + 1;
    const bool parens = k < n && is_op(u.tokens[k], "(");
    if (parens) {
      ++k;
    }
    if (k < n && is_op(u.tokens[k], "{") && u.tokens[k].match != kNoIndex) {
      // exec { PROGRAM } LIST
      const std::uint32_t close = u.tokens[k].match;
      std::vector<Value> values{fold(u, Range{k + 1, close}, true)};
      std::vector<bool> decoded{decodes(u, Range{k + 1, close})};
      const std::uint32_t list_end =
          parens ? u.tokens[i + 1].match : call_args(u, close, false).all.e;
      Call rest = list_of(u, Range{close + 1, std::max(close + 1, list_end)});
      for (const Range& a : rest.args) {
        for (Value& v : fold_list_item(u, a)) {
          values.push_back(std::move(v));
          decoded.push_back(decodes(u, a));
        }
      }
      if (values.size() == 1) {
        values.push_back(Value{});  // the indirect form never uses the shell
        decoded.push_back(false);
      }
      command(u, u.tokens[i].offset, values, decoded, std::string(fn) + " { } list");
      return;
    }
    const Call c = call_args(u, i, false);
    if (c.args.empty()) {
      return;
    }
    command_args(u, u.tokens[i].offset, c, 0, std::string(fn) + "()");
  }

  std::vector<Value> fold_list_item(const Unit& u, Range a) {
    std::vector<Value> out;
    if (a.e == a.b + 1 && u.tokens[a.b].kind == TokenKind::Quote &&
        u.quotes[u.tokens[a.b].quote].kind == QuoteKind::Words) {
      for (const std::string& w : u.quotes[u.tokens[a.b].quote].words) {
        Value v;
        v.text(w);
        out.push_back(std::move(v));
      }
      return out;
    }
    out.push_back(fold(u, a, true));
    return out;
  }

  void command_args(const Unit& u, std::uint32_t offset, const Call& c, std::size_t skip,
                    const std::string& what) {
    std::vector<Value> values;
    std::vector<bool> decoded;
    for (std::size_t a = skip; a < c.args.size(); ++a) {
      for (Value& v : fold_list_item(u, c.args[a])) {
        values.push_back(std::move(v));
        decoded.push_back(decodes(u, c.args[a]));
      }
    }
    command(u, offset, values, decoded, what);
  }

  // A command given as one string (shell) or as a list (execvp).
  void command(const Unit& u, std::uint32_t offset, const std::vector<Value>& values,
               const std::vector<bool>& decoded, const std::string& what) {
    if (values.empty()) {
      return;
    }
    std::string text;
    bool dynamic = false;
    bool decoded_exec = false;
    if (values.size() == 1 && !values[0].list) {
      text = shell_code(values[0]);
      dynamic = values[0].pieces.empty() ? false : program_dynamic(values[0]);
      decoded_exec = decoded.front();
    } else {
      for (std::size_t k = 0; k < values.size(); ++k) {
        if (k != 0) {
          text.push_back(' ');
        }
        text += values[k].list ? "\"${" + (values[k].pieces.empty() ? std::string("perl_list")
                                                                     : values[k].pieces[0].text) +
                                     "}\""
                               : shell_word(values[k]);
      }
      dynamic = !values[0].constant();
      const bool interpreter =
          values[0].constant() && is_interpreter_program(base_program(values[0].literal()));
      decoded_exec = decoded.front() ||
                     (interpreter && std::any_of(decoded.begin(), decoded.end(),
                                                 [](bool d) { return d; }));
    }
    if (decoded_exec) {
      decode_exec(u, offset, what + " runs decoded or packed data as a command");
    }
    if (dynamic) {
      report(kCmdText, Severity::High, Confidence::High, u, offset,
             what + " runs a program chosen at run time");
      dynamic_command_ = true;
    }
    add_text(u, offset, what, text);
  }

  void detect_ipc_cmd(const Unit& u, std::uint32_t i, std::string_view fn) {
    const Call c = call_args(u, i, false);
    if (fn == "run_forked") {
      if (!c.args.empty()) {
        command_list_or_string(u, u.tokens[i].offset, c.args[0], "IPC::Cmd::run_forked()");
      }
      return;
    }
    // run(command => X, ...): the arguments come in key/value pairs.
    for (std::size_t a = 0; a + 1 < c.args.size(); a += 2) {
      const Range key = c.args[a];
      if (key.e == key.b + 1 && (is_ident(u.tokens[key.b], "command") ||
                                 (u.tokens[key.b].kind == TokenKind::Quote &&
                                  fold(u, key, false).literal() == "command"))) {
        command_list_or_string(u, u.tokens[i].offset, c.args[a + 1], "IPC::Cmd::run()");
      }
    }
  }

  void detect_ipc_run(const Unit& u, std::uint32_t i, std::string_view fn) {
    const Call c = call_args(u, i, false);
    const std::string what = "IPC::Run" + std::string(fn == "run3" ? "3::" : "::") +
                             std::string(fn) + "()";
    for (std::size_t a = 0; a < c.args.size(); ++a) {
      const Range r = c.args[a];
      const Token& first = u.tokens[r.b];
      if (is_op(first, "[") || (first.kind == TokenKind::Operator && first.text == "\\")) {
        command_list_or_string(u, u.tokens[i].offset, r, what);
      } else if (fn == "run3" && a == 0) {
        command_list_or_string(u, u.tokens[i].offset, r, what);
      }
      if (fn == "run3") {
        break;
      }
    }
  }

  // [ 'prog', @args ] (list form), \@cmd (computed) or a string.
  void command_list_or_string(const Unit& u, std::uint32_t offset, Range r,
                              const std::string& what) {
    const Token& first = u.tokens[r.b];
    if (is_op(first, "[") && first.match == r.e - 1) {
      Call inner = list_of(u, Range{r.b + 1, r.e - 1});
      std::vector<Value> values;
      std::vector<bool> decoded;
      for (const Range& a : inner.args) {
        for (Value& v : fold_list_item(u, a)) {
          values.push_back(std::move(v));
          decoded.push_back(decodes(u, a));
        }
      }
      if (values.size() == 1) {
        values.push_back(Value{});
        decoded.push_back(false);
      }
      command(u, offset, values, decoded, what);
      return;
    }
    if (first.kind == TokenKind::Operator && first.text == "\\") {
      report(kCmdText, Severity::High, Confidence::Medium, u, offset,
             what + " runs a command list computed at run time");
      dynamic_command_ = true;
      return;
    }
    command(u, offset, {fold(u, r, true)}, {decodes(u, r)}, what);
  }

  // --- files ----------------------------------------------------------------------------

  std::string shell_path(const Value& v) {
    if (v.constant()) {
      std::string p = v.literal();
      if (p.starts_with("-")) {
        p = "./" + p;
      }
      return sq(p);
    }
    if (v.list) {
      return "\"${perl_list}\"";
    }
    return shell_word(v);
  }

  void add_text(const Unit& u, std::uint32_t offset, std::string what, std::string text) {
    if (text.empty()) {
      return;
    }
    if (effects_.size() >= limits_.max_effects) {
      gap(u, offset, "more than " + std::to_string(limits_.max_effects) +
                         " commands and file operations");
      return;
    }
    Effect e;
    e.kind = EffectKind::Text;
    e.offset = u.original(offset);
    e.what = std::move(what);
    e.text = std::move(text);
    effects_.push_back(std::move(e));
  }

  void add_write(const Unit& u, std::uint32_t offset, std::string what, bool append, Value path,
                 const Value* content, bool decoded, const std::string& handle) {
    if (effects_.size() >= limits_.max_effects) {
      gap(u, offset, "more than " + std::to_string(limits_.max_effects) +
                         " commands and file operations");
      return;
    }
    Effect e;
    e.kind = append ? EffectKind::Append : EffectKind::Write;
    e.offset = u.original(offset);
    e.what = std::move(what);
    e.path = std::move(path);
    if (content != nullptr) {
      e.content = *content;
      e.has_content = true;
      e.content_decoded = decoded;
    }
    effects_.push_back(std::move(e));
    if (!handle.empty()) {
      handles_[handle] = effects_.size() - 1;
    }
  }

  void add_pipe(const Unit& u, std::uint32_t offset, std::string what, const Value& cmd,
                const std::vector<Value>& list, bool list_form, const std::string& handle) {
    if (effects_.size() >= limits_.max_effects) {
      gap(u, offset, "more than " + std::to_string(limits_.max_effects) +
                         " commands and file operations");
      return;
    }
    Effect e;
    e.kind = EffectKind::PipeTo;
    e.offset = u.original(offset);
    e.what = std::move(what);
    std::string program;
    if (list_form) {
      for (std::size_t k = 0; k < list.size(); ++k) {
        e.text += (k == 0 ? "" : " ") + shell_word(list[k]);
      }
      program = list.empty() || !list[0].constant() ? "" : base_program(list[0].literal());
    } else {
      e.text = shell_code(cmd);
      program = base_program(first_word(cmd));
    }
    e.interpreter = is_interpreter_program(program);
    effects_.push_back(std::move(e));
    if (!handle.empty()) {
      handles_[handle] = effects_.size() - 1;
    }
  }

  // Handle name: FH, $fh, my $fh, \*FH, *FH.
  std::string handle_key(const Unit& u, Range r) const {
    for (std::uint32_t k = r.b; k < r.e; ++k) {
      const Token& t = u.tokens[k];
      if (t.kind == TokenKind::Identifier && t.text != "my" && t.text != "our" &&
          t.text != "local" && t.text != "state") {
        return std::string(t.text);
      }
      if (t.kind == TokenKind::Variable) {
        const char s = sigil_of(t.text);
        return (s == '*' ? std::string() : std::string(1, s)) + var_name(t.text);
      }
    }
    return {};
  }

  void append_content(const std::string& handle, const Value& data, bool decoded) {
    if (handle.empty()) {
      return;
    }
    const auto it = handles_.find(handle);
    if (it == handles_.end()) {
      return;
    }
    Effect& e = effects_[it->second];
    e.has_content = true;
    e.content.append(data);
    e.content_decoded = e.content_decoded || decoded;
    if (e.content.size() > limits_.max_value_bytes) {
      e.content = unknown_value("perl_content");
    }
  }

  struct OpenMode {
    enum class Kind : std::uint8_t { Read, Write, Append, PipeTo, PipeFrom, Fork, Dup, Unknown };
    Kind kind{Kind::Read};
    Value rest;  // path or command
  };

  static Value drop_prefix(const Value& v, std::size_t count) {
    Value out;
    std::size_t skip = count;
    for (const Piece& p : v.pieces) {
      if (skip > 0 && p.known) {
        const std::size_t take = std::min(skip, p.text.size());
        skip -= take;
        out.text(std::string_view(p.text).substr(take));
        continue;
      }
      skip = 0;
      if (p.known) {
        out.text(p.text);
      } else {
        out.unknown(p.text);
      }
    }
    return out;
  }

  static Value trim_value(Value v) {
    while (!v.pieces.empty() && v.pieces.front().known) {
      std::string& s = v.pieces.front().text;
      const std::size_t k = s.find_first_not_of(" \t\n");
      if (k == std::string::npos) {
        v.pieces.erase(v.pieces.begin());
        continue;
      }
      s.erase(0, k);
      break;
    }
    while (!v.pieces.empty() && v.pieces.back().known) {
      std::string& s = v.pieces.back().text;
      const std::size_t k = s.find_last_not_of(" \t\n");
      if (k == std::string::npos) {
        v.pieces.pop_back();
        continue;
      }
      s.erase(k + 1);
      break;
    }
    return v;
  }

  static OpenMode two_arg_mode(const Value& spec0) {
    OpenMode m;
    const Value spec = trim_value(spec0);
    if (spec.pieces.empty()) {
      return m;
    }
    if (spec.pieces.front().known) {
      const std::string& s = spec.pieces.front().text;
      if (spec.pieces.size() == 1 && (s == "-|" || s == "|-")) {
        m.kind = OpenMode::Kind::Fork;
        return m;
      }
      const auto mode = [&](std::string_view prefix, OpenMode::Kind kind) {
        if (!s.starts_with(prefix)) {
          return false;
        }
        m.kind = kind;
        m.rest = trim_value(drop_prefix(spec, prefix.size()));
        return true;
      };
      if (mode("|", OpenMode::Kind::PipeTo)) {
        return m;
      }
      if (s.starts_with(">&") || s.starts_with(">>&") || s.starts_with("<&") ||
          s.starts_with("+<&")) {
        m.kind = OpenMode::Kind::Dup;
        return m;
      }
      if (mode(">>", OpenMode::Kind::Append) || mode("+>>", OpenMode::Kind::Append) ||
          mode("+<", OpenMode::Kind::Write) || mode("+>", OpenMode::Kind::Write) ||
          mode(">", OpenMode::Kind::Write)) {
        return m;
      }
      if (mode("<", OpenMode::Kind::Read)) {
        return m;
      }
    }
    if (spec.pieces.back().known && spec.pieces.back().text.ends_with("|")) {
      m.kind = OpenMode::Kind::PipeFrom;
      Value cmd = spec;
      cmd.pieces.back().text.pop_back();
      m.rest = trim_value(cmd);
      return m;
    }
    if (!spec.pieces.front().known) {
      m.kind = OpenMode::Kind::Unknown;
    }
    return m;
  }

  void detect_open(const Unit& u, std::uint32_t i) {
    const Call c = call_args(u, i, false);
    if (c.args.empty()) {
      return;
    }
    const std::uint32_t offset = u.tokens[i].offset;
    const std::string handle = handle_key(u, c.args[0]);
    if (c.args.size() == 1) {
      report(kCmdText, Severity::Low, Confidence::Low, u, offset,
             "one-argument open() uses a file name stored in a package variable (a name ending "
             "in '|' runs a command)");
      return;
    }
    if (c.args.size() == 2) {
      const Value spec = fold(u, c.args[1], true);
      const OpenMode m = two_arg_mode(spec);
      open_mode(u, offset, m, handle, decodes(u, c.args[1]), "open()");
      return;
    }
    const Value mode = fold(u, c.args[1], true);
    if (!mode.constant()) {
      report(kCmdText, Severity::Medium, Confidence::Medium, u, offset,
             "open() with a mode computed at run time can start a command");
      return;
    }
    std::string m = trim_value(mode).literal();
    m = m.substr(0, m.find(':'));
    while (!m.empty() && (m.back() == ' ' || m.back() == '\t')) {
      m.pop_back();
    }
    if (m == "-|" || m == "|-") {
      std::vector<Value> list;
      bool decoded = false;
      for (std::size_t a = 2; a < c.args.size(); ++a) {
        for (Value& v : fold_list_item(u, c.args[a])) {
          list.push_back(std::move(v));
        }
        decoded = decoded || decodes(u, c.args[a]);
      }
      const bool list_form = list.size() > 1;
      const std::string what = std::string("open(... '") + m + "' ...)";
      if (list.empty()) {
        return;  // implicit fork
      }
      if (decoded) {
        decode_exec(u, offset, what + " runs decoded or packed data as a command");
      }
      const bool dynamic = list_form ? !list[0].constant() : program_dynamic(list[0]);
      if (dynamic) {
        report(kCmdText, Severity::High, Confidence::High, u, offset,
               what + " runs a program chosen at run time");
        dynamic_command_ = true;
      }
      if (m == "|-") {
        add_pipe(u, offset, what, list[0], list, list_form, handle);
      } else {
        add_text(u, offset, what,
                 list_form ? join_words(list) : shell_code(list[0]));
      }
      return;
    }
    if (m.starts_with(">&") || m.starts_with("<&") || m.starts_with("+<&") ||
        m.starts_with(">>&")) {
      return;
    }
    const Range target = c.args[2];
    if (u.tokens[target.b].kind == TokenKind::Operator && u.tokens[target.b].text == "\\") {
      return;  // in-memory file
    }
    OpenMode om;
    om.rest = fold(u, target, true);
    if (m == ">" || m == "+<" || m == "+>") {
      om.kind = OpenMode::Kind::Write;
    } else if (m == ">>" || m == "+>>") {
      om.kind = OpenMode::Kind::Append;
    } else {
      return;
    }
    open_mode(u, offset, om, handle, false, std::string("open(... '") + m + "' ...)");
  }

  static std::string join_words(const std::vector<Value>& list) {
    std::string out;
    for (std::size_t k = 0; k < list.size(); ++k) {
      out += (k == 0 ? "" : " ") + shell_word(list[k]);
    }
    return out;
  }

  void open_mode(const Unit& u, std::uint32_t offset, const OpenMode& m, const std::string& handle,
                 bool decoded, const std::string& what) {
    switch (m.kind) {
      case OpenMode::Kind::Read:
      case OpenMode::Kind::Fork:
      case OpenMode::Kind::Dup:
        return;
      case OpenMode::Kind::Unknown:
        report(kCmdText, Severity::Low, Confidence::Low, u, offset,
               what + " of a name computed at run time (a name ending in '|' runs a command)");
        return;
      case OpenMode::Kind::Write:
      case OpenMode::Kind::Append:
        if (m.rest.constant() && (m.rest.literal() == "-" || m.rest.literal().empty())) {
          return;  // standard output
        }
        add_write(u, offset, what, m.kind == OpenMode::Kind::Append, m.rest, nullptr, false,
                  handle);
        return;
      case OpenMode::Kind::PipeTo:
      case OpenMode::Kind::PipeFrom: {
        if (decoded) {
          decode_exec(u, offset, what + " runs decoded or packed data as a command");
        }
        if (program_dynamic(m.rest)) {
          report(kCmdText, Severity::High, Confidence::High, u, offset,
                 what + " runs a program chosen at run time");
          dynamic_command_ = true;
        }
        if (m.kind == OpenMode::Kind::PipeTo) {
          add_pipe(u, offset, what + " pipe", m.rest, {}, false, handle);
        } else {
          add_text(u, offset, what + " pipe", shell_code(m.rest));
        }
        return;
      }
    }
  }

  void detect_sysopen(const Unit& u, std::uint32_t i) {
    const Call c = call_args(u, i, false);
    if (c.args.size() < 3) {
      return;
    }
    const Range flags = c.args[2];
    bool write = false;
    bool append = false;
    bool known = false;
    for (std::uint32_t k = flags.b; k < flags.e; ++k) {
      const Token& t = u.tokens[k];
      if (t.kind != TokenKind::Identifier) {
        continue;
      }
      std::string_view f = t.text;
      if (f.starts_with("Fcntl::")) {
        f.remove_prefix(7);
      }
      if (f == "O_WRONLY" || f == "O_RDWR" || f == "O_CREAT" || f == "O_TRUNC") {
        write = true;
        known = true;
      } else if (f == "O_APPEND") {
        write = true;
        append = true;
        known = true;
      } else if (f.starts_with("O_")) {
        known = true;
      } else {
        known = false;
        break;
      }
    }
    if (!known) {
      const auto n = number_value(u, flags);
      if (n.has_value()) {
        known = true;
        write = (*n & 3U) != 0;
        append = (*n & 02000U) != 0;
      }
    }
    if (known && !write) {
      return;
    }
    add_write(u, u.tokens[i].offset, "sysopen()", append, fold(u, c.args[1], true), nullptr,
              false, handle_key(u, c.args[0]));
  }

  void detect_file_builtin(const Unit& u, std::uint32_t i, std::string_view fn) {
    const Call c = call_args(u, i, false);
    const std::uint32_t offset = u.tokens[i].offset;
    const std::string what = std::string(fn) + "()";
    const auto words_from = [&](std::size_t first) {
      std::string out;
      for (std::size_t a = first; a < c.args.size(); ++a) {
        for (const Value& v : fold_list_item(u, c.args[a])) {
          out += " " + shell_path(v);
        }
      }
      return out;
    };
    if (fn == "unlink") {
      const std::string w = words_from(0);
      if (!w.empty()) {
        add_text(u, offset, what, "rm -f" + w);
      }
    } else if ((fn == "rename" || fn == "link" || fn == "symlink") && c.args.size() >= 2) {
      const std::string a = shell_path(fold(u, c.args[0], true));
      const std::string b = shell_path(fold(u, c.args[1], true));
      add_text(u, offset, what,
               (fn == "rename" ? "mv " : (fn == "link" ? "ln " : "ln -s ")) + a + " " + b);
    } else if (fn == "chmod" && c.args.size() >= 2) {
      const auto mode = number_value(u, c.args[0]);
      const std::string m = mode.has_value() ? octal(*mode) : "\"${perl_mode}\"";
      const std::string w = words_from(1);
      if (!w.empty()) {
        add_text(u, offset, what, "chmod " + m + w);
      }
    } else if (fn == "chown" && c.args.size() >= 3) {
      const auto uid = number_value(u, c.args[0]);
      const auto gid = number_value(u, c.args[1]);
      const std::string w = words_from(2);
      if (!w.empty()) {
        add_text(u, offset, what,
                 "chown " + (uid ? std::to_string(*uid) : std::string("\"${perl_uid}\"")) + ":" +
                     (gid ? std::to_string(*gid) : std::string("\"${perl_gid}\"")) + w);
      }
    } else if (fn == "mkdir" && !c.args.empty()) {
      std::string text = "mkdir";
      if (c.args.size() >= 2) {
        if (const auto mode = number_value(u, c.args[1]); mode.has_value()) {
          text += " -m " + octal(*mode);
        }
      }
      add_text(u, offset, what, text + " " + shell_path(fold(u, c.args[0], true)));
    } else if (fn == "rmdir" && !c.args.empty()) {
      add_text(u, offset, what, "rmdir " + shell_path(fold(u, c.args[0], true)));
    } else if (fn == "truncate" && c.args.size() >= 2) {
      const std::string handle = handle_key(u, c.args[0]);
      const Token& first = u.tokens[c.args[0].b];
      const bool is_handle = first.kind == TokenKind::Identifier ||
                             (first.kind == TokenKind::Variable && handles_.count(handle) != 0);
      if (!is_handle) {
        const auto len = number_value(u, c.args[1]);
        add_text(u, offset, what,
                 "truncate -s " + (len ? std::to_string(*len) : std::string("0")) + " " +
                     shell_path(fold(u, c.args[0], true)));
      }
    }
  }

  void detect_print(const Unit& u, std::uint32_t i, bool printf_like) {
    const auto n = static_cast<std::uint32_t>(u.tokens.size());
    std::uint32_t k = i + 1;
    std::uint32_t end = 0;
    if (k < n && is_op(u.tokens[k], "(") && u.tokens[k].match != kNoIndex) {
      end = u.tokens[k].match;
      ++k;
    } else {
      end = call_args(u, i, false).all.e;
    }
    if (k >= end) {
      return;
    }
    std::string handle;
    const Token& h = u.tokens[k];
    if (is_op(h, "{") && h.match != kNoIndex && h.match < end) {
      handle = handle_key(u, Range{k + 1, h.match});
      k = h.match + 1;
    } else if (h.kind == TokenKind::Identifier && k + 1 <= end &&
               (k + 1 == end || (!is_op(u.tokens[k + 1], "(") && !is_op(u.tokens[k + 1], ",") &&
                                 !is_op(u.tokens[k + 1], "->") &&
                                 u.tokens[k + 1].kind != TokenKind::Operator))) {
      handle = std::string(h.text);
      ++k;
    } else if (h.kind == TokenKind::Variable && sigil_of(h.text) == '$' && k + 1 < end &&
               (u.tokens[k + 1].kind == TokenKind::Quote ||
                u.tokens[k + 1].kind == TokenKind::Variable ||
                u.tokens[k + 1].kind == TokenKind::Number ||
                (u.tokens[k + 1].kind == TokenKind::Identifier &&
                 u.tokens[k + 1].text != "x" && u.tokens[k + 1].text != "eq" &&
                 u.tokens[k + 1].text != "if" && u.tokens[k + 1].text != "unless"))) {
      handle = "$" + var_name(h.text);
      ++k;
    }
    if (handle.empty() || handle == "STDOUT" || handle == "STDERR") {
      return;
    }
    const Call list = list_of(u, Range{k, end});
    Value data;
    bool decoded = false;
    if (list.args.empty()) {
      data.unknown("perl__");  // print FH; writes $_
    }
    for (std::size_t a = 0; a < list.args.size(); ++a) {
      Value v = fold(u, list.args[a], true);
      if (printf_like && a == 0 && v.constant() &&
          v.literal().find('%') != std::string::npos) {
        // A format with conversions: the output is computed.
        data.unknown("perl_printf");
        decoded = decoded || decodes(u, list.args[a]);
        continue;
      }
      data.append(v);
      decoded = decoded || decodes(u, list.args[a]);
    }
    append_content(handle, data, decoded);
  }

  void method_call(const Unit& u, std::uint32_t arrow) {
    const auto n = static_cast<std::uint32_t>(u.tokens.size());
    const Token& method = u.tokens[arrow + 1];
    const Token& object = u.tokens[arrow - 1];
    // IO::File->new(...) / FileHandle->new(...)
    if (method.text == "new" && object.kind == TokenKind::Identifier &&
        (object.text == "IO::File" || object.text == "FileHandle") && arrow + 2 < n &&
        is_op(u.tokens[arrow + 2], "(")) {
      const Call c = call_args(u, arrow + 1, false);
      std::string handle;
      if (arrow >= 3 && is_op(u.tokens[arrow - 2], "=") &&
          u.tokens[arrow - 3].kind == TokenKind::Variable) {
        handle = "$" + var_name(u.tokens[arrow - 3].text);
      }
      if (c.args.size() == 1) {
        open_mode(u, object.offset, two_arg_mode(fold(u, c.args[0], true)), handle,
                  decodes(u, c.args[0]), std::string(object.text) + "->new()");
      } else if (c.args.size() >= 2) {
        const Value mode = fold(u, c.args[1], true);
        OpenMode m;
        m.rest = fold(u, c.args[0], true);
        const std::string md = mode.literal();
        if (!mode.constant()) {
          m.kind = OpenMode::Kind::Write;  // numeric O_ flags or computed: assume writing
        } else if (md == ">" || md == "w" || md == "+<" || md == "r+" || md == "+>" ||
                   md == "w+") {
          m.kind = OpenMode::Kind::Write;
        } else if (md == ">>" || md == "a" || md == "a+" || md == "+>>") {
          m.kind = OpenMode::Kind::Append;
        } else {
          m.kind = OpenMode::Kind::Read;
        }
        open_mode(u, object.offset, m, handle, false, std::string(object.text) + "->new()");
      }
      return;
    }
    // IPC::Cmd->can('run'), IPC::Open3->can('open3'): a runner as a code reference.
    if (method.text == "can" && object.kind == TokenKind::Identifier &&
        in(kRunnerModules, object.text) && arrow + 2 < n && is_op(u.tokens[arrow + 2], "(")) {
      const Call c = call_args(u, arrow + 1, false);
      const Value name = c.args.empty() ? Value{} : fold(u, c.args[0], false);
      if (!name.constant() || in(kRunnerFunctions, name.literal())) {
        report(kCmdText, Severity::High, Confidence::Medium, u, object.offset,
               std::string(object.text) + "->can() fetches a command runner as a code reference");
        dynamic_command_ = true;
      }
      return;
    }
    // IO::Pipe: $pipe->reader(LIST) / $pipe->writer(LIST) run LIST.
    if ((method.text == "reader" || method.text == "writer") &&
        modules_.count("IO::Pipe") != 0 && arrow + 2 < n && is_op(u.tokens[arrow + 2], "(")) {
      const Call c = call_args(u, arrow + 1, false);
      if (!c.args.empty()) {
        command_args(u, object.offset, c, 0, "IO::Pipe->" + std::string(method.text) + "()");
      }
      return;
    }
    // $fh->print(...), $fh->printf(...), $fh->say(...)
    if ((method.text == "print" || method.text == "printf" || method.text == "say") &&
        object.kind == TokenKind::Variable && arrow + 2 < n && is_op(u.tokens[arrow + 2], "(")) {
      const Call c = call_args(u, arrow + 1, false);
      Value data;
      bool decoded = false;
      for (const Range& a : c.args) {
        data.append(fold(u, a, true));
        decoded = decoded || decodes(u, a);
      }
      append_content("$" + var_name(object.text), data, decoded);
    }
  }

  void detect_path_tiny(const Unit& u, std::uint32_t i) {
    // path(ARGS)->METHOD(ARGS)
    const auto n = static_cast<std::uint32_t>(u.tokens.size());
    if (i + 1 >= n || !is_op(u.tokens[i + 1], "(") || u.tokens[i + 1].match == kNoIndex) {
      return;
    }
    const std::uint32_t close = u.tokens[i + 1].match;
    if (close + 2 >= n || !is_op(u.tokens[close + 1], "->") ||
        u.tokens[close + 2].kind != TokenKind::Identifier) {
      return;
    }
    const Call pc = call_args(u, i, false);
    Value path;
    for (std::size_t a = 0; a < pc.args.size(); ++a) {
      if (a != 0) {
        path.text("/");
      }
      path.append(fold(u, pc.args[a], true));
    }
    const std::string_view m = u.tokens[close + 2].text;
    const Call mc = call_args(u, close + 2, false);
    const std::string what = "Path::Tiny->" + std::string(m) + "()";
    const std::uint32_t offset = u.tokens[i].offset;
    if (m.starts_with("spew") || m.starts_with("append")) {
      Value content;
      bool decoded = false;
      for (const Range& a : mc.args) {
        if (is_op(u.tokens[a.b], "{")) {
          continue;
        }
        content.append(fold(u, a, true));
        decoded = decoded || decodes(u, a);
      }
      add_write(u, offset, what, m.starts_with("append"), path, &content, decoded, {});
    } else if ((m == "copy" || m == "move") && !mc.args.empty()) {
      add_text(u, offset, what,
               std::string(m == "copy" ? "cp " : "mv ") + shell_path(path) + " " +
                   shell_path(fold(u, mc.args[0], true)));
    } else if (m == "remove") {
      add_text(u, offset, what, "rm -f " + shell_path(path));
    } else if (m == "chmod" && !mc.args.empty()) {
      const auto mode = number_value(u, mc.args[0]);
      add_text(u, offset, what,
               "chmod " + (mode ? octal(*mode) : std::string("\"${perl_mode}\"")) + " " +
                   shell_path(path));
    } else if (m == "mkpath" || m == "mkdir") {
      add_text(u, offset, what, "mkdir -p " + shell_path(path));
    } else if (m == "touch") {
      add_write(u, offset, what, true, path, nullptr, false, {});
    }
  }

  // --- pipes into interpreters ----------------------------------------------------------

  void finish_pipes() {
    for (const Effect& e : effects_) {
      if (e.kind != EffectKind::PipeTo || !e.interpreter) {
        continue;
      }
      if (e.content_decoded) {
        report_at(kDecodeText, Severity::Critical, Confidence::High, e.offset,
                  "decoded or packed data is piped into an interpreter (" + e.what + ")");
        gap_at(e.offset, "decoded data is piped into an interpreter; the payload cannot be "
                         "verified statically");
        continue;
      }
      if (!e.has_content) {
        // Nothing written to the pipe was recognised; computed content is
        // reported by the shell analyzer (printf "${perl_content}" | sh).
        report_at(kCmdText, Severity::High, Confidence::Medium, e.offset,
                  "an interpreter is fed through a pipe with data the analyzer cannot see (" +
                      e.what + ")");
        dynamic_command_ = true;
      }
    }
  }

  void report_at(const RuleText& rule, Severity severity, Confidence confidence,
                 std::uint32_t original, std::string what) {
    Pending p;
    p.rule_id = std::string(rule.id);
    p.severity = severity;
    p.confidence = confidence;
    p.where = index_.locate(original);
    p.evidence = std::move(what) + ": " + clip(index_.line_at(original), 200);
    p.rationale = std::string(rule.rationale);
    p.remediation = std::string(rule.remediation);
    pending_.push_back(std::move(p));
  }

  // --- the effect script ----------------------------------------------------------------

  std::string render(const Effect& e) const {
    switch (e.kind) {
      case EffectKind::Text:
        return e.text;
      case EffectKind::Write:
      case EffectKind::Append: {
        const std::string redirect = e.kind == EffectKind::Append ? " >> " : " > ";
        const std::string target = shell_path_const(e.path);
        if (!e.has_content) {
          return ":" + redirect + target;
        }
        if (e.content.constant() && e.content.literal().find('\0') == std::string::npos) {
          return "printf '%s' " + sq(e.content.literal()) + redirect + target;
        }
        return "printf '%s' \"${perl_content}\"" + redirect + target;
      }
      case EffectKind::PipeTo: {
        if (!e.has_content) {
          return e.text;
        }
        if (e.content.constant() && e.content.literal().find('\0') == std::string::npos) {
          return "printf '%s' " + sq(e.content.literal()) + " | " + e.text;
        }
        return "printf '%s' \"${perl_content}\" | " + e.text;
      }
    }
    return {};
  }

  static std::string shell_path_const(const Value& v) {
    if (v.constant()) {
      std::string p = v.literal();
      if (p.starts_with("-")) {
        p = "./" + p;
      }
      return sq(p);
    }
    if (v.list) {
      return "\"${perl_list}\"";
    }
    return shell_word(v);
  }

  void analyze_effects() {
    if (effects_.empty()) {
      return;
    }
    if (parser_ == nullptr) {
      gap_at(effects_.front().offset,
             "the script runs commands or changes files, and the Bash grammar needed to analyse "
             "them is unavailable in this build");
      return;
    }
    std::string script;
    std::vector<std::uint32_t> first_line;
    std::uint32_t line = 1;
    for (const Effect& e : effects_) {
      std::string body = render(e);
      body = body.substr(0, body.find('\0'));
      const std::string block = "(\n" + body + "\n)\n";
      first_line.push_back(line);
      line += static_cast<std::uint32_t>(std::count(block.begin(), block.end(), '\n'));
      script += block;
      if (script.size() > limits_.max_effect_bytes) {
        gap_at(e.offset, "the commands and file operations of the script exceed " +
                             std::to_string(limits_.max_effect_bytes) + " bytes");
        return;
      }
    }
    ScriptInput shell_input;
    shell_input.source = script;
    shell_input.kind = shell::ScriptKind::DebianMaintainer;
    shell_input.artifact_path = in_.artifact_path;
    shell_input.digest = in_.digest;
    ScriptResult r = analyze_script_text(shell_input, rules_, options_, parser_);
    if (r.status != CoverageStatus::Analyzed) {
      gap_at(effects_.front().offset,
             "a command or file operation of the script could not be analysed as shell (" +
                 r.detail.substr(0, 400) + ")");
    }
    for (Finding& f : r.findings) {
      if (f.rule_id == kRuleInvisibleUnicode || f.rule_id == kRuleHighEntropy) {
        continue;  // the Perl source itself is scanned for both
      }
      const std::uint32_t at = f.location.has_value() ? f.location->line : 1;
      const auto it = std::upper_bound(first_line.begin(), first_line.end(), at);
      const std::size_t idx =
          it == first_line.begin() ? 0 : static_cast<std::size_t>(it - first_line.begin()) - 1;
      const Effect& e = effects_[std::min(idx, effects_.size() - 1)];
      if (f.rule_id == kRuleNetwork || f.rule_id == "AST-NET-002") {
        network_ = true;
      } else if (f.rule_id == kRuleDynamicEval || f.rule_id == kRuleDecodeExec) {
        dynamic_command_ = true;
      }
      Pending p;
      p.rule_id = f.rule_id;
      p.severity = f.severity;
      p.confidence = f.confidence;
      p.weight = f.score_weight;
      p.where = index_.locate(e.offset);
      p.evidence = "perl " + e.what + ": " + clip(index_.line_at(e.offset), 160) + " => " +
                   f.evidence;
      p.rationale = std::move(f.rationale);
      p.remediation = std::move(f.remediation);
      pending_.push_back(std::move(p));
    }
  }

  // --- entropy ------------------------------------------------------------------------------

  void scan_entropy() {
    std::set<std::string> seen;
    for (const Unit& u : units_) {
      for (const Token& t : u.tokens) {
        if (t.kind != TokenKind::Quote) {
          continue;
        }
        const Quote& q = u.quotes[t.quote];
        std::vector<std::string_view> texts;
        if (q.kind == QuoteKind::Words) {
          for (const std::string& w : q.words) {
            texts.push_back(w);
          }
        } else if (q.kind == QuoteKind::Single || q.kind == QuoteKind::Double ||
                   q.kind == QuoteKind::Heredoc || q.kind == QuoteKind::Command ||
                   q.kind == QuoteKind::HeredocCommand) {
          for (const perl::Part& p : q.parts) {
            if (p.literal) {
              texts.push_back(p.text);
            }
          }
        }
        for (std::string_view rest : texts) {
          while (!rest.empty()) {
            const std::size_t ws = rest.find_first_of(" \t\r\n");
            const std::string_view run = rest.substr(0, ws);
            if (run.size() >= kEntropyMinLength && !is_hex_text(run) && encoded_alphabet(run)) {
              const double h = shannon_entropy(run);
              if (h > kEntropyThreshold && seen.insert(std::string(run.substr(0, 4096))).second) {
                std::array<char, 16> hb{};
                std::snprintf(hb.data(), hb.size(), "%.2f", h);
                Pending p;
                p.rule_id = std::string(kEntropyText.id);
                p.severity = Severity::Medium;
                p.confidence = Confidence::Medium;
                p.where = where(u, t.offset);
                p.evidence = std::to_string(run.size()) + "-byte literal with " + hb.data() +
                             " bits/char: \"" + clip(run, 64) + "\"";
                p.rationale = std::string(kEntropyText.rationale);
                p.remediation = std::string(kEntropyText.remediation);
                pending_.push_back(std::move(p));
              }
            }
            if (ws == std::string_view::npos) {
              break;
            }
            rest.remove_prefix(ws + 1);
          }
        }
      }
    }
  }

  // --- escalation -----------------------------------------------------------------------------

  // Network access combined with computed code or commands is the classic
  // download-and-execute backdoor.
  void escalate() {
    if (!network_ || !(dynamic_code_ || dynamic_command_)) {
      return;
    }
    for (Pending& p : pending_) {
      if (p.rule_id == kRulePerlNetwork) {
        p.severity = Severity::Critical;
        p.evidence += " [combined with code or commands computed at run time]";
      } else if (p.rule_id == kRulePerlDynamicCode || p.rule_id == kRulePerlCommand) {
        if (p.severity == Severity::High) {
          p.severity = Severity::Critical;
          p.evidence += " [the script also uses the network]";
        }
      }
    }
  }

  struct Site {
    const Unit* unit{nullptr};
    std::uint32_t offset{0};
    std::string what;
  };
  struct Assignment {
    std::string name;
    const Unit* unit{nullptr};
    Range rhs;
  };

  const ScriptInput& in_;
  const CompiledRulePack& rules_;
  const ScriptAnalysisOptions& options_;
  bash::BashParser* parser_;
  const perl::Limits& limits_;
  LineIndex index_;
  std::size_t token_budget_;
  std::size_t owned_bytes_{0};
  std::size_t lexed_bytes_{0};
  bool main_lexed_{false};

  std::deque<Unit> units_;
  std::deque<std::string> owned_;
  perl::SubDeclarations subs_;
  std::set<UnitToken> constant_evals_;
  std::set<const Unit*> constant_ee_;

  std::vector<std::string> shebang_modules_;
  std::vector<std::string> shebang_libs_;
  std::set<std::string> modules_;
  std::set<std::string> user_subs_;
  bool use_strict_{false};
  bool no_strict_{false};
  bool constants_disabled_{false};
  bool globals_unstable_{false};
  std::vector<UnitToken> symbolic_sites_;
  std::vector<Site> network_sites_;
  std::vector<Site> dynamic_loads_;
  std::vector<Site> command_refs_;
  std::vector<Site> code_refs_;
  std::map<std::string, Value> constants_;
  std::map<std::string, VarInfo> scalars_;
  std::map<std::string, Value> memo_;
  std::set<std::string> visiting_;
  std::set<std::string> decoded_vars_;
  std::vector<Assignment> assignments_;
  std::map<const Unit*, std::vector<std::uint32_t>> parents_;

  std::vector<Effect> effects_;
  std::map<std::string, std::size_t> handles_;

  bool network_{false};
  bool dynamic_code_{false};
  bool dynamic_command_{false};
  std::vector<std::size_t> network_findings_;
  std::vector<Pending> pending_;
  std::optional<std::string> gap_;
};

}  // namespace

bool is_perl_script(std::string_view source) {
  const Interpreter interp = detect_interpreter(source);
  if (interp.kind != InterpreterKind::Other) {
    return false;
  }
  const std::string_view name = interp.name;
  if (name == "perl") {
    return true;
  }
  return name.starts_with("perl5") &&
         std::all_of(name.begin() + 4, name.end(),
                     [](char c) { return (c >= '0' && c <= '9') || c == '.'; });
}

ScriptResult analyze_perl_text(const ScriptInput& input, const CompiledRulePack& rules,
                               const ScriptAnalysisOptions& options, bash::BashParser* parser) {
  PerlAnalysis analysis(input, rules, options, parser);
  return analysis.run();
}

}  // namespace packguard::analyzers
