// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <packguard/analyzers/ast_analyzer.hpp>
#include <packguard/analyzers/perl_analyzer.hpp>
#include <packguard/analyzers/shell_flow.hpp>
#include <packguard/analyzers/text_scan.hpp>
#include <packguard/core/sha256.hpp>

namespace packguard::analyzers {

using shell::classify_network;
using shell::Command;
using shell::executes_input;
using shell::executes_word;
using shell::FileOp;
using shell::first_operand_index;
using shell::interpreter_code;
using shell::interpreter_reads_stdin;
using shell::kNone;
using shell::NetKind;
using shell::ScriptKind;
using shell::ScriptModel;
using shell::Word;

namespace {

struct BuiltinRule {
  std::string_view id;
  std::string_view rationale;
  std::string_view remediation;
};

constexpr BuiltinRule kUniRule{
    kRuleInvisibleUnicode,
    "The script contains bidirectional control or zero-width characters. Editors, terminals "
    "and code review tools render such text differently from how the shell executes it "
    "(\"Trojan Source\"), so the code a reviewer sees is not the code that runs.",
    "Do not install the package. Inspect the exact bytes at the reported line and column (for "
    "example with `cat -A` or a hex viewer); legitimate maintainer scripts and PKGBUILDs never "
    "need these characters."};
constexpr BuiltinRule kDecodeRule{
    kRuleDecodeExec,
    "Encoded or compressed data is decoded and then executed. Decode-to-exec pipelines hide the "
    "real payload from reviewers and from text-based scanners; legitimate install scripts have "
    "no reason to ship code they only reveal at run time.",
    "Do not install the package. Decode the payload in isolation (without executing it) and "
    "review what it does; report the package to its distributor."};
constexpr BuiltinRule kEvalRule{
    kRuleDynamicEval,
    "Code is evaluated dynamically (eval, source <(...), sh -c with computed input). The code "
    "that runs is only known at install time, so it cannot be reviewed and may be fetched or "
    "assembled from attacker-controlled data.",
    "Review where the evaluated text comes from. Install scripts should run fixed, reviewable "
    "commands only."};
constexpr BuiltinRule kInlineRule{
    kRuleInlineInterpreter,
    "Code for another interpreter is embedded inline (python -c, perl -e, ruby -e, awk "
    "system(), ...). Inline interpreter code escapes shell-level review and is a common way to "
    "open sockets, spawn shells or decode payloads.",
    "Read the embedded program. If it is not trivially benign, treat the package as suspicious "
    "and ask the maintainer to replace it with packaged, reviewable code."};
constexpr BuiltinRule kEntropyRule{
    kRuleHighEntropy,
    "A long string literal has the statistical profile of encoded or encrypted data (Shannon "
    "entropy above 4.8 bits per character). Embedded blobs are how payloads are smuggled past "
    "review before being decoded and run.",
    "Decode the literal in isolation and check what it contains and where it is used."};
constexpr BuiltinRule kNetRule{
    kRuleNetwork,
    "The install-time script performs network activity. Packages must be self-contained: "
    "downloads during installation (or, for a PKGBUILD, anywhere outside source=()) bypass "
    "signature and checksum verification, and piping a download into a shell executes "
    "unreviewed remote code as root.",
    "Do not install the package. Files a package needs belong in the package itself, or for a "
    "PKGBUILD in source=() with a checksum."};
constexpr BuiltinRule kSystemdRule{
    kRuleSystemd,
    "The script creates, links or enables systemd units outside the package payload. Units "
    "written at install time (especially hidden ones, generators, or overrides of core system "
    "services) are a persistence mechanism that survives package removal and escapes the "
    "package manager's file tracking.",
    "Units belong in the package payload under /usr/lib/systemd/; maintainer scripts should only "
    "call deb-systemd-helper / systemctl daemon-reload. Inspect the unit's ExecStart."};

std::string clip(std::string_view s, std::size_t max) {
  return printable_excerpt(s, max);
}

// --- Finding collection with bounded output ---------------------------------------

class Collector {
 public:
  explicit Collector(const ScriptInput& input) : input_(input) {}

  void add(std::string_view rule_id, Severity severity, Confidence confidence, double weight,
           SourceLocation where, std::string evidence, std::string_view rationale,
           std::string_view remediation) {
    if (evidence.size() > kMaxScriptEvidenceBytes) {
      evidence.resize(kMaxScriptEvidenceBytes - 3);
      evidence += "...";
    }
    // `...` is read as the grammar shows it and as the shell unescapes it:
    // the same command in both readings is one finding (1.0.4).
    std::string_view plain = evidence;
    const bool again = plain.ends_with(kInBackquotes);
    if (again) {
      plain.remove_suffix(kInBackquotes.size());
    }
    const bool first = lines_
                           .insert(std::string(rule_id) + '\x1f' + std::to_string(where.line) +
                                   '\x1f' + std::string(plain))
                           .second;
    if (again && !first) {
      return;
    }
    const std::string place = std::string(rule_id) + '\x1f' + std::to_string(where.line) + ':' +
                              std::to_string(where.column) + '\x1f';
    auto& bucket = by_rule_[std::string(rule_id)];
    if (alternative_) {
      // The same command with other values of its variables: only what is
      // new, or worse than what it does with the values of the text.
      const auto known = std::find_if(bucket.begin(), bucket.end(), [&](const Finding& f) {
        return f.location == std::optional(where);
      });
      if (known != bucket.end()) {
        if (severity > known->severity) {
          known->severity = severity;
          known->confidence = confidence;
          known->score_weight = weight;
          known->evidence = std::move(evidence);
        }
        return;
      }
    }
    if (!seen_.insert(place + evidence).second) {
      return;
    }
    auto slot = bucket.end();
    if (bucket.size() >= kMaxScriptFindingsPerRulePerScript) {
      ++omitted_[std::string(rule_id)];
      // Sixty harmless downloads must not crowd out the one that is run.
      slot = std::find_if(bucket.begin(), bucket.end(),
                          [&](const Finding& kept) { return kept.severity < severity; });
      if (slot == bucket.end()) {
        return;
      }
    }
    Finding f;
    f.rule_id = std::string(rule_id);
    f.category = Category::Script;
    f.severity = severity;
    f.confidence = confidence;
    f.score_weight = weight;
    f.artifact_path = input_.artifact_path;
    f.location = where;
    f.evidence = std::move(evidence);
    f.rationale = std::string(rationale.substr(0, kMaxRationaleLength));
    f.remediation = std::string(remediation.substr(0, kMaxRemediationLength));
    f.artifact_sha256 = input_.digest;
    if (slot == bucket.end()) {
      bucket.push_back(std::move(f));
    } else {
      *slot = std::move(f);
    }
  }

  // What follows comes from a model with other values of the variables.
  void begin_alternative() noexcept { alternative_ = true; }

  std::vector<Finding> take() {
    std::vector<Finding> out;
    for (auto& [rule, bucket] : by_rule_) {
      if (const auto it = omitted_.find(rule); it != omitted_.end() && !bucket.empty()) {
        append_omitted(bucket.back(), it->second);
      }
      for (Finding& f : bucket) {
        out.push_back(std::move(f));
      }
    }
    return out;
  }

  static void append_omitted(Finding& f, std::size_t count) {
    const std::string note =
        " [+" + std::to_string(count) + " more " + f.rule_id + " occurrences omitted]";
    if (f.evidence.size() + note.size() > kMaxEvidenceLength) {
      f.evidence.resize(kMaxEvidenceLength - note.size());
    }
    f.evidence += note;
  }

 private:
  static constexpr std::string_view kInBackquotes = " [inside `...`]";

  const ScriptInput& input_;
  std::set<std::string> seen_;
  std::set<std::string> lines_;  // rule, line and evidence without kInBackquotes
  std::map<std::string, std::vector<Finding>> by_rule_;
  std::map<std::string, std::size_t> omitted_;
  bool alternative_{false};
};

// --- Command classification ----------------------------------------------------------

template <std::size_t N>
bool in(const std::array<std::string_view, N>& set, std::string_view value) noexcept {
  return std::find(set.begin(), set.end(), value) != set.end();
}

bool socket_spawns_shell(const Command& c) {
  for (const Word& w : c.args) {
    std::string lower = w.text;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](char ch) {
      return static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    });
    if (c.base == "socat" &&
        (lower.find("exec:") != std::string::npos || lower.find("system:") != std::string::npos)) {
      return true;
    }
    if (c.base != "socat" && (w.text == "-e" || w.text == "-c" || w.text == "--exec" ||
                              w.text == "--sh-exec" || w.text == "--lua-exec" ||
                              w.text.starts_with("--exec=") || w.text.starts_with("--sh-exec=") ||
                              (w.text.size() > 1 && w.text[0] == '-' && w.text[1] != '-' &&
                               w.text.find('e') != std::string::npos && w.text.size() <= 4))) {
      return true;
    }
  }
  return false;
}

std::string lower(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(), [](char c) {
    return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  });
  return out;
}

bool suspicious_code(std::string_view code) {
  // Primitives for networking, process execution, dynamic evaluation and
  // payload decoding across python, perl, ruby, node, php and awk.
  constexpr std::array<std::string_view, 58> kPrimitives = {"socket",
                                                            "urllib",
                                                            "urlopen",
                                                            "requests.get",
                                                            "requests.post",
                                                            "http.client",
                                                            "subprocess",
                                                            "os.system",
                                                            "os.popen",
                                                            "os.exec",
                                                            "pty.spawn",
                                                            "exec(",
                                                            "eval(",
                                                            "compile(",
                                                            "base64",
                                                            "b64decode",
                                                            "marshal.loads",
                                                            "zlib.decompress",
                                                            "__import__",
                                                            "ctypes",
                                                            "io::socket",
                                                            "lwp::",
                                                            "lwp/",
                                                            "http::tiny",
                                                            "net::",
                                                            "mime::base64",
                                                            "decode_base64",
                                                            "system(",
                                                            "qx(",
                                                            "qx{",
                                                            "qx/",
                                                            "qx'",
                                                            "fork(",
                                                            "tcpsocket",
                                                            "open-uri",
                                                            "net/http",
                                                            "child_process",
                                                            "require('net",
                                                            "require(\"net",
                                                            "require('http",
                                                            "require(\"http",
                                                            "buffer.from(",
                                                            "fsockopen",
                                                            "shell_exec",
                                                            "passthru",
                                                            "proc_open",
                                                            "curl_exec",
                                                            "base64_decode",
                                                            "file_get_contents('http",
                                                            "file_get_contents(\"http",
                                                            "/dev/tcp",
                                                            "/dev/udp",
                                                            "chmod +s",
                                                            "setuid",
                                                            "ld_preload",
                                                            "popen(",
                                                            "/inet/tcp",
                                                            "|&"};
  const std::string l = lower(code);
  if (std::any_of(kPrimitives.begin(), kPrimitives.end(),
                  [&](std::string_view p) { return l.find(p) != std::string::npos; })) {
    return true;
  }
  // Backticks run shell commands in perl, ruby and php.
  return code.find('`') != std::string_view::npos;
}

bool is_awk(std::string_view base) noexcept {
  return base == "awk" || base == "gawk" || base == "mawk" || base == "nawk" ||
         base == "busybox-awk";
}

bool is_hex(std::string_view s) noexcept {
  return std::all_of(s.begin(), s.end(),
                     [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; });
}

// Encoded payloads (base64, base64url, base32, random tokens) consist only
// of their alphabet, with '=' padding at the end. Paths, flags, assignments
// and expansions contain other punctuation or many '/' separators, which
// inflates their character diversity without making them encoded data.
bool encoded_alphabet(std::string_view s) noexcept {
  std::size_t slashes = 0;
  std::size_t i = 0;
  for (; i < s.size(); ++i) {
    const char c = s[i];
    if (std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '+' || c == '-' || c == '_') {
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

// --- 1.0.1 (C1): wrapped encoded blocks ------------------------------------------------
//
// Encoders wrap their output at a fixed width: 76 columns (MIME, GNU base64
// and base32), 64 (PEM, OpenSSL) or 60. Consecutive lines of exactly that
// width, holding nothing but the encoding's alphabet, followed by one
// shorter (or '='-padded) final line, are a single encoded object: a
// here-document that embeds a compressed tarball is one blob, not one blob
// per line. Any other layout (another width, mixed widths, punctuation) is
// not joined and keeps being examined token by token, so this can only
// merge findings, never hide one.

constexpr std::array<std::size_t, 3> kEncodedWrapWidths = {60, 64, 76};
// base64 pads with at most two '=', base32 with at most six.
constexpr std::size_t kMaxEncodedPadding = 6;

bool encoded_char(char c) noexcept {
  return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '+' || c == '/' || c == '-' ||
         c == '_';
}

std::string_view trim_blanks(std::string_view s) noexcept {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) {
    s.remove_suffix(1);
  }
  return s;
}

struct EncodedLine {
  bool encoded{false};  // alphabet characters, then optional '=' padding
  bool padded{false};
};

EncodedLine classify_encoded_line(std::string_view line) noexcept {
  std::size_t i = 0;
  while (i < line.size() && encoded_char(line[i])) {
    ++i;
  }
  if (i == 0) {
    return {};
  }
  const std::size_t body = i;
  while (i < line.size() && line[i] == '=') {
    ++i;
  }
  if (i != line.size() || i - body > kMaxEncodedPadding) {
    return {};
  }
  return {true, i != body};
}

// Half-open range [first, last) of the lines of one wrapped block.
struct LineRange {
  std::size_t first{0};
  std::size_t last{0};
};

// Finds the wrapped blocks among `lines` (already trimmed of surrounding
// blanks). A block has at least two lines: one or more full lines of a
// standard wrap width without padding, then optionally one final line no
// longer than that width (which may carry the padding).
std::vector<LineRange> wrapped_blocks(const std::vector<std::string_view>& lines) {
  std::vector<LineRange> out;
  std::size_t i = 0;
  while (i < lines.size()) {
    const std::size_t width = lines[i].size();
    const EncodedLine head = classify_encoded_line(lines[i]);
    if (!head.encoded || head.padded ||
        std::find(kEncodedWrapWidths.begin(), kEncodedWrapWidths.end(), width) ==
            kEncodedWrapWidths.end()) {
      ++i;
      continue;
    }
    std::size_t j = i + 1;
    while (j < lines.size()) {
      const EncodedLine next = classify_encoded_line(lines[j]);
      if (!next.encoded || lines[j].size() > width) {
        break;
      }
      ++j;
      if (lines[j - 1].size() < width || next.padded) {
        break;  // the final, shorter or padded line ends the block
      }
    }
    if (j - i >= 2) {
      out.push_back({i, j});
      i = j;
    } else {
      ++i;
    }
  }
  return out;
}

// Decodes up to out.size() bytes from the start of base64 (standard or
// URL-safe alphabet) text; stops at padding or at the first character
// outside the alphabet. Returns the number of bytes decoded.
std::size_t decode_base64_prefix(std::string_view text, std::span<std::uint8_t> out) noexcept {
  std::uint32_t acc = 0;
  unsigned bits = 0;
  std::size_t n = 0;
  for (const char c : text) {
    std::uint32_t v = 0;
    if (c >= 'A' && c <= 'Z') {
      v = static_cast<std::uint32_t>(c - 'A');
    } else if (c >= 'a' && c <= 'z') {
      v = static_cast<std::uint32_t>(c - 'a') + 26U;
    } else if (c >= '0' && c <= '9') {
      v = static_cast<std::uint32_t>(c - '0') + 52U;
    } else if (c == '+' || c == '-') {
      v = 62;
    } else if (c == '/' || c == '_') {
      v = 63;
    } else {
      break;
    }
    acc = ((acc << 6U) | v) & 0xFFFFFFU;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[n++] = static_cast<std::uint8_t>((acc >> bits) & 0xFFU);
      if (n == out.size()) {
        break;
      }
    }
  }
  return n;
}

// The same for base32 (RFC 4648 alphabet A-Z, 2-7).
std::size_t decode_base32_prefix(std::string_view text, std::span<std::uint8_t> out) noexcept {
  std::uint32_t acc = 0;
  unsigned bits = 0;
  std::size_t n = 0;
  for (const char c : text) {
    std::uint32_t v = 0;
    if (c >= 'A' && c <= 'Z') {
      v = static_cast<std::uint32_t>(c - 'A');
    } else if (c >= '2' && c <= '7') {
      v = static_cast<std::uint32_t>(c - '2') + 26U;
    } else {
      break;
    }
    acc = ((acc << 5U) | v) & 0xFFFFU;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[n++] = static_cast<std::uint8_t>((acc >> bits) & 0xFFU);
      if (n == out.size()) {
        break;
      }
    }
  }
  return n;
}

std::optional<std::string_view> compression_magic(std::span<const std::uint8_t> b) noexcept {
  const auto starts = [&](std::initializer_list<std::uint8_t> magic) {
    return b.size() >= magic.size() && std::equal(magic.begin(), magic.end(), b.begin());
  };
  if (starts({0x1F, 0x8B})) {
    return "gzip";
  }
  if (starts({0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00})) {
    return "xz";
  }
  if (starts({0x28, 0xB5, 0x2F, 0xFD})) {
    return "zstd";
  }
  if (starts({0x42, 0x5A, 0x68}) && b.size() >= 4 && b[3] >= '1' && b[3] <= '9') {
    return "bzip2";
  }
  return std::nullopt;
}

// The compression format whose magic number the encoded text starts with,
// read as base64 and, for text in the base32 alphabet, as base32.
std::optional<std::string_view> encoded_compression_header(std::string_view encoded) noexcept {
  std::array<std::uint8_t, 12> bytes{};
  std::size_t n = decode_base64_prefix(encoded, bytes);
  if (auto m = compression_magic(std::span<const std::uint8_t>(bytes.data(), n)); m.has_value()) {
    return m;
  }
  const bool base32_alphabet = std::all_of(encoded.begin(), encoded.end(), [](char c) {
    return (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7') || c == '=';
  });
  if (!base32_alphabet) {
    return std::nullopt;
  }
  bytes.fill(0);
  n = decode_base32_prefix(encoded, bytes);
  return compression_magic(std::span<const std::uint8_t>(bytes.data(), n));
}

// PKGBUILD arrays whose values are checksums, URLs or key fingerprints.
bool pkgbuild_data_variable(std::string_view name) noexcept {
  constexpr std::array<std::string_view, 13> kStems = {
      "md5sums", "sha1sums", "sha224sums",   "sha256sums", "sha384sums", "sha512sums", "b2sums",
      "cksums",  "source",   "validpgpkeys", "noextract",  "url",        "_commit"};
  for (const std::string_view stem : kStems) {
    if (name == stem ||
        (name.starts_with(stem) && name.size() > stem.size() && name[stem.size()] == '_')) {
      return true;
    }
  }
  // Signature verification keys (_validminisignkey, _signify_pubkey, ...).
  const std::string l = lower(name);
  return l.ends_with("key") || l.ends_with("keys");
}

// --- systemd -------------------------------------------------------------------------

constexpr std::array<std::string_view, 10> kUnitDirs = {
    "/etc/systemd/system/",  "/etc/systemd/user/",       "/lib/systemd/system/",
    "/lib/systemd/user/",    "/usr/lib/systemd/system/", "/usr/lib/systemd/user/",
    "/run/systemd/system/",  "/run/systemd/user/",       "/usr/local/lib/systemd/system/",
    "/etc/xdg/systemd/user/"};
constexpr std::array<std::string_view, 6> kGeneratorDirs = {
    "/etc/systemd/system-generators/",   "/usr/lib/systemd/system-generators/",
    "/lib/systemd/system-generators/",   "/etc/systemd/user-generators/",
    "/usr/lib/systemd/user-generators/", "/run/systemd/system-generators/"};
constexpr std::array<std::string_view, 6> kShippedUnitDirs = {
    "/lib/systemd/system/", "/usr/lib/systemd/system/", "/etc/systemd/system/",
    "/lib/systemd/user/",   "/usr/lib/systemd/user/",   "/etc/systemd/user/"};

std::string_view unit_stem(std::string_view unit) noexcept {
  for (const std::string_view suffix :
       {".service", ".socket", ".timer", ".target", ".mount", ".path", ".automount", ".slice",
        ".scope", ".swap", ".device"}) {
    if (unit.ends_with(suffix)) {
      return unit.substr(0, unit.size() - suffix.size());
    }
  }
  return unit;
}

bool is_core_unit(std::string_view unit) noexcept {
  const std::string_view stem = unit_stem(unit);
  constexpr std::array<std::string_view, 46> kCore = {
      "ssh",        "sshd",          "dbus",           "dbus-broker",
      "cron",       "crond",         "cronie",         "anacron",
      "atd",        "rsyslog",       "syslog",         "NetworkManager",
      "networking", "network",       "network-online", "polkit",
      "getty@",     "serial-getty@", "console-getty",  "gdm",
      "gdm3",       "lightdm",       "sddm",           "display-manager",
      "sudo",       "apparmor",      "auditd",         "ufw",
      "firewalld",  "nftables",      "iptables",       "docker",
      "containerd", "snapd",         "multi-user",     "default",
      "graphical",  "basic",         "sysinit",        "sockets",
      "timers",     "rescue",        "emergency",      "shutdown",
      "reboot",     "local-fs"};
  if (stem.starts_with("systemd-") || stem.starts_with("getty@") ||
      stem.starts_with("serial-getty@")) {
    return true;
  }
  return std::find(kCore.begin(), kCore.end(), stem) != kCore.end();
}

// --- The checker ---------------------------------------------------------------------

class Checker {
 public:
  Checker(const ScriptInput& input, const ScriptModel& model, const LineIndex& index,
          const CompiledRulePack& rules, const ScriptAnalysisOptions& options,
          bash::BashParser& parser, Collector& out)
      : in_(input),
        m_(model),
        index_(index),
        rules_(rules),
        options_(options),
        parser_(parser),
        out_(out) {}

  void run() {
    check_network();
    check_decode_exec();
    check_dynamic_eval();
    check_inline_interpreters();
    check_entropy();
    check_systemd();
    check_declarative();
    check_text();
  }

  [[nodiscard]] const std::optional<std::string>& failure() const noexcept { return failure_; }

 private:
  // --- locations and evidence ------------------------------------------------------

  std::uint32_t offset_of(std::uint32_t origin, std::uint32_t offset) const noexcept {
    return origin == kNone ? offset : m_.origins[origin].offset;
  }
  SourceLocation where(const Command& c) const {
    return index_.locate(offset_of(c.origin, c.offset));
  }
  SourceLocation where(const FileOp& f) const {
    return index_.locate(offset_of(f.origin, f.offset));
  }

  std::string origin_note(std::uint32_t origin) const {
    if (origin == kNone) {
      return {};
    }
    const shell::Origin& o = m_.origins[origin];
    const bool says = o.how.starts_with("decoded");
    const std::size_t max = o.how.starts_with(shell::kWrittenFile) ? 160 : 64;
    return std::string(" [inside ") + (o.decoded && !says ? "decoded " : "") + clip(o.how, max) +
           "]";
  }

  static std::string line_of(const Command& c) {
    std::string out = c.name.text;
    for (const Word& w : c.args) {
      out.push_back(' ');
      out += w.text;
      if (out.size() > 512) {
        break;
      }
    }
    for (const shell::Redirect& r : c.redirects) {
      if (r.kind == shell::RedirectKind::Heredoc) {
        out += " <<" + r.target.text;
      } else if (r.kind == shell::RedirectKind::Herestring) {
        out += " <<< " + r.target.text;
      } else if (r.kind != shell::RedirectKind::Duplicate) {
        out += r.kind == shell::RedirectKind::Append
                   ? " >> "
                   : (r.kind == shell::RedirectKind::Read
                          ? " < "
                          : (r.kind == shell::RedirectKind::ReadWrite ? " <> " : " > "));
        out += r.target.text;
      }
      if (out.size() > 640) {
        break;
      }
    }
    return out;
  }

  bool obfuscated(const Command& c) const {
    return c.name.obfuscated ||
           std::any_of(c.args.begin(), c.args.end(), [](const Word& w) { return w.obfuscated; });
  }

  std::string describe(const Command& c) const {
    std::string out = clip(line_of(c), 600);
    if (obfuscated(c) && c.origin == kNone && c.end > c.offset) {
      out += " [deobfuscated from: " +
             clip(in_.source.substr(c.offset, std::min<std::size_t>(c.end - c.offset, 200)), 220) +
             "]";
    }
    if (!c.wrappers.empty()) {
      out += " [via";
      for (const std::string& w : c.wrappers) {
        out += ' ' + clip(w, 32);
      }
      out += ']';
    }
    out += origin_note(c.origin);
    return out;
  }

  std::string describe(const FileOp& f) const {
    std::string out = clip(f.via, 32) + " -> " + clip(f.path, 300);
    if (f.content.has_value() && !f.content->empty()) {
      out += " content: \"" + clip(*f.content, 160) + "\"";
    }
    out += origin_note(f.origin);
    return out;
  }

  void emit(const BuiltinRule& rule, Severity s, Confidence c, SourceLocation at,
            std::string evidence) {
    runs_foreign_code_ = runs_foreign_code_ || (s == Severity::Critical &&
                                                (&rule == &kNetRule || &rule == &kDecodeRule));
    out_.add(rule.id, s, c, 1.0, at, std::move(evidence), rule.rationale, rule.remediation);
  }

  // --- pipelines and substitutions ---------------------------------------------------

  // If command `i` runs inside a substitution whose value its owner executes,
  // returns that owner.
  std::optional<std::uint32_t> executing_owner(std::uint32_t i) const {
    const Command& c = m_.commands[i];
    if (!c.in_substitution || c.substitution_owner == kNone) {
      return std::nullopt;
    }
    const Command& o = m_.commands[c.substitution_owner];
    const auto contains = [&](const Word& w) {
      return std::any_of(w.substitutions.begin(), w.substitutions.end(), [&](std::uint32_t s) {
        const auto& cmds = m_.substitutions[s].commands;
        return std::find(cmds.begin(), cmds.end(), i) != cmds.end();
      });
    };
    if (contains(o.name) && executes_word(o, std::nullopt)) {
      return c.substitution_owner;
    }
    for (std::size_t k = 0; k < o.args.size(); ++k) {
      if (contains(o.args[k]) && executes_word(o, k)) {
        return c.substitution_owner;
      }
    }
    return std::nullopt;
  }

  // --- AST-NET-001 -------------------------------------------------------------------

  shell::DataFlows follow(const std::vector<shell::DataSource>& sources) const {
    shell::FlowOptions options;
    options.system_runs = options_.system_runs;
    return shell::follow_data(m_, sources, options);
  }

  static constexpr std::string_view kTooComplex =
      "the script passes it on in a way that is too complex to follow";

  void check_network() {
    std::vector<shell::DataSource> sources;
    for (std::uint32_t i = 0; i < m_.commands.size(); ++i) {
      if (shell::brings_data(m_.commands[i])) {
        sources.push_back(shell::DataSource{i, kNone});
      }
    }
    const std::size_t commands = sources.size();
    for (std::uint32_t b = 0; b < m_.blocks.size(); ++b) {
      const auto& redirects = m_.blocks[b].redirects;
      if (std::any_of(redirects.begin(), redirects.end(), [](const shell::Redirect& r) {
            return shell::mentions_dev_tcp(r.target.text);
          })) {
        sources.push_back(shell::DataSource{kNone, b});
      }
    }
    const shell::DataFlows flows = follow(sources);
    std::size_t source = 0;
    for (std::uint32_t i = 0; i < m_.commands.size(); ++i) {
      const Command& c = m_.commands[i];
      const NetKind kind = classify_network(c);
      if (kind == NetKind::None) {
        if (shell::brings_data(c)) {
          // An unknown program matters only when what it brings is executed.
          if (const auto& e = flows.executed[source++]; e.has_value() && !e->file.empty()) {
            stored_and_executed(i, *e, kNetRule, "downloaded");
          } else if (e.has_value() && e->command != kNone) {
            emit(kNetRule, Severity::Critical, Confidence::High, where(c),
                 describe(c) + " (the download is executed by `" +
                     clip(line_of(m_.commands[e->command]), 160) + "`)");
          }
        }
        continue;
      }
      Severity severity = Severity::High;
      std::string why;
      for (const std::uint32_t j : shell::fed_commands(m_, c)) {
        if (executes_input(m_.commands[j]).has_value()) {
          severity = Severity::Critical;
          why = "the download is piped into " + clip(m_.commands[j].base, 32);
          break;
        }
      }
      if (severity != Severity::Critical) {
        if (const auto owner = executing_owner(i); owner.has_value()) {
          severity = Severity::Critical;
          why = "the output is executed by " + clip(m_.commands[*owner].base, 32);
        }
      }
      if (kind == NetKind::Socket && socket_spawns_shell(c)) {
        severity = Severity::Critical;
        why = "it attaches a shell to a network connection (bind/reverse shell)";
      }
      if (kind == NetKind::DevTcp) {
        const bool shellish =
            c.base == "exec" || shell::is_shell(c.base) ||
            std::any_of(c.redirects.begin(), c.redirects.end(), [](const auto& r) {
              return r.kind == shell::RedirectKind::ReadWrite &&
                     shell::mentions_dev_tcp(r.target.text);
            });
        if (shellish) {
          severity = Severity::Critical;
          why = "it opens a raw socket through /dev/tcp for a shell (reverse shell)";
        }
      }
      if (kind != NetKind::Dns) {
        if (const auto& e = flows.executed[source++]; e.has_value() && !e->file.empty()) {
          stored_and_executed(i, *e, kNetRule, "downloaded");
        } else if (severity != Severity::Critical && (e.has_value() || !flows.complete)) {
          severity = Severity::Critical;
          why = !e.has_value() ? std::string(kTooComplex)
                : e->command == kNone
                    ? "it is loaded into every program"
                    : "the download is executed by `" + clip(line_of(m_.commands[e->command]), 160) +
                          "`";
        }
      }
      std::string evidence = describe(c);
      switch (kind) {
        case NetKind::Dns:
          evidence = "DNS query with computed name (possible exfiltration): " + evidence;
          break;
        case NetKind::DevTcp:
          evidence = "raw /dev/tcp or /dev/udp socket: " + evidence;
          break;
        default:
          break;
      }
      if (!why.empty()) {
        evidence += " (" + why + ")";
      }
      emit(kNetRule, severity, Confidence::High, where(c), std::move(evidence));
    }
    // while read x; do ...; done 3<>/dev/tcp/HOST/PORT
    for (std::size_t s = commands; s < sources.size(); ++s) {
      const shell::Block& block = m_.blocks[sources[s].block];
      bool runs = flows.executed[s].has_value() || !flows.complete;
      for (std::uint32_t c = block.first; c < block.last && !runs; ++c) {
        runs = shell::is_shell(m_.commands[c].base);
      }
      std::string evidence = "raw /dev/tcp or /dev/udp socket: { ... }";
      for (const shell::Redirect& r : block.redirects) {
        if (shell::mentions_dev_tcp(r.target.text)) {
          evidence += " with " + clip(r.target.text, 200);
        }
      }
      if (runs) {
        evidence += " (it opens a raw socket through /dev/tcp for a shell (reverse shell))";
      }
      evidence += origin_note(block.origin);
      emit(kNetRule, runs ? Severity::Critical : Severity::High, Confidence::High,
           index_.locate(offset_of(block.origin, block.offset)), std::move(evidence));
    }
  }

  // The data of command `source` went through a file that is executed, or
  // that becomes a program or a job of the system.
  void stored_and_executed(std::uint32_t source, const shell::Execution& e,
                           const BuiltinRule& rule, const std::string& what) {
    const Command& src = m_.commands[source];
    std::string evidence = what + " file ";
    SourceLocation at = where(src);
    evidence += e.use == shell::Use::Runs              ? "executed: \""
                : e.use == shell::Use::MakesExecutable ? "made executable: \""
                                                       : "stored where the system runs it: \"";
    evidence += clip(e.file, 200) + "\" is written by `" + clip(line_of(src), 200) + "` (line " +
                std::to_string(at.line) + ")";
    std::uint32_t origin = src.origin;
    if (e.command != kNone) {
      const Command& run = m_.commands[e.command];
      evidence += " and " +
                  std::string(e.use == shell::Use::Runs ? "executed" : "made executable") +
                  " by `" + clip(line_of(run), 200) + "`";
      at = where(run);
      origin = run.origin;
      decode_reported_.insert(e.command);
    } else if (e.use == shell::Use::Runs) {
      evidence += " and loaded into every program (LD_PRELOAD)";
    }
    emit(rule, Severity::Critical, Confidence::High, at, evidence + origin_note(origin));
  }

  // --- AST-OBF-001 -------------------------------------------------------------------

  bool reads_shipped_file(const Command& c) const {
    const auto shipped = [&](const Word& w) {
      return w.is_static &&
             options_.shipped_paths.count(shell::normalize_target(w.text, in_.kind).path) != 0;
    };
    return std::any_of(c.args.begin(), c.args.end(), shipped) ||
           std::any_of(c.redirects.begin(), c.redirects.end(), [&](const shell::Redirect& r) {
             return r.kind == shell::RedirectKind::Read && shipped(r.target);
           });
  }

  // base64 -d x > /tmp/y; sh /tmp/y
  void check_decoded_files() {
    std::map<std::string, std::uint32_t> produced;
    for (const FileOp& f : m_.file_ops) {
      if ((f.kind == rules::FileOperation::Write || f.kind == rules::FileOperation::Append) &&
          f.command != kNone && f.path.starts_with('/') && !f.staged &&
          shell::is_decoder(m_.commands[f.command])) {
        produced.emplace(f.path, f.command);
      }
    }
    if (produced.empty()) {
      return;
    }
    for (std::uint32_t i = 0; i < m_.commands.size(); ++i) {
      const Command& e = m_.commands[i];
      std::optional<std::string> file;
      if ((shell::is_shell(e.base) && shell::shell_command_string(e) == nullptr) ||
          shell::is_interpreter(e.base) || e.base == "source" || e.base == ".") {
        const auto first = e.base == "source" || e.base == "."
                               ? (e.args.empty() ? std::nullopt : std::optional<std::size_t>(0))
                               : first_operand_index(e);
        if (first.has_value()) {
          file = e.args[*first].text;
        }
      } else if (e.name.text.find('/') != std::string::npos) {
        file = e.name.text;
      }
      if (!file.has_value()) {
        continue;
      }
      const auto found = produced.find(shell::normalize_target(*file, in_.kind).path);
      if (found != produced.end() && found->second != i) {
        stored_and_executed(found->second,
                            shell::Execution{shell::Use::Runs, i, true, found->first}, kDecodeRule,
                            "decoded");
      }
    }
  }

  void check_decode_exec() {
    for (std::uint32_t p = 0; p < m_.pipelines.size(); ++p) {
      const shell::Pipeline& pl = m_.pipelines[p];
      bool reported = false;
      for (std::size_t s = 0; s < pl.stages.size() && !reported; ++s) {
        for (const std::uint32_t d : pl.stages[s]) {
          if (!shell::is_decoder(m_.commands[d]) || reported) {
            continue;
          }
          for (std::size_t t = s + 1; t < pl.stages.size() && !reported; ++t) {
            for (const std::uint32_t e : pl.stages[t]) {
              const auto sink = executes_input(m_.commands[e]);
              if (!sink.has_value()) {
                continue;
              }
              std::string evidence =
                  describe(m_.commands[d]) + " | ... | " + clip(line_of(m_.commands[e]), 120);
              emit(kDecodeRule, *sink ? Severity::Critical : Severity::High, Confidence::High,
                   where(m_.commands[d]), std::move(evidence));
              decode_reported_.insert(e);
              reported = true;
              break;
            }
          }
        }
      }
    }
    // Decoded output of $(...) / <(...) executed by its owner.
    for (std::uint32_t i = 0; i < m_.commands.size(); ++i) {
      const Command& c = m_.commands[i];
      if (!shell::is_decoder(c)) {
        continue;
      }
      if (const auto owner = executing_owner(i); owner.has_value()) {
        const Command& o = m_.commands[*owner];
        emit(kDecodeRule, shell::is_interpreter(o.base) ? Severity::High : Severity::Critical,
             Confidence::High, where(o),
             "decoded output of `" + clip(line_of(c), 200) + "` is executed by " +
                 clip(o.base, 32) + ": " + describe(o));
        decode_reported_.insert(*owner);
      }
    }
    check_decoded_files();
    // Through variables, files, functions, ... (1.0.4). In the scripts that
    // run after the installation, what a compressor unpacks only counts when
    // the package brought it: they unpack backups, logs and boot images.
    std::vector<shell::DataSource> sources;
    for (std::uint32_t i = 0; i < m_.commands.size(); ++i) {
      const Command& c = m_.commands[i];
      if (shell::is_decoder(c) && (!shell::is_compressor(c.base) || !options_.system_runs ||
                                   reads_shipped_file(c))) {
        sources.push_back(shell::DataSource{i, kNone});
      }
    }
    const shell::DataFlows flows = follow(sources);
    for (std::size_t s = 0; s < sources.size(); ++s) {
      const auto& e = flows.executed[s];
      const Command& c = m_.commands[sources[s].command];
      if (e.has_value() && !e->file.empty()) {
        if (e->command == kNone || decode_reported_.count(e->command) == 0) {
          stored_and_executed(sources[s].command, *e, kDecodeRule, "decoded");
        }
      } else if (e.has_value() ? e->command != kNone && decode_reported_.count(e->command) == 0
                               : !flows.complete) {
        emit(kDecodeRule, !e.has_value() || e->shell ? Severity::Critical : Severity::High,
             Confidence::High, where(c),
             "decoded output of `" + clip(line_of(c), 200) + "`: " +
                 (e.has_value() ? "it is executed by `" +
                                      clip(line_of(m_.commands[e->command]), 200) + "`"
                                : std::string(kTooComplex)) +
                 origin_note(c.origin));
        if (e.has_value()) {
          decode_reported_.insert(e->command);
        }
      }
    }
    // eval / sh -c of statically decoded text.
    for (std::uint32_t i = 0; i < m_.commands.size(); ++i) {
      const Command& c = m_.commands[i];
      if (decode_reported_.count(i) != 0) {
        continue;
      }
      bool decoded_code = false;
      if (c.base == "eval") {
        decoded_code =
            std::any_of(c.args.begin(), c.args.end(), [](const Word& w) { return w.decoded; });
      } else if (const Word* s = shell::shell_command_string(c); s != nullptr) {
        decoded_code = s->decoded;
      }
      if (decoded_code) {
        emit(kDecodeRule, Severity::Critical, Confidence::High, where(c),
             "statically decoded code is executed: " + describe(c));
        decode_reported_.insert(i);
      }
    }
  }

  // --- AST-OBF-002 -------------------------------------------------------------------

  // eval "$(apt-config shell VAR Key)" and friends: the evaluated text is
  // printed by a local configuration tool in shell-assignment syntax.
  bool safe_eval_source(const Command& c) const {
    bool any = false;
    for (const Word& w : c.args) {
      if (w.is_static) {
        continue;
      }
      if (w.substitutions.empty()) {
        return false;  // a plain variable: unknown content
      }
      for (const std::uint32_t s : w.substitutions) {
        const shell::Substitution& sub = m_.substitutions[s];
        if (sub.process || sub.commands.empty()) {
          return false;
        }
        for (const std::uint32_t k : sub.commands) {
          const Command& p = m_.commands[k];
          const bool producer =
              (p.base == "apt-config" && !p.args.empty() && p.args[0].text == "shell") ||
              p.base == "dpkg-architecture" || p.base == "locale" || p.base == "dircolors" ||
              (p.base == "debconf-escape");
          if (!producer) {
            return false;
          }
          any = true;
        }
      }
    }
    return any;
  }

  // The model parsed this eval's text as a code template (PKGBUILD
  // split-package functions); its body was analysed as nested code.
  // The eval's text was analysed as nested code although its arguments are
  // not static: a PKGBUILD split-package template, or (1.0.3) an eval inside
  // a loop over literal words whose every value was parsed (kLoopEval). A
  // value that could not be parsed is reported as opaque code.
  bool analysed_as_template(std::uint32_t command) const {
    return std::any_of(m_.origins.begin(), m_.origins.end(), [&](const shell::Origin& o) {
      return o.command == command && (o.how == shell::kTemplateEval || o.how == shell::kLoopEval);
    });
  }

  // A shell reading its standard input executes text computed at run time:
  // `echo "$PAYLOAD" | sh`, `$GEN | bash`, `sh <<EOF` with expansions. Like
  // eval "$PAYLOAD"; static text was already parsed as nested code, and
  // network/decoder producers are reported by their own detectors.
  bool executes_computed_stdin(const Command& c) const {
    if (c.stdin_dynamic) {
      return true;
    }
    if (c.stdin_text.has_value()) {
      return false;
    }
    const std::vector<std::uint32_t> producers = shell::feeding_commands(m_, c);
    if (std::any_of(producers.begin(), producers.end(), [&](std::uint32_t k) {
          const Command& producer = m_.commands[k];
          return classify_network(producer) != NetKind::None || shell::is_decoder(producer);
        })) {
      return false;
    }
    for (const std::uint32_t k : shell::previous_stage(m_, c)) {
      const Command& producer = m_.commands[k];
      if (!producer.name.is_static) {
        return true;
      }
      const bool printer = producer.base == "echo" || producer.base == "printf";
      if (printer && std::any_of(producer.args.begin(), producer.args.end(),
                                 [](const Word& w) { return !w.is_static; })) {
        return true;
      }
    }
    return false;
  }

  void check_dynamic_eval() {
    for (std::uint32_t i = 0; i < m_.commands.size(); ++i) {
      const Command& c = m_.commands[i];
      if (decode_reported_.count(i) != 0) {
        continue;
      }
      std::string what;
      if (c.base == "eval" && !c.args.empty() &&
          std::any_of(c.args.begin(), c.args.end(), [](const Word& w) { return !w.is_static; }) &&
          !safe_eval_source(c) && !analysed_as_template(i)) {
        what = "eval of computed text";
      } else if ((c.base == "source" || c.base == ".") && !c.args.empty()) {
        const Word& a = c.args[0];
        const bool process =
            std::any_of(a.substitutions.begin(), a.substitutions.end(),
                        [&](std::uint32_t s) { return m_.substitutions[s].process; });
        if (process) {
          what = "source of a process substitution";
        } else if (executes_input(c).has_value() && !shell::previous_stage(m_, c).empty()) {
          what = "source of piped standard input";
        }
      } else if (shell::is_shell(c.base)) {
        const Word* s = shell::shell_command_string(c);
        if (s != nullptr && !s->is_static) {
          what = c.base + " -c with computed code";
        } else if (shell::shell_reads_stdin(c) && executes_computed_stdin(c)) {
          what = c.base + " executes standard input computed at run time";
        } else if (s == nullptr) {
          const auto first = first_operand_index(c);
          if (first.has_value()) {
            const Word& a = c.args[*first];
            const bool process =
                std::any_of(a.substitutions.begin(), a.substitutions.end(),
                            [&](std::uint32_t sub) { return m_.substitutions[sub].process; });
            if (process) {
              what = c.base + " executes a process substitution";
            }
          }
        }
      } else if ((c.base == "su" || c.base == "runuser")) {
        for (std::size_t k = 0; k + 1 < c.args.size(); ++k) {
          if ((c.args[k].text == "-c" || c.args[k].text == "--command") &&
              !c.args[k + 1].is_static) {
            what = c.base + " -c with computed code";
          }
        }
      }
      if (what.empty() && shell::starts_shell(c) && executes_computed_stdin(c)) {
        what = "the shell of " + c.base + " executes standard input computed at run time";
      }
      if (!what.empty()) {
        emit(kEvalRule, Severity::High, Confidence::High, where(c), what + ": " + describe(c));
      }
    }
    // Code in the comments of the script, or after its "exit" (1.0.4).
    std::vector<shell::DataSource> own;
    for (std::uint32_t i = 0; i < m_.commands.size(); ++i) {
      if (shell::prints_own_script(m_.commands[i])) {
        own.push_back(shell::DataSource{i, kNone});
      }
    }
    const shell::DataFlows flows = follow(own);
    for (std::size_t s = 0; s < own.size(); ++s) {
      const std::optional<shell::Execution>& e = flows.executed[s];
      if (e.has_value() ? e->use == shell::Use::Runs : !flows.complete) {
        const Command& c = m_.commands[own[s].command];
        const bool known = e.has_value() && e->command != kNone;
        emit(kEvalRule, Severity::High, Confidence::High, where(c),
             std::string(kOwnTextRuns) + ": " + describe(c) +
                 (known ? " (by `" + clip(line_of(m_.commands[e->command]), 160) + "`)" : ""));
      }
    }
    for (const shell::OpaqueCode& o : m_.opaque) {
      const SourceLocation at = index_.locate(o.offset);
      const std::string evidence = "static code passed to " + clip(o.how, 64) +
                                   " could not be analysed (" + clip(o.reason, 300) + ")";
      if (o.decoded) {
        emit(kDecodeRule, Severity::Critical, Confidence::Medium, at, "decoded " + evidence);
      } else {
        emit(kEvalRule, Severity::High, Confidence::Medium, at, evidence);
      }
    }
  }

  // --- AST-OBF-003 -------------------------------------------------------------------

  void check_inline_interpreters() {
    for (const Command& c : m_.commands) {
      std::optional<std::string> code;
      bool dynamic = false;
      if (const Word* w = interpreter_code(c); w != nullptr) {
        code = w->text;
        dynamic = !w->is_static;
      } else if (interpreter_reads_stdin(c) && (c.stdin_text.has_value() || c.stdin_dynamic)) {
        // python3 - <<'EOF' ... EOF: inline code by another name.
        code = c.stdin_text.value_or(std::string{});
        dynamic = c.stdin_dynamic;
      } else if (is_awk(c.base)) {
        const bool program_file = std::any_of(c.args.begin(), c.args.end(),
                                              [](const Word& w2) { return w2.text == "-f"; });
        if (!program_file) {
          for (std::size_t k = 0; k < c.args.size(); ++k) {
            const std::string& a = c.args[k].text;
            if (a == "-F" || a == "-v") {
              ++k;
              continue;
            }
            if (a.starts_with("-")) {
              continue;
            }
            const std::string l = lower(a);
            const bool runs =
                l.find("system(") != std::string::npos || l.find("getline") != std::string::npos ||
                l.find("|&") != std::string::npos || l.find("/inet/") != std::string::npos;
            if (runs) {
              code = a;
              dynamic = !c.args[k].is_static;
            }
            break;
          }
        }
      }
      if (!code.has_value()) {
        continue;
      }
      // perl -pi -e 's/a/b/' file is sed in disguise.
      if (c.base.starts_with("perl") && !dynamic) {
        const bool in_place = std::any_of(c.args.begin(), c.args.end(), [](const Word& w) {
          return w.text.size() > 1 && w.text[0] == '-' && w.text[1] != '-' &&
                 w.text.find('i') != std::string::npos;
        });
        std::string_view body = *code;
        while (!body.empty() && (body.front() == ' ' || body.front() == '\t')) {
          body.remove_prefix(1);
        }
        const bool substitution_only =
            (body.starts_with("s") || body.starts_with("y") || body.starts_with("tr")) &&
            !suspicious_code(body) && body.find(';') == std::string_view::npos;
        if (in_place && substitution_only) {
          continue;
        }
      }
      std::string_view trimmed = *code;
      while (!trimmed.empty() &&
             (trimmed.front() == ' ' || trimmed.front() == '\t' || trimmed.front() == '\n')) {
        trimmed.remove_prefix(1);
      }
      if (trimmed.empty() && !dynamic) {
        continue;  // e.g. perl -e "" (probing that the interpreter works)
      }
      const bool suspicious = dynamic || suspicious_code(*code);
      // Tiers: suspicious primitives or code computed at run time -> high;
      // awk running commands -> medium; other static one-liners -> low
      // (reported for visibility; common in maintainer scripts).
      Severity severity = Severity::Low;
      Confidence confidence = Confidence::Medium;
      if (suspicious) {
        severity = Severity::High;
        confidence = Confidence::High;
      } else if (is_awk(c.base)) {
        severity = Severity::Medium;
      }
      if (in_.kind == ScriptKind::ArchPkgbuild && severity != Severity::High) {
        continue;  // build helpers (python -c 'import site; ...') are routine in PKGBUILDs
      }
      emit(kInlineRule, severity, confidence, where(c),
           "inline " + clip(c.base, 32) + (dynamic ? " code computed at run time: " : " code: ") +
               describe(c));
    }
    // cat > /tmp/x.py <<EOF ... EOF; python3 /tmp/x.py (1.0.4)
    for (const shell::WrittenCode& w : m_.programs) {
      if (suspicious_code(w.text)) {
        const Command& c = m_.commands[w.command];
        emit(kInlineRule, Severity::High, Confidence::High, where(c),
             "program that the script writes" + (w.file.empty() ? "" : " to " + clip(w.file, 160)) +
                 " and runs with `" + clip(line_of(c), 160) + "`: " + clip(w.text, 400) +
                 origin_note(c.origin));
      }
    }
  }

  // --- text (1.0.4) --------------------------------------------------------------------

  static constexpr std::size_t kMaxPrinted = std::size_t{64} * 1024U;

  // Something uses what the command prints: a pipe, a file, "$(...)".
  bool output_is_used(const Command& c) const {
    return shell::feeds_a_pipe(m_, c) || c.in_substitution || to_file(c.redirects) ||
           in_file_block_[static_cast<std::size_t>(&c - m_.commands.data())];
  }
  static bool to_file(const std::vector<shell::Redirect>& redirects) {
    return std::any_of(redirects.begin(), redirects.end(), [](const shell::Redirect& r) {
      return (r.kind == shell::RedirectKind::Write || r.kind == shell::RedirectKind::Append) &&
             !r.target.text.starts_with("/dev/");
    });
  }
  // The commands of blocks that write to a file: { ...; } > file.
  void find_file_blocks() {
    std::vector<int> open(m_.commands.size() + 1, 0);
    for (const shell::Block& b : m_.blocks) {
      if (b.first < b.last && b.last <= m_.commands.size() && to_file(b.redirects)) {
        ++open[b.first];
        --open[b.last];
      }
    }
    in_file_block_.resize(m_.commands.size());
    int depth = 0;
    for (std::size_t i = 0; i < m_.commands.size(); ++i) {
      depth += open[i];
      in_file_block_[i] = depth > 0;
    }
  }

  // The script only shows what the command prints. `used` has the functions
  // whose output something uses.
  bool only_shows(const Command& c, const std::set<std::string>& used) const {
    return (c.base == "echo" || c.base == "printf" || c.base == "cat" || c.base == "logger") &&
           !(c.base == "printf" && !c.args.empty() && c.args[0].text.starts_with("-v")) &&
           !output_is_used(c) && used.count(c.function) == 0;
  }

  // Many programs run a command that is in their arguments, input or files:
  // make, sed '1e ...', vim -c '!...', gdb, a crontab, arithmetic of the
  // shell. The model does not know them all. Text that says "curl ... | sh"
  // is reported wherever it is, unless the script only shows it.
  void check_text() {
    if (runs_foreign_code_) {
      return;  // reported where it runs
    }
    const auto report = [&](std::string_view text, std::uint32_t offset, std::string_view place,
                            std::string_view name) {
      auto line = remote_code(text);
      if (!line.has_value()) {
        line = remote_program(text);
      }
      if (line.has_value()) {
        emit(kNetRule, Severity::High, Confidence::Medium, index_.locate(offset),
             std::string(kTextWithDownload) + ", " + std::string(place) + clip(name, 64) + ": " +
                 clip(*line, 300));
      }
      return line.has_value();
    };
    find_file_blocks();
    std::set<std::string> used;
    const std::set<std::string> functions(m_.functions.begin(), m_.functions.end());
    for (const Command& c : m_.commands) {
      if (functions.count(c.base) != 0 && output_is_used(c)) {
        used.insert(c.base);
      }
    }
    for (const Command& c : m_.commands) {
      if (only_shows(c, used)) {
        continue;
      }
      const auto uses = [&](std::string_view text) {
        return report(text, offset_of(c.origin, c.offset), "used by ",
                      c.base.empty() ? "the shell" : c.base);
      };
      if ((c.stdin_text.has_value() && uses(*c.stdin_text)) ||
          std::any_of(c.redirects.begin(), c.redirects.end(),
                      [&](const shell::Redirect& r) { return uses(r.content.text); }) ||
          std::any_of(c.args.begin(), c.args.end(), [&](const Word& w) { return uses(w.text); }) ||
          (c.base == "printf" &&
           uses(shell::static_stdout(c, std::nullopt, kMaxPrinted).value_or("")))) {
        return;
      }
    }
    for (const shell::Assignment& a : m_.assignments) {
      if (report(a.value.text, offset_of(a.origin, a.offset), "in the variable ", a.name)) {
        return;
      }
    }
    if (options_.nested) {
      return;
    }
    // echo 'curl -o /tmp/x http://...' > "$f"; echo 'sh /tmp/x' >> "$f"
    for (const shell::WrittenCode& w : shell::printed_texts(
             m_, [](std::string_view text) { return download_mention(text).has_value(); },
             options_.model_limits)) {
      const Command& c = m_.commands[w.command];
      if (!only_shows(c, used) &&
          report(w.text, offset_of(c.origin, c.offset), "used by ", c.base)) {
        return;
      }
    }
  }

  // Text that is a shell script by itself, with a download in one command and
  // its execution in another.
  std::optional<std::string> remote_program(std::string_view text) {
    if (options_.nested || text.find_first_of("\n;&") == std::string_view::npos ||
        !download_mention(text).has_value()) {
      return std::nullopt;
    }
    ScriptInput input;
    input.source = text;
    input.kind = ScriptKind::DebianMaintainer;
    input.artifact_path = in_.artifact_path;
    input.digest = in_.digest;
    ScriptAnalysisOptions options;
    options.parse_limits = options_.parse_limits;
    options.model_limits = options_.model_limits;
    options.only_rules = std::span<const std::string_view>{};
    options.nested = true;
    const ScriptResult r = analyze_script_text(input, rules_, options, &parser_);
    const auto found =
        std::find_if(r.findings.begin(), r.findings.end(), [](const Finding& f) {
          return f.severity == Severity::Critical &&
                 (f.rule_id == kRuleNetwork || f.rule_id == kRuleDecodeExec);
        });
    return found == r.findings.end() ? std::nullopt : std::optional(found->evidence);
  }

  // --- AST-OBF-004 -------------------------------------------------------------------

  // 1.0.1 (C1): one finding per literal at most. Wrapped encoded blocks are
  // joined before the literal is split into tokens (see wrapped_blocks());
  // the largest high-entropy candidate of the literal is reported, so a
  // 75-line base64 here-document is one MEDIUM finding instead of 75. The
  // severity and confidence are those of 1.0.0, and AST-OBF-001 (decoded
  // data piped into an interpreter) is decided independently of this check.

  struct EntropyCandidate {
    std::string text;         // the encoded data (a joined block, or one token)
    std::size_t lines{1};     // > 1: a wrapped block of that many lines
    double entropy{0.0};
  };

  static std::string format_bits(double h) {
    std::array<char, 16> hb{};
    std::snprintf(hb.data(), hb.size(), "%.2f", h);
    return hb.data();
  }

  static void add_token_candidates(std::string_view text, std::vector<EntropyCandidate>& out) {
    std::string_view rest = text;
    while (!rest.empty()) {
      const std::size_t ws = rest.find_first_of(" \t\r\n");
      const std::string_view run = rest.substr(0, ws);
      if (run.size() >= kEntropyMinLength && !is_hex(run) && encoded_alphabet(run)) {
        const double h = shannon_entropy(run);
        if (h > kEntropyThreshold) {
          out.push_back({std::string(run), 1, h});
        }
      }
      if (ws == std::string_view::npos) {
        break;
      }
      rest.remove_prefix(ws + 1);
    }
  }

  static std::vector<EntropyCandidate> entropy_candidates(std::string_view text) {
    std::vector<std::string_view> lines;
    for (std::string_view rest = text;;) {
      const std::size_t nl = rest.find('\n');
      lines.push_back(trim_blanks(rest.substr(0, nl)));
      if (nl == std::string_view::npos) {
        break;
      }
      rest.remove_prefix(nl + 1);
    }
    std::vector<EntropyCandidate> out;
    std::vector<bool> in_block(lines.size(), false);
    for (const LineRange& r : wrapped_blocks(lines)) {
      std::string joined;
      for (std::size_t i = r.first; i < r.last; ++i) {
        joined += lines[i];
        in_block[i] = true;
      }
      if (joined.size() >= kEntropyMinLength && !is_hex(joined)) {
        const double h = shannon_entropy(joined);
        if (h > kEntropyThreshold) {
          out.push_back({std::move(joined), r.last - r.first, h});
        }
      }
    }
    for (std::size_t i = 0; i < lines.size(); ++i) {
      if (!in_block[i]) {
        add_token_candidates(lines[i], out);
      }
    }
    return out;
  }

  void check_entropy() {
    std::set<std::string> seen;
    for (const shell::Literal& l : m_.literals) {
      if (l.text.size() < kEntropyMinLength) {
        continue;
      }
      if (in_.kind == ScriptKind::ArchPkgbuild && pkgbuild_data_variable(l.variable)) {
        continue;
      }
      const std::vector<EntropyCandidate> candidates = entropy_candidates(l.text);
      // The largest candidate not already reported for another literal (the
      // first one on a tie); only the reported one is remembered, so a blob
      // passed over here is still reported where it is the largest.
      const EntropyCandidate* best = nullptr;
      for (const EntropyCandidate& c : candidates) {
        if (seen.count(c.text.substr(0, 4096)) == 0 &&
            (best == nullptr || c.text.size() > best->text.size())) {
          best = &c;
        }
      }
      if (best == nullptr) {
        continue;
      }
      seen.insert(best->text.substr(0, 4096));
      std::string evidence;
      if (best->lines > 1) {
        const std::optional<std::string_view> header = encoded_compression_header(best->text);
        evidence = std::to_string(best->lines) + " lines, " + std::to_string(best->text.size()) +
                   " encoded chars, " + format_bits(best->entropy) + " bits/char" +
                   (header.has_value() ? ", " + std::string(*header) + " header" : "");
      } else {
        evidence = std::to_string(best->text.size()) + "-byte literal with " +
                   format_bits(best->entropy) + " bits/char: \"" + clip(best->text, 64) + "\"";
      }
      emit(kEntropyRule, Severity::Medium, Confidence::Medium,
           index_.locate(offset_of(l.origin, l.offset)), evidence + origin_note(l.origin));
    }
  }

  // --- AST-PERSIST-007 ---------------------------------------------------------------

  bool ships_unit_file(std::string_view unit) const {
    for (const std::string_view dir : kShippedUnitDirs) {
      if (options_.shipped_paths.count(std::string(dir) + std::string(unit)) != 0) {
        return true;
      }
    }
    return false;
  }

  // 1.0.1 (C3): an instance "name@instance.type" of a template is shipped
  // when the payload holds the unit itself or the template "name@.type".
  // Decided from the payload's file list only, never from the package name.
  bool ships_unit(std::string_view unit) const {
    if (ships_unit_file(unit)) {
      return true;
    }
    const std::size_t at = unit.find('@');
    const std::size_t dot = unit.rfind('.');
    if (at == std::string_view::npos || at == 0 || dot == std::string_view::npos ||
        dot <= at + 1) {
      return false;  // not an instance (no name, or an empty instance: the template itself)
    }
    return ships_unit_file(std::string(unit.substr(0, at + 1)) + std::string(unit.substr(dot)));
  }

  bool own_unit(std::string_view unit) const {
    return options_.package_name.has_value() && !options_.package_name->empty() &&
           unit.starts_with(*options_.package_name);
  }

  void check_systemd() {
    for (const FileOp& f : m_.file_ops) {
      if (f.staged || inert_operation(f) ||
          (f.kind != rules::FileOperation::Write && f.kind != rules::FileOperation::Append &&
           f.kind != rules::FileOperation::Link)) {
        continue;
      }
      const std::string& path = f.path;
      const bool generator = std::any_of(kGeneratorDirs.begin(), kGeneratorDirs.end(),
                                         [&](std::string_view g) { return path.starts_with(g); });
      if (generator) {
        emit(
            kSystemdRule, Severity::High, Confidence::High, where(f),
            "installs a systemd generator, which runs as root early at every boot: " + describe(f));
        continue;
      }
      {
        std::string_view rel;
        bool user = false;
        for (const std::string_view d : kUnitDirs) {
          if (path.starts_with(d)) {
            rel = std::string_view(path).substr(d.size());
            user = d.find("/user/") != std::string_view::npos;
            break;
          }
        }
        if (rel.empty()) {
          const std::size_t at = path.find("/.config/systemd/user/");
          if (at != std::string::npos) {
            rel = std::string_view(path).substr(at + 22);
            user = true;
          }
        }
        if (rel.empty()) {
          continue;
        }
        const std::size_t slash = rel.find('/');
        std::string_view unit = rel.substr(0, slash);
        std::string what = "writes the unit";
        // 1.0.1 (C4): "<unit>.d/<name>.conf", the only files systemd reads
        // from a drop-in directory.
        bool dropin_conf = false;
        if (unit.ends_with(".d")) {
          unit.remove_suffix(2);
          what = "writes a drop-in override for";
          if (slash != std::string_view::npos) {
            const std::string_view file = rel.substr(slash + 1);
            dropin_conf = file.size() > 5 && file.ends_with(".conf") &&
                          file.find('/') == std::string_view::npos;
          }
        } else if ((unit.ends_with(".wants") || unit.ends_with(".requires") ||
                    unit.ends_with(".upholds")) &&
                   slash != std::string_view::npos) {
          unit = rel.substr(slash + 1);
          what = "enables (links) the unit";
        }
        const bool hidden = rel.starts_with(".") || rel.find("/.") != std::string_view::npos;
        const bool enabling = what.starts_with("enables");
        // A link whose target is a unit file the package ships enables that unit.
        const bool links_shipped =
            f.kind == rules::FileOperation::Link && f.content.has_value() &&
            options_.shipped_paths.count(shell::normalize_target(*f.content, in_.kind).path) != 0;
        const bool shipped = ships_unit(unit) || links_shipped;
        const bool own = own_unit(unit);
        // 1.0.1 (C4): a drop-in for a unit this package ships (payload,
        // template included) only reconfigures the package's own unit; it
        // takes precedence over is_core_unit() (dbus-broker is both). Runtime
        // drop-ins under /run vanish at reboot (INFO); persistent ones under
        // /etc outlive the package's file tracking (LOW). Drop-ins for units
        // the package does not ship keep the severities below.
        const bool own_dropin_runtime = path.starts_with("/run/systemd/");
        const bool own_dropin = dropin_conf && ships_unit(unit) &&
                                (own_dropin_runtime || path.starts_with("/etc/systemd/"));
        Severity s = Severity::High;
        Confidence c = Confidence::High;
        std::string why;
        if (hidden) {
          why = "hidden unit";
        } else if (own_dropin) {
          why = own_dropin_runtime
                    ? "runtime drop-in for a unit the package ships; removed at reboot"
                    : "persistent drop-in for a unit the package ships";
          s = own_dropin_runtime ? Severity::Info : Severity::Low;
          c = Confidence::Medium;
        } else if (is_core_unit(unit) && !shipped) {
          why = "modifies a core system unit";
        } else if (enabling && shipped) {
          why = "enables a unit the package ships";
          s = Severity::Low;
          c = Confidence::Medium;
        } else if (user && !shipped && !own) {
          why = "per-user unit (user-level persistence) the package does not ship";
        } else if (!shipped && !own) {
          why = "unit is neither shipped by nor named after the package";
          c = Confidence::Medium;
        } else {
          why = "the package's own unit is written at install time instead of shipped";
          s = Severity::Medium;
          c = Confidence::Low;
        }
        emit(kSystemdRule, s, c, where(f),
             what + " '" + clip(unit, 128) + "' (" + why + "): " + describe(f));
      }
    }
    for (const Command& c : m_.commands) {
      if (c.base != "systemctl") {
        continue;
      }
      std::string verb;
      std::vector<const Word*> units;
      for (const Word& w : c.args) {
        if (w.text.starts_with("-")) {
          continue;
        }
        if (verb.empty()) {
          verb = w.text;
        } else {
          units.push_back(&w);
        }
      }
      if (verb == "link") {
        for (const Word* u : units) {
          emit(kSystemdRule, Severity::High, Confidence::High, where(c),
               "links an arbitrary unit file into systemd ('" + clip(u->text, 200) +
                   "'): " + describe(c));
        }
      } else if (verb == "set-default") {
        emit(kSystemdRule, Severity::High, Confidence::High, where(c),
             "changes the default boot target: " + describe(c));
      } else if (verb == "enable" || verb == "reenable" || verb == "preset" || verb == "unmask" ||
                 verb == "add-wants" || verb == "add-requires") {
        for (const Word* u : units) {
          std::string unit(shell::normalize_target(u->text, in_.kind).path);
          const std::size_t slash = unit.rfind('/');
          if (slash != std::string::npos) {
            unit = unit.substr(slash + 1);
          }
          if (unit.find('.') == std::string::npos) {
            unit += ".service";
          }
          if (!u->is_static || ships_unit(unit) || own_unit(unit)) {
            continue;
          }
          emit(kSystemdRule, Severity::Medium, Confidence::Medium, where(c),
               verb + " of the unit '" + clip(unit, 128) +
                   "', which the package does not ship: " + describe(c));
        }
      }
    }
  }

  // --- Declarative rules ---------------------------------------------------------------

  bool search(const rules::BoundedRegex& re, std::string_view subject) {
    if (failure_.has_value()) {
      return false;
    }
    auto r = re.search(subject);
    if (!r) {
      failure_ = r.error().message;
      return false;
    }
    return *r;
  }

  // A target name that no consumer reads (dpkg/ucf backups, editor backups):
  // cron, sudoers.d, profile.d, ld.so.conf.d, PAM, udev and systemd all ignore
  // or never reference such files.
  static bool inert_name(std::string_view path) noexcept {
    const std::size_t slash = path.rfind('/');
    const std::string_view name = slash == std::string_view::npos ? path : path.substr(slash + 1);
    constexpr std::array<std::string_view, 13> kSuffixes = {
        ".dpkg-old",    ".dpkg-bak",    ".dpkg-dist", ".dpkg-new", ".dpkg-tmp",
        ".dpkg-remove", ".dpkg-backup", ".ucf-old",   ".ucf-dist", ".ucf-new",
        ".pam-old",     ".pacsave",     ".pacnew"};
    return name.ends_with("~") ||
           std::any_of(kSuffixes.begin(), kSuffixes.end(),
                       [&](std::string_view s) { return name.ends_with(s); });
  }

  // Operations that add no new content to a sensitive location: writing an
  // inert backup name, or moving/copying a saved copy of the same file back
  // into place (sudoers.pre-conffile -> sudoers) when the saved copy is not
  // something the package itself ships.
  bool inert_operation(const FileOp& f) const {
    if (f.kind != rules::FileOperation::Write && f.kind != rules::FileOperation::Append &&
        f.kind != rules::FileOperation::Link) {
      return false;
    }
    if (inert_name(f.path)) {
      return true;
    }
    if ((f.via == "mv" || f.via == "cp") && f.source.has_value() && f.path.starts_with("/")) {
      const std::string& src = *f.source;
      const bool saved_copy = src.size() > f.path.size() + 1 && src.starts_with(f.path) &&
                              src[f.path.size()] == '.' &&
                              src.find('/', f.path.size()) == std::string::npos;
      if (saved_copy && options_.shipped_paths.count(src) == 0) {
        return true;
      }
      return own_suffix_rename(src, f.path);
    }
    return false;
  }

  // 1.0.1 (C2): `mv`/`cp` between NAME and NAME.EXT in the same directory,
  // in either direction, where NAME names the package (procps' postrm
  // restores its old conffile /etc/init.d/procps -> procps.sh on
  // abort-upgrade). Such a rename writes no new content: whatever the file
  // holds was shipped by the package or written earlier by the script, and
  // is examined there. Renames from another directory (/var/tmp ->
  // /etc/init.d) or between unrelated names are not inert.
  bool own_suffix_rename(std::string_view a, std::string_view b) const {
    const std::size_t sa = a.rfind('/');
    const std::size_t sb = b.rfind('/');
    if (sa == std::string_view::npos || sa != sb || !a.starts_with("/") ||
        a.substr(0, sa) != b.substr(0, sb)) {
      return false;
    }
    std::string_view stem = a.substr(sa + 1);
    std::string_view longer = b.substr(sb + 1);
    if (stem.size() > longer.size()) {
      std::swap(stem, longer);
    }
    if (stem.empty() || longer.size() < stem.size() + 2 || !longer.starts_with(stem) ||
        longer[stem.size()] != '.') {
      return false;
    }
    const std::string_view ext = longer.substr(stem.size() + 1);
    const bool one_suffix = std::all_of(ext.begin(), ext.end(), [](char c) {
      return std::isalnum(static_cast<unsigned char>(c)) != 0;
    });
    return one_suffix && path_names_package(stem);
  }

  // "foo", "foo.service", "foo@x.service" name the package "foo".
  bool names_package(std::string_view text) const {
    if (!options_.package_name.has_value() || options_.package_name->empty()) {
      return false;
    }
    const std::string& p = *options_.package_name;
    return text == p || (text.size() > p.size() && text.starts_with(p) &&
                         (text[p.size()] == '.' || text[p.size()] == '@' || text[p.size()] == '-'));
  }

  bool command_names_package(const Command& c) const {
    return std::any_of(c.args.begin(), c.args.end(),
                       [&](const Word& w) { return names_package(w.text); });
  }

  bool path_names_package(std::string_view path) const {
    while (!path.empty()) {
      const std::size_t slash = path.find('/');
      if (names_package(path.substr(0, slash))) {
        return true;
      }
      if (slash == std::string_view::npos) {
        break;
      }
      path.remove_prefix(slash + 1);
    }
    return false;
  }

  static bool prefix_match(std::string_view path, std::string_view prefix) noexcept {
    if (prefix.ends_with("/") && path == prefix.substr(0, prefix.size() - 1)) {
      return true;
    }
    return path.starts_with(prefix);
  }

  bool command_matches(const CompiledRulePack::Rule& r, const Command& c) {
    const rules::ScriptRule& rule = r.rule;
    if (std::find(rule.commands.begin(), rule.commands.end(), c.base) == rule.commands.end()) {
      return false;
    }
    const auto any_arg = [&](auto&& pred) {
      return std::any_of(c.args.begin(), c.args.end(), pred);
    };
    if (!rule.args_any.empty() && !any_arg([&](const Word& w) {
          return std::find(rule.args_any.begin(), rule.args_any.end(), w.text) !=
                 rule.args_any.end();
        })) {
      return false;
    }
    if (!rule.args_prefix.empty() && !any_arg([&](const Word& w) {
          return std::any_of(rule.args_prefix.begin(), rule.args_prefix.end(),
                             [&](const std::string& p) { return w.text.starts_with(p); });
        })) {
      return false;
    }
    if (!rule.args_contains.empty() && !any_arg([&](const Word& w) {
          return std::any_of(
              rule.args_contains.begin(), rule.args_contains.end(),
              [&](const std::string& p) { return w.text.find(p) != std::string::npos; });
        })) {
      return false;
    }
    if (r.args_regex.has_value() &&
        !any_arg([&](const Word& w) { return search(*r.args_regex, w.text); })) {
      return false;
    }
    if (r.line_regex.has_value()) {
      std::string line = c.base;
      for (const Word& w : c.args) {
        line.push_back(' ');
        line += w.text;
      }
      if (!search(*r.line_regex, line)) {
        return false;
      }
    }
    if (!rule.piped_to.empty()) {
      const auto later = shell::fed_commands(m_, c);
      const bool piped = std::any_of(later.begin(), later.end(), [&](std::uint32_t j) {
        return std::find(rule.piped_to.begin(), rule.piped_to.end(), m_.commands[j].base) !=
               rule.piped_to.end();
      });
      if (!piped) {
        return false;
      }
    }
    return !failure_.has_value();
  }

  bool file_matches(const CompiledRulePack::Rule& r, const FileOp& f) {
    const rules::ScriptRule& rule = r.rule;
    if (inert_operation(f)) {
      return false;
    }
    if ((rule.operations & static_cast<std::uint8_t>(f.kind)) == 0) {
      return false;
    }
    if (f.staged && !rule.include_staged) {
      return false;
    }
    const bool path_ok =
        std::find(rule.path_exact.begin(), rule.path_exact.end(), f.path) !=
            rule.path_exact.end() ||
        std::any_of(rule.path_prefix.begin(), rule.path_prefix.end(),
                    [&](const std::string& p) { return prefix_match(f.path, p); }) ||
        (r.path_regex.has_value() && search(*r.path_regex, f.path));
    if (!path_ok) {
      return false;
    }
    if (r.content_regex.has_value()) {
      return f.content.has_value() && search(*r.content_regex, *f.content);
    }
    return !failure_.has_value();
  }

  // The subject is the literal; a literal assigned to a variable is also
  // matched as NAME=literal, so `export LD_PRELOAD=/x.so` matches the same
  // rules as a line written to /etc/environment.
  bool string_matches(const CompiledRulePack::Rule& r, const shell::Literal& l) {
    const rules::ScriptRule& rule = r.rule;
    const auto matches = [&](const std::string& subject) {
      if (std::any_of(rule.contains.begin(), rule.contains.end(),
                      [&](const std::string& s) { return subject.find(s) != std::string::npos; })) {
        return true;
      }
      return r.regex.has_value() && search(*r.regex, subject);
    };
    if (matches(l.text)) {
      return true;
    }
    return !l.variable.empty() && !failure_.has_value() && matches(l.variable + "=" + l.text);
  }

  bool selected(std::string_view rule) const {
    return !options_.only_rules.has_value() ||
           std::find(options_.only_rules->begin(), options_.only_rules->end(), rule) !=
               options_.only_rules->end();
  }

  void check_declarative() {
    const auto scope = static_cast<std::uint8_t>(shell::scope_of(in_.kind));
    for (const CompiledRulePack::Rule& r : rules_.rules()) {
      const rules::ScriptRule& rule = r.rule;
      if ((rule.scopes & scope) == 0 || !selected(rule.id)) {
        continue;
      }
      const auto context_ok = [&](rules::ScriptContext ctx) {
        return (rule.contexts & static_cast<std::uint16_t>(ctx)) != 0;
      };
      switch (rule.on) {
        case rules::MatchOn::Command:
          for (const Command& c : m_.commands) {
            if (context_ok(c.context) && command_matches(r, c) &&
                !(rule.skip_own_package && command_names_package(c))) {
              out_.add(rule.id, rule.severity, rule.confidence, rule.score_weight, where(c),
                       describe(c), rule.rationale, rule.remediation);
            }
          }
          break;
        case rules::MatchOn::FileOperation:
          for (const FileOp& f : m_.file_ops) {
            if (context_ok(f.context) && file_matches(r, f) &&
                !(rule.skip_own_package && path_names_package(f.path))) {
              out_.add(rule.id, rule.severity, rule.confidence, rule.score_weight, where(f),
                       describe(f), rule.rationale, rule.remediation);
            }
          }
          break;
        case rules::MatchOn::String:
          for (const shell::Literal& l : m_.literals) {
            if (context_ok(l.context) && string_matches(r, l)) {
              out_.add(rule.id, rule.severity, rule.confidence, rule.score_weight,
                       index_.locate(offset_of(l.origin, l.offset)),
                       "\"" + clip(l.text, 200) + "\"" + origin_note(l.origin), rule.rationale,
                       rule.remediation);
            }
          }
          break;
      }
      if (failure_.has_value()) {
        failure_ = "rule " + rule.id + ": " + *failure_;
        return;
      }
    }
  }

  const ScriptInput& in_;
  const ScriptModel& m_;
  const LineIndex& index_;
  const CompiledRulePack& rules_;
  const ScriptAnalysisOptions& options_;
  bash::BashParser& parser_;
  Collector& out_;
  std::set<std::uint32_t> decode_reported_;
  std::vector<bool> in_file_block_;  // of each command
  bool runs_foreign_code_{false};  // a CRITICAL download or decoder was reported
  std::optional<std::string> failure_;
};

void scan_unicode(const ScriptInput& input, const LineIndex& index, Collector& out) {
  std::size_t total = 0;
  const auto hits =
      find_invisible_characters(input.source, kMaxScriptFindingsPerRulePerScript, total);
  for (const InvisibleChar& h : hits) {
    const SourceLocation at = index.locate(h.offset);
    std::string evidence = codepoint_label(h.codepoint) + " " +
                           std::string(unicode_name(h.codepoint)) + " at line " +
                           std::to_string(at.line) + ", column " + std::to_string(at.column) +
                           ": " + printable_excerpt(index.line_at(h.offset), 200);
    out.add(kUniRule.id, Severity::Critical, Confidence::High, 1.0, at, std::move(evidence),
            kUniRule.rationale, kUniRule.remediation);
  }
}

std::string describe_problem(const bash::ParseProblem& p, const LineIndex& index) {
  const SourceLocation at = index.locate(p.offset);
  return "shell syntax could not be analysed reliably (" + std::string(bash::to_string(p.kind)) +
         " at line " + std::to_string(at.line) + ", column " + std::to_string(at.column) +
         "): " + p.detail;
}

std::string clip_detail(std::string s) {
  if (s.size() > kMaxCoverageDetailBytes) {
    s.resize(kMaxCoverageDetailBytes - 3);
    s += "...";
  }
  return s;
}

}  // namespace

// --- CompiledRulePack ------------------------------------------------------------------

Result<CompiledRulePack> CompiledRulePack::compile(const rules::RulePack& pack) {
  if (auto r = rules::validate_rule_pack(pack); !r) {
    return fail(std::move(r).error());
  }
  CompiledRulePack out;
  out.rules_.reserve(pack.rules.size());
  for (const rules::ScriptRule& rule : pack.rules) {
    Rule r;
    r.rule = rule;
    for (const auto& [pattern, slot] :
         {std::pair{&rule.args_regex, &r.args_regex}, std::pair{&rule.line_regex, &r.line_regex},
          std::pair{&rule.path_regex, &r.path_regex},
          std::pair{&rule.content_regex, &r.content_regex}, std::pair{&rule.regex, &r.regex}}) {
      if (pattern->empty()) {
        continue;
      }
      auto compiled = rules::BoundedRegex::compile(*pattern);
      if (!compiled) {
        return fail(ErrorCode::PolicyInvalidValue,
                    "rule '" + rule.id + "': " + compiled.error().message);
      }
      slot->emplace(std::move(*compiled));
    }
    out.rules_.push_back(std::move(r));
  }
  return out;
}

// --- Entry points ------------------------------------------------------------------------

std::optional<std::string> inline_interpreter_code(const Command& command) {
  if (const Word* w = interpreter_code(command); w != nullptr) {
    return w->text;
  }
  if (interpreter_reads_stdin(command)) {
    return command.stdin_text;
  }
  return std::nullopt;
}

std::optional<shell::ScriptKind> script_kind_of(const ingestion::ManifestEntry& e) {
  if (e.type != ingestion::EntryType::Regular || !e.has_blob || !e.sha256.has_value()) {
    return std::nullopt;
  }
  switch (e.stream) {
    case ingestion::EntryStream::DebControl:
      return ScriptKind::DebianMaintainer;
    case ingestion::EntryStream::ArchPackage:
      return ScriptKind::ArchInstall;
    case ingestion::EntryStream::BuildDirectory:
      return ingestion::normalize_member_path(e.path).path == "PKGBUILD" ? ScriptKind::ArchPkgbuild
                                                                         : ScriptKind::ArchInstall;
    case ingestion::EntryStream::DebData:
      return std::nullopt;
  }
  return std::nullopt;
}

std::set<std::string> shipped_paths(const ingestion::PackageManifest& manifest) {
  std::set<std::string> out;
  for (const ingestion::ManifestEntry& e : manifest.entries) {
    if (e.stream != ingestion::EntryStream::DebData &&
        e.stream != ingestion::EntryStream::ArchPackage) {
      continue;
    }
    const ingestion::NormalizedPath np = ingestion::normalize_member_path(e.path);
    if (!np.escapes && !np.path.empty()) {
      out.insert("/" + np.path);
    }
  }
  return out;
}

ScriptResult analyze_script_text(const ScriptInput& input, const CompiledRulePack& rules,
                                 const ScriptAnalysisOptions& options, bash::BashParser* parser) {
  ScriptResult result;
  Collector out(input);
  const LineIndex index(input.source);
  scan_unicode(input, index, out);
  if (parser == nullptr) {
    result.detail = "the Bash grammar is unavailable in this build";
    result.findings = out.take();
    return result;
  }
  auto parsed = parser->parse(input.source, options.parse_limits);
  if (!parsed) {
    result.detail = clip_detail(describe_problem(parsed.error(), index));
    result.limit_exceeded = parsed.error().kind != bash::ParseFailure::SyntaxError &&
                            parsed.error().kind != bash::ParseFailure::Inconsistent;
    result.findings = out.take();
    return result;
  }
  auto model = shell::build_complete_model(*parsed, input.kind, *parser, options.model_limits);
  if (!model) {
    result.detail = clip_detail(model.error().message);
    result.limit_exceeded = true;
    result.findings = out.take();
    return result;
  }
  const std::vector<shell::Alternative> further = shell::further_models(*model);
  for (std::size_t done = 0;; ++done) {
    Checker checker(input, *model, index, rules, options, *parser, out);
    checker.run();
    if (checker.failure().has_value()) {
      result.detail = clip_detail(*checker.failure());
      break;
    }
    if (options.keep_model) {
      result.models.push_back(std::move(*model));
    }
    if (done == further.size()) {
      result.status = CoverageStatus::Analyzed;
      result.findings = out.take();
      return result;
    }
    // Once more with the other values the variables can have (1.0.4).
    out.begin_alternative();
    model = shell::build_complete_model(*parsed, input.kind, *parser, options.model_limits,
                                        further[done]);
    if (!model) {
      result.detail = clip_detail(model.error().message);
      break;
    }
  }
  result.findings = out.take();
  result.limit_exceeded = true;
  result.models.clear();
  return result;
}

Result<ScriptAnalysis> analyze_scripts(const ingestion::PackageManifest& manifest,
                                       BlobSource& blobs, const CompiledRulePack& rules,
                                       const ScriptAnalysisOptions& options) {
  ScriptAnalysis out;
  auto parser = bash::BashParser::create();
  const std::optional<std::string> grammar_problem =
      parser ? std::nullopt : std::optional<std::string>(parser.error().message);

  std::map<std::string, std::size_t> per_rule;
  std::map<std::string, std::size_t> omitted;
  std::map<std::string, std::size_t> last_index;
  const auto accept = [&](std::vector<Finding>&& findings) {
    for (Finding& f : findings) {
      std::size_t& n = per_rule[f.rule_id];
      if (n >= kMaxFindingsPerRule || out.findings.size() >= kMaxScriptFindings) {
        ++omitted[f.rule_id];
        continue;
      }
      ++n;
      last_index[f.rule_id] = out.findings.size();
      out.findings.push_back(std::move(f));
    }
  };

  for (const std::uint32_t index : manifest.script_entries) {
    const ingestion::ManifestEntry& e = manifest.entries[index];
    ScriptCoverage coverage;
    coverage.entry_index = index;
    const auto kind = script_kind_of(e);
    if (!kind.has_value()) {
      coverage.detail = "install-time script is a " + std::string(ingestion::to_string(e.type)) +
                        ", not a regular file; it cannot be analysed";
      out.coverage.push_back(std::move(coverage));
      continue;
    }
    if (e.size > options.parse_limits.max_bytes) {
      coverage.detail = "script of " + std::to_string(e.size) +
                        " bytes exceeds the analyzer limit of " +
                        std::to_string(options.parse_limits.max_bytes) + " bytes";
      out.coverage.push_back(std::move(coverage));
      continue;
    }
    auto size = blobs.size(index);
    if (!size) {
      return fail(std::move(size).error());
    }
    if (*size != e.size) {
      return fail(ErrorCode::InternalProtocol,
                  "workspace does not match the package manifest: script blob size differs");
    }
    auto content = blobs.read(index, 0, static_cast<std::size_t>(e.size));
    if (!content) {
      return fail(std::move(content).error());
    }
    if (content->size() != e.size) {
      return fail(ErrorCode::InternalProtocol,
                  "workspace does not match the package manifest: short script blob");
    }
    auto digest = sha256_buffer(std::string_view(*content));
    if (!digest) {
      return fail(std::move(digest).error());
    }
    if (*digest != *e.sha256) {
      return fail(ErrorCode::InternalProtocol,
                  "workspace does not match the package manifest: script digest differs");
    }
    ScriptInput input;
    input.source = *content;
    input.kind = *kind;
    input.artifact_path = ingestion::display_path(e).substr(0, kMaxArtifactPathLength);
    input.digest = *e.sha256;

    std::optional<std::string> unsupported;
    if (e.content == ingestion::ContentKind::Elf) {
      unsupported = "the install-time script is an ELF executable, not a shell script";
    } else if (*kind == ScriptKind::DebianMaintainer && is_perl_script(*content)) {
      // Phase 4B: Perl maintainer scripts (debconf config scripts and friends).
      ScriptResult r =
          analyze_perl_text(input, rules, options, parser ? &*parser : nullptr);
      accept(std::move(r.findings));
      coverage.status = r.status;
      coverage.detail = std::move(r.detail);
      coverage.analyzer = ScriptAnalyzer::Perl;
      out.coverage.push_back(std::move(coverage));
      continue;
    } else if (*kind == ScriptKind::DebianMaintainer) {
      const Interpreter interp = detect_interpreter(*content);
      if (interp.kind == InterpreterKind::Other) {
        unsupported = "interpreter '" + printable_excerpt(interp.name, 64) +
                      "' is not supported by the shell analyzer";
      }
    }
    if (!unsupported.has_value() && grammar_problem.has_value()) {
      unsupported = *grammar_problem;
    }
    if (unsupported.has_value()) {
      // Still report invisible Unicode: the raw scan needs no parser.
      Collector raw(input);
      const LineIndex li(input.source);
      scan_unicode(input, li, raw);
      accept(raw.take());
      coverage.detail = clip_detail(*unsupported);
      out.coverage.push_back(std::move(coverage));
      continue;
    }
    ScriptResult r = analyze_script_text(input, rules, options, &*parser);
    accept(std::move(r.findings));
    coverage.status = r.status;
    coverage.detail = std::move(r.detail);
    out.coverage.push_back(std::move(coverage));
  }
  for (const auto& [rule, count] : omitted) {
    if (const auto it = last_index.find(rule); it != last_index.end()) {
      Collector::append_omitted(out.findings[it->second], count);
    }
  }
  return out;
}

}  // namespace packguard::analyzers
