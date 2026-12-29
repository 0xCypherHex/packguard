// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <cctype>
#include <string>

#include <packguard/core/artifact.hpp>
#include <packguard/orchestrator/hook_input.hpp>
#include <packguard/rules/policy.hpp>

namespace packguard::orchestrator {

namespace {

constexpr std::size_t kMaxPathLength = 4096;
constexpr std::string_view kConfigure = "**CONFIGURE**";
constexpr std::string_view kRemove = "**REMOVE**";
constexpr std::string_view kAptError = "**ERROR**";
// The full tag APT's Configuration::Dump() writes for the anonymous entries
// of the DPkg::Pre-Install-Pkgs list, lower-cased (APT keys are
// case-insensitive).
constexpr std::string_view kAptPreInstallListKey = "dpkg::pre-install-pkgs::";
constexpr std::size_t kMaxReportedCommands = 8;
constexpr std::size_t kMaxReportedCommandBytes = 256;

std::vector<std::string_view> split_lines(std::string_view input) {
  std::vector<std::string_view> lines;
  while (!input.empty()) {
    const auto nl = input.find('\n');
    if (nl == std::string_view::npos) {
      lines.push_back(input);
      break;
    }
    lines.push_back(input.substr(0, nl));
    input.remove_prefix(nl + 1);
  }
  return lines;
}

bool has_control_characters(std::string_view s) noexcept {
  for (const char c : s) {
    const auto u = static_cast<unsigned char>(c);
    if (u < 0x20U || u == 0x7FU) {
      return true;
    }
  }
  return false;
}

Unexpected<Error> bad_line(std::size_t line_no, std::string_view why) {
  return fail(ErrorCode::CliInvalidArgument,
              "hook input line " + std::to_string(line_no) + ": " + std::string(why));
}

Result<HookTarget> package_file_target(std::string_view raw, ArtifactKind expected,
                                       std::size_t line_no) {
  if (raw.size() > kMaxPathLength) {
    return bad_line(line_no, "path exceeds 4096 bytes");
  }
  if (raw.empty() || raw.front() != '/') {
    return bad_line(line_no, "package path must be absolute");
  }
  const std::filesystem::path path{std::string(raw)};
  const auto kind = classify_package_filename(path.filename().string());
  if (!kind.has_value() || *kind != expected) {
    return bad_line(line_no, expected == ArtifactKind::DebPackage
                                 ? "expected a path to a .deb file"
                                 : "expected a path to a .pkg.tar* file");
  }
  return HookTarget{std::string(raw), path, std::nullopt};
}

std::string_view last_field(std::string_view line) noexcept {
  while (!line.empty() && line.back() == ' ') {
    line.remove_suffix(1);
  }
  const auto sp = line.rfind(' ');
  return sp == std::string_view::npos ? line : line.substr(sp + 1);
}

// Splits off the first `count` single-space-separated fields; the remainder
// (which may itself contain spaces: a path) is returned in `rest`.
bool take_fields(std::string_view line, std::size_t count, std::vector<std::string_view>& out,
                 std::string_view& rest) {
  out.clear();
  for (std::size_t i = 0; i < count; ++i) {
    const auto sp = line.find(' ');
    if (sp == std::string_view::npos || sp == 0) {
      return false;
    }
    out.push_back(line.substr(0, sp));
    line.remove_prefix(sp + 1);
  }
  rest = line;
  return !rest.empty();
}

bool is_multiarch(std::string_view s) noexcept {
  return s == "none" || s == "same" || s == "foreign" || s == "allowed";
}

std::optional<std::string> optional_field(std::string_view s) {
  if (s == "-") {
    return std::nullopt;
  }
  return std::string(s);
}

// The structured layout of a v2/v3 line. nullopt when the line does not
// follow it exactly (the caller then applies the last-field rule).
std::optional<std::pair<AptRecord, std::string_view>> parse_record(std::string_view line,
                                                                   unsigned version) {
  std::vector<std::string_view> f;
  std::string_view action;
  if (!take_fields(line, version == 2 ? 4 : 8, f, action)) {
    return std::nullopt;
  }
  AptRecord r;
  // Name, optionally ":arch"-qualified.
  std::string_view name = f[0];
  if (const auto colon = name.find(':'); colon != std::string_view::npos) {
    const std::string_view qual = name.substr(colon + 1);
    if (!is_valid_hook_architecture(qual)) {
      return std::nullopt;
    }
    r.qualifier = std::string(qual);
    name = name.substr(0, colon);
  }
  if (!rules::is_valid_package_name(name)) {
    return std::nullopt;
  }
  r.package = std::string(name);

  const auto version_ok = [](std::string_view v) { return v == "-" || is_valid_hook_version(v); };
  const auto arch_ok = [](std::string_view a) { return a == "-" || is_valid_hook_architecture(a); };
  std::string_view op;
  if (version == 2) {
    if (!version_ok(f[1]) || !version_ok(f[3])) {
      return std::nullopt;
    }
    r.old_version = optional_field(f[1]);
    op = f[2];
    r.new_version = optional_field(f[3]);
  } else {
    if (!version_ok(f[1]) || !arch_ok(f[2]) || !is_multiarch(f[3]) || !version_ok(f[5]) ||
        !arch_ok(f[6]) || !is_multiarch(f[7])) {
      return std::nullopt;
    }
    // "- - none" stands for "no version": the three fields agree.
    if ((f[1] == "-") != (f[2] == "-") || (f[5] == "-") != (f[6] == "-")) {
      return std::nullopt;
    }
    r.old_version = optional_field(f[1]);
    r.old_architecture = optional_field(f[2]);
    if (r.old_version.has_value()) {
      r.old_multiarch = std::string(f[3]);
    }
    op = f[4];
    r.new_version = optional_field(f[5]);
    r.new_architecture = optional_field(f[6]);
    if (r.new_version.has_value()) {
      r.new_multiarch = std::string(f[7]);
    }
  }
  if (op != "<" && op != "=" && op != ">") {
    return std::nullopt;
  }
  r.comparison = op.front();
  if (action == kConfigure) {
    r.action = AptAction::Configure;
  } else if (action == kRemove) {
    r.action = AptAction::Remove;
  } else {
    r.action = AptAction::Install;
    // An install action names the version it installs.
    if (!r.new_version.has_value() && action != kAptError) {
      return std::nullopt;
    }
  }
  return std::pair{std::move(r), action};
}

std::string lower(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

// APT's Configuration::FindDir() for Dir::Cache::Archives, restricted to
// plain absolute results: relative values are joined to their parent's
// value; anything else ("~/", "./", "../", a relative result) is ignored
// and the default applies.
std::optional<std::filesystem::path> archive_dir_from_config(
    const std::optional<std::string>& rootdir, const std::optional<std::string>& dir,
    const std::optional<std::string>& cache, const std::optional<std::string>& archives) {
  const auto suspicious = [](const std::string& v) {
    return v.empty() || v.find("..") != std::string::npos || v.starts_with("~") ||
           v.starts_with("./") || v.find("//") != std::string::npos;
  };
  std::string value = archives.value_or("archives/");
  for (const auto* parent : {&cache, &dir}) {
    if (suspicious(value)) {
      return std::nullopt;
    }
    if (value.front() == '/') {
      break;
    }
    const std::string base =
        parent->has_value() ? **parent : (parent == &cache ? "var/cache/apt/" : "/");
    if (base.empty()) {
      continue;
    }
    value = base + (base.back() == '/' ? "" : "/") + value;
  }
  if (suspicious(value) || value.front() != '/') {
    return std::nullopt;
  }
  if (rootdir.has_value() && !rootdir->empty()) {
    if (suspicious(*rootdir) || rootdir->front() != '/') {
      return std::nullopt;
    }
    value = *rootdir + value;
  }
  if (value.size() > kMaxPathLength) {
    return std::nullopt;
  }
  return std::filesystem::path(value).lexically_normal();
}

Result<HookTransaction> parse_apt(const std::vector<std::string_view>& lines) {
  HookTransaction tx;
  tx.flavor = HookFlavor::Apt;
  tx.apt_protocol = 1;
  std::size_t first_package_line = 0;

  if (!lines.empty() && lines.front().starts_with("VERSION ")) {
    const std::string_view version = lines.front().substr(8);
    if (version != "2" && version != "3") {
      return bad_line(1, "unsupported APT hook protocol version '" +
                             std::string(version.substr(0, 16)) + "' (supported: 1, 2, 3)");
    }
    tx.apt_protocol = version == "2" ? 2U : 3U;
    // Configuration dump until the first empty line.
    std::optional<std::string> rootdir;
    std::optional<std::string> dir;
    std::optional<std::string> cache;
    std::optional<std::string> archives;
    std::size_t i = 1;
    while (i < lines.size() && !lines[i].empty()) {
      const std::string_view line = lines[i];
      if (const auto eq = line.find('='); eq != std::string_view::npos) {
        const std::string key = lower(line.substr(0, eq));
        const auto value = apt_unquote(line.substr(eq + 1));
        if (value.has_value() && !has_control_characters(*value)) {
          if (key == "apt::architecture" && is_valid_hook_architecture(*value)) {
            tx.apt_native_architecture = *value;
          } else if (key == "rootdir") {
            rootdir = *value;
          } else if (key == "dir") {
            dir = *value;
          } else if (key == "dir::cache") {
            cache = *value;
          } else if (key == "dir::cache::archives") {
            archives = *value;
          }
        }
        // 1.0.2: every list entry counts, decodable or not, for the order
        // check (check_apt_hook_order).
        if (key == kAptPreInstallListKey) {
          if (tx.apt_pre_install_commands.size() == kMaxAptPreInstallCommands) {
            return bad_line(i + 1, "more than " + std::to_string(kMaxAptPreInstallCommands) +
                                       " DPkg::Pre-Install-Pkgs commands");
          }
          tx.apt_pre_install_commands.push_back(
              value.has_value() ? std::move(*value) : std::string(line.substr(eq + 1)));
        }
      }
      ++i;
    }
    if (i == lines.size()) {
      return bad_line(lines.size(), "APT hook configuration section is not terminated");
    }
    first_package_line = i + 1;
    if (dir.has_value() || cache.has_value() || archives.has_value() || rootdir.has_value()) {
      tx.apt_archive_dir = archive_dir_from_config(rootdir, dir, cache, archives);
    }
  }

  for (std::size_t i = first_package_line; i < lines.size(); ++i) {
    const std::string_view line = lines[i];
    const std::size_t line_no = i + 1;
    if (line.empty()) {
      continue;
    }
    if (has_control_characters(line)) {
      return bad_line(line_no, "contains control characters");
    }
    std::optional<AptRecord> record;
    std::string_view target = line;
    if (tx.apt_protocol >= 2) {
      if (auto parsed = parse_record(line, tx.apt_protocol); parsed.has_value()) {
        record = std::move(parsed->first);
        target = parsed->second;
      } else {
        target = last_field(line);
        ++tx.unstructured_records;
      }
    }
    if (target == kConfigure) {
      ++tx.configure_actions;
      continue;
    }
    if (target == kRemove) {
      ++tx.remove_actions;
      continue;
    }
    if (target == kAptError) {
      return bad_line(line_no,
                      "APT reported an install action without a package file (**ERROR**); "
                      "the package cannot be verified");
    }
    if (target.empty()) {
      return bad_line(line_no, "empty package field");
    }
    auto parsed = package_file_target(target, ArtifactKind::DebPackage, line_no);
    if (!parsed) {
      return fail(std::move(parsed).error());
    }
    parsed->apt = std::move(record);
    tx.targets.push_back(std::move(*parsed));
    if (tx.targets.size() > kMaxHookTargets) {
      return fail(ErrorCode::CliInvalidArgument, "too many hook targets");
    }
  }
  return tx;
}

Result<HookTransaction> parse_pacman(const std::vector<std::string_view>& lines) {
  HookTransaction tx;
  tx.flavor = HookFlavor::Pacman;
  for (std::size_t i = 0; i < lines.size(); ++i) {
    const std::string_view line = lines[i];
    const std::size_t line_no = i + 1;
    if (line.empty()) {
      continue;
    }
    if (has_control_characters(line)) {
      return bad_line(line_no, "contains control characters");
    }
    if (line.front() == '/') {
      auto parsed = package_file_target(line, ArtifactKind::ArchPackage, line_no);
      if (!parsed) {
        return fail(std::move(parsed).error());
      }
      tx.targets.push_back(std::move(*parsed));
    } else {
      if (!rules::is_valid_package_name(line)) {
        return bad_line(line_no, "not a valid pacman package name");
      }
      HookTarget t{std::string(line), std::nullopt, std::nullopt};
      t.package_name = std::string(line);
      tx.targets.push_back(std::move(t));
    }
    if (tx.targets.size() > kMaxHookTargets) {
      return fail(ErrorCode::CliInvalidArgument, "too many hook targets");
    }
  }
  return tx;
}

}  // namespace

bool is_valid_hook_version(std::string_view version) noexcept {
  if (version.empty() || version.size() > kMaxHookVersionBytes) {
    return false;
  }
  return std::all_of(version.begin(), version.end(), [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
           c == '+' || c == '~' || c == ':' || c == '-';
  });
}

bool is_valid_hook_architecture(std::string_view arch) noexcept {
  if (arch.empty() || arch.size() > kMaxHookArchitectureBytes) {
    return false;
  }
  return std::all_of(arch.begin(), arch.end(), [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
  });
}

std::optional<std::string> apt_unquote(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] != '%') {
      out += text[i];
      continue;
    }
    if (i + 2 >= text.size() || !std::isxdigit(static_cast<unsigned char>(text[i + 1])) ||
        !std::isxdigit(static_cast<unsigned char>(text[i + 2]))) {
      return std::nullopt;
    }
    const auto hex = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
    out += static_cast<char>(hex(text[i + 1]) * 16 + hex(text[i + 2]));
    i += 2;
  }
  return out;
}

Result<HookTransaction> parse_hook_transaction(std::string_view input, HookFlavor flavor) {
  if (input.size() > kMaxHookInputBytes) {
    return fail(ErrorCode::IoTooLarge,
                "hook input exceeds " + std::to_string(kMaxHookInputBytes) + " bytes");
  }
  if (input.find('\0') != std::string_view::npos) {
    return fail(ErrorCode::CliInvalidArgument, "hook input contains NUL bytes");
  }
  const auto lines = split_lines(input);
  switch (flavor) {
    case HookFlavor::Apt:
      return parse_apt(lines);
    case HookFlavor::Pacman:
      return parse_pacman(lines);
  }
  return fail(ErrorCode::InternalInvariant, "unknown hook flavor");
}

Result<std::vector<HookTarget>> parse_hook_input(std::string_view input, HookFlavor flavor) {
  auto tx = parse_hook_transaction(input, flavor);
  if (!tx) {
    return fail(std::move(tx).error());
  }
  return std::move(tx->targets);
}

bool should_scan_target(const HookTarget& target, bool only_third_party) noexcept {
  if (!only_third_party) {
    return true;
  }
  return !target.first_party.value_or(false);
}

bool is_packguard_hook_command(std::string_view command) {
  std::vector<std::string_view> words;
  while (!command.empty()) {
    const auto start = command.find_first_not_of(" \t");
    if (start == std::string_view::npos) {
      break;
    }
    command.remove_prefix(start);
    const auto end = command.find_first_of(" \t");
    words.push_back(command.substr(0, end));
    if (end == std::string_view::npos) {
      break;
    }
    command.remove_prefix(end);
  }
  if (words.empty() || words.front().empty() || words.front().front() != '/') {
    return false;
  }
  const std::string_view program = words.front();
  const auto slash = program.rfind('/');
  if (program.substr(slash + 1) != "packguard") {
    return false;
  }
  return std::find(words.begin() + 1, words.end(), std::string_view("scan-hook")) != words.end();
}

AptHookPosition apt_hook_position(const std::vector<std::string>& commands) {
  AptHookPosition position;
  for (std::size_t i = 0; i < commands.size(); ++i) {
    if (is_packguard_hook_command(commands[i])) {
      position.own_index = i;
      position.preceding.assign(commands.begin(),
                                commands.begin() + static_cast<std::ptrdiff_t>(i));
      break;
    }
  }
  return position;
}

namespace {

// A command as it appears in an error message: control characters replaced,
// clipped.
std::string printable_command(std::string_view command) {
  std::string out;
  for (const char c : command.substr(0, kMaxReportedCommandBytes)) {
    const auto u = static_cast<unsigned char>(c);
    out += (u < 0x20U || u == 0x7FU) ? '?' : c;
  }
  if (command.size() > kMaxReportedCommandBytes) {
    out += "...";
  }
  return out;
}

}  // namespace

Result<void> check_apt_hook_order(const HookTransaction& tx) {
  // Without a package file to install (configure and remove actions only)
  // no command receives package content, and refusing would only stop
  // removals, `apt remove packguard` included.
  if (tx.flavor != HookFlavor::Apt || tx.apt_pre_install_commands.empty() || tx.targets.empty()) {
    return ok();
  }
  const AptHookPosition position = apt_hook_position(tx.apt_pre_install_commands);
  if (!position.own_index.has_value()) {
    return fail(ErrorCode::PolicyInvalidValue,
                "APT's DPkg::Pre-Install-Pkgs list (" +
                    std::to_string(tx.apt_pre_install_commands.size()) +
                    " command(s)) has no command that starts with the absolute path of packguard "
                    "and runs scan-hook, so PackGuard cannot verify that it audits the packages "
                    "before the other commands handle them; check `apt-config dump "
                    "DPkg::Pre-Install-Pkgs`");
  }
  if (position.preceding.empty()) {
    return ok();
  }
  std::string listed;
  for (std::size_t i = 0; i < position.preceding.size() && i < kMaxReportedCommands; ++i) {
    listed += (i == 0 ? "" : "; ") + ("'" + printable_command(position.preceding[i]) + "'");
  }
  if (position.preceding.size() > kMaxReportedCommands) {
    listed += "; and " + std::to_string(position.preceding.size() - kMaxReportedCommands) + " more";
  }
  return fail(ErrorCode::PolicyInvalidValue,
              "APT runs " + std::to_string(position.preceding.size()) +
                  " DPkg::Pre-Install-Pkgs command(s) before PackGuard: " + listed +
                  ". They have already handled this transaction's packages as root without an "
                  "audit (dpkg-preconfigure, for one, executes debconf config scripts), and "
                  "PackGuard refuses the transaction. PackGuard's hook must be read first: "
                  "the Debian package links it as /etc/apt/apt.conf.d/00packguard (before 1.0.2: "
                  "99packguard, which ran last); rename any entry that sorts before it, then "
                  "check `apt-config dump DPkg::Pre-Install-Pkgs`");
}

}  // namespace packguard::orchestrator
