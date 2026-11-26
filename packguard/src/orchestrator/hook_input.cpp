// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <string>

#include <packguard/core/artifact.hpp>
#include <packguard/orchestrator/hook_input.hpp>
#include <packguard/rules/policy.hpp>

namespace packguard::orchestrator {

namespace {

constexpr std::size_t kMaxPathLength = 4096;
constexpr std::string_view kConfigure = "**CONFIGURE**";
constexpr std::string_view kRemove = "**REMOVE**";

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
  if (raw.front() != '/') {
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

Result<std::vector<HookTarget>> parse_apt(const std::vector<std::string_view>& lines) {
  std::vector<HookTarget> targets;
  std::size_t first_package_line = 0;
  bool versioned = false;

  if (!lines.empty() && lines.front().starts_with("VERSION ")) {
    const std::string_view version = lines.front().substr(8);
    if (version != "2" && version != "3") {
      return bad_line(1, "unsupported APT hook protocol version '" +
                             std::string(version.substr(0, 16)) + "' (supported: 1, 2, 3)");
    }
    versioned = true;
    // Configuration dump follows until the first empty line.
    std::size_t i = 1;
    while (i < lines.size() && !lines[i].empty()) {
      ++i;
    }
    if (i == lines.size()) {
      return bad_line(lines.size(), "APT hook configuration section is not terminated");
    }
    first_package_line = i + 1;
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
    const std::string_view target = versioned ? last_field(line) : line;
    if (target == kConfigure || target == kRemove) {
      continue;
    }
    if (target.empty()) {
      return bad_line(line_no, "empty package field");
    }
    auto parsed = package_file_target(target, ArtifactKind::DebPackage, line_no);
    if (!parsed) {
      return fail(std::move(parsed).error());
    }
    targets.push_back(std::move(*parsed));
    if (targets.size() > kMaxHookTargets) {
      return fail(ErrorCode::CliInvalidArgument, "too many hook targets");
    }
  }
  return targets;
}

Result<std::vector<HookTarget>> parse_pacman(const std::vector<std::string_view>& lines) {
  std::vector<HookTarget> targets;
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
      targets.push_back(std::move(*parsed));
    } else {
      if (!rules::is_valid_package_name(line)) {
        return bad_line(line_no, "not a valid pacman package name");
      }
      targets.push_back(HookTarget{std::string(line), std::nullopt, std::nullopt});
    }
    if (targets.size() > kMaxHookTargets) {
      return fail(ErrorCode::CliInvalidArgument, "too many hook targets");
    }
  }
  return targets;
}

}  // namespace

Result<std::vector<HookTarget>> parse_hook_input(std::string_view input, HookFlavor flavor) {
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

bool should_scan_target(const HookTarget& target, bool only_third_party) noexcept {
  if (!only_third_party) {
    return true;
  }
  return !target.first_party.value_or(false);
}

}  // namespace packguard::orchestrator
