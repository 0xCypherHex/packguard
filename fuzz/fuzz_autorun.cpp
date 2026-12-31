// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Fuzzes the analysis of the files the system runs by itself, as Worker B
// performs it (1.0.4): the readers of every configuration format, the shell
// text they produce, and the scan of a small package that contains the file,
// scripts it can call, an environment file, links, and two install scripts that
// can run, write, copy and unpack such files, also each other's.
//
// The first two bytes select the location (and with it the format) and small
// limits. The rest is the content of the package's files, separated by 0x1e.
//
// Invariants checked on every input:
//   * nothing crashes, hangs or exceeds its limits silently;
//   * every extracted line maps to a line of the file, and the extracted text
//     stays within kMaxExtractedBytes;
//   * formats that do not run their commands through a shell yield one simple
//     command each: no byte of the file can end the quoting, so operators,
//     expansions and redirections of the file stay arguments;
//   * the supervisor accepts the findings: they are well formed, bound to the
//     member they name, and within the budget of the filesystem analyzer.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <packguard/analyzers/autorun.hpp>
#include <packguard/analyzers/container_analyzer.hpp>
#include <packguard/analyzers/fs_analyzer.hpp>
#include <packguard/analyzers/text_scan.hpp>
#include <packguard/core/sha256.hpp>
#include <packguard/ingestion/magic_bytes.hpp>
#include <packguard/rules/toml_rule_loader.hpp>
#include <packguard/sandbox/backend.hpp>

namespace {

using namespace packguard;
using namespace packguard::analyzers;
using autorun::Format;
using ingestion::EntryType;

const CompiledRulePack& default_rules() {
  static const std::unique_ptr<CompiledRulePack> compiled = [] {
    auto pack = packguard::rules::load_default_rule_pack();
    if (!pack) {
      __builtin_trap();
    }
    auto c = CompiledRulePack::compile(*pack);
    if (!c) {
      __builtin_trap();
    }
    return std::make_unique<CompiledRulePack>(std::move(*c));
  }();
  return *compiled;
}

bash::BashParser& parser() {
  static std::optional<bash::BashParser> p = [] {
    auto created = bash::BashParser::create();
    if (!created) {
      __builtin_trap();
    }
    return std::optional<bash::BashParser>(std::move(*created));
  }();
  return *p;
}

Sha256Digest digest_of(std::string_view text) {
  auto digest = sha256_buffer(text);
  if (!digest) {
    __builtin_trap();
  }
  return *digest;
}

std::string sample_path(const autorun::PathRule& rule) {
  std::string path(rule.path);
  if (rule.depth == autorun::Depth::File) {
    return path;
  }
  const std::string ending(rule.endings.substr(0, rule.endings.find(' ')));
  if (ending.starts_with('/')) {
    return path + (rule.depth == autorun::Depth::Tree ? "/t" : "") + ending;
  }
  return path + "/t" + ending;
}

bool without_shell(Format format) {
  return format == Format::SystemdUnit || format == Format::DbusService ||
         format == Format::DesktopEntry || format == Format::UdevRules ||
         format == Format::AlpmHook;
}

void check_extraction(Format format, const std::string& content, const std::string& environment) {
  const auto env = [&](std::string_view path) -> std::optional<std::string> {
    return path == "/etc/default/t" ? std::optional(environment) : std::nullopt;
  };
  const autorun::Extraction found = autorun::extract_commands(format, content, env);
  if (!autorun::is_command_list(format) && !found.commands.empty()) {
    __builtin_trap();
  }
  const auto file_lines =
      static_cast<std::uint32_t>(1 + std::count(content.begin(), content.end(), '\n'));
  std::size_t total = 0;
  std::size_t parsed_commands = 0;
  for (const autorun::CommandText& c : found.commands) {
    total += c.text.size();
    if (c.lines.size() !=
        1 + static_cast<std::size_t>(std::count(c.text.begin(), c.text.end(), '\n'))) {
      __builtin_trap();
    }
    for (const std::uint32_t line : c.lines) {
      if (line == 0 || line > file_lines) {
        __builtin_trap();
      }
    }
    // The parser refuses NUL bytes; scan() reports them.
    if (!without_shell(format) || c.text.find('\0') != std::string::npos ||
        ++parsed_commands > 16 || c.text.size() > 16'384) {
      continue;
    }
    auto parsed = parser().parse(c.text, {});
    if (!parsed) {
      __builtin_trap();
    }
    auto model = shell::build_model(*parsed, shell::ScriptKind::DebianMaintainer, parser(), {});
    if (!model) {
      __builtin_trap();
    }
    const auto direct =
        std::count_if(model->commands.begin(), model->commands.end(),
                      [](const shell::Command& x) { return x.origin == shell::kNone; });
    if (direct != 1 || !model->commands[0].redirects.empty() ||
        model->commands[0].in_substitution) {
      __builtin_trap();
    }
  }
  if (total > autorun::kMaxExtractedBytes) {
    __builtin_trap();
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 2) {
    return 0;
  }
  const auto rules = autorun::path_rules();
  const autorun::PathRule& rule = rules[data[0] % rules.size()];
  const std::uint8_t selector = data[1];
  std::vector<std::string> parts(1);
  for (std::size_t i = 2; i < size; ++i) {
    if (data[i] == 0x1e && parts.size() < 8) {
      parts.emplace_back();
    } else {
      parts.back().push_back(static_cast<char>(data[i]));
    }
  }
  parts.resize(8);

  // 1. The reader of the format.
  check_extraction(rule.format, parts[0], parts[1]);

  // 2. The text checks accept anything.
  static_cast<void>(remote_code(parts[0]));
  static_cast<void>(download_mention(parts[0]));

  // 3. The package, as Worker B analyses it.
  ingestion::PackageManifest m;
  m.format = ingestion::PackageFormat::Deb;
  m.compression = ingestion::Compression::Xz;
  m.artifact_name = "t_1_amd64.deb";
  m.artifact_sha256 = digest_of("artifact");
  m.metadata.name = "t";
  std::map<std::uint32_t, std::string> blobs;
  const auto file = [&](std::string path, std::string content, std::uint32_t mode,
                        ingestion::EntryStream stream = ingestion::EntryStream::DebData) {
    ingestion::ManifestEntry e;
    e.stream = stream;
    e.type = EntryType::Regular;
    e.path = std::move(path);
    e.mode = mode;
    e.size = content.size();
    e.content = ingestion::classify_content(
        std::as_bytes(std::span<const char>(content.data(), content.size())), content.size());
    e.sha256 = digest_of(content);
    e.has_blob = true;
    blobs[static_cast<std::uint32_t>(m.entries.size())] = std::move(content);
    m.entries.push_back(std::move(e));
  };
  const auto link = [&](std::string path, std::string target, EntryType type) {
    ingestion::ManifestEntry e;
    e.stream = ingestion::EntryStream::DebData;
    e.type = type;
    e.path = std::move(path);
    e.mode = 0777;
    e.link_target = std::move(target);
    m.entries.push_back(std::move(e));
  };
  file("./" + sample_path(rule), parts[0], (selector & 1U) != 0 ? 0755U : 0644U);
  file("./etc/default/t", parts[1], 0644);
  file("./usr/lib/t/a", parts[2], 0755);
  file("./usr/bin/t-b", parts[3], 0755);
  file("./usr/share/t/hooks/c.sh", parts[4], 0644);
  link("./usr/lib/t/link", "../../share/t/hooks", EntryType::Symlink);
  link("./usr/lib/t/loop", "loop", EntryType::Symlink);
  // A link whose target is part of the input.
  if (parts[5].size() < 256 && parts[5].find('\0') == std::string::npos && !parts[5].empty()) {
    link("./usr/lib/t/any", parts[5],
         (selector & 2U) != 0 ? EntryType::Hardlink : EntryType::Symlink);
    link("./etc/cron.daily/any", parts[5], EntryType::Symlink);
  }
  for (const auto& [name, script] : {std::pair("./postinst", 6U), std::pair("./preinst", 7U)}) {
    if (!parts[script].empty()) {
      m.script_entries.push_back(static_cast<std::uint32_t>(m.entries.size()));
      file(name, parts[script], 0755, ingestion::EntryStream::DebControl);
    }
  }

  FsAnalysisOptions options;
  options.rules = (selector & 4U) != 0 ? nullptr : &default_rules();
  options.parse_limits.timeout = std::chrono::milliseconds(2'000);
  options.parse_limits.max_nodes = 200'000;
  options.model_limits.max_commands = 20'000;
  if ((selector & 8U) != 0) {
    options.parse_limits.max_nodes = 256;
    options.model_limits.max_commands = 16;
    options.model_limits.max_nested_bytes = 512;
    options.perl_limits.max_tokens = 256;
  }
  MemoryBlobSource source(blobs);
  auto result = analyze_filesystem(m, source, options);
  if (!result) {
    __builtin_trap();  // the blobs match the manifest
  }
  if (!sandbox::validate_worker_findings(result->findings, m, m.artifact_sha256).has_value()) {
    __builtin_trap();
  }
  return 0;
}
