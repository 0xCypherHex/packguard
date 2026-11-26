// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Fuzzes the whole script path that runs inside Worker B: the tree-sitter
// parse with the verify-and-repair pass, the normalised script model
// (static deobfuscation, nested code) and every detector, for all three
// script kinds. The first input byte selects the kind.
//
// Invariants checked on every input:
//   * parsing and analysis never crash, hang or exceed their limits silently;
//   * a parsed script maps every node back inside the original source;
//   * an analysed script yields well-formed findings, at most
//     kMaxScriptFindingsPerRulePerScript per rule, bound to the input
//     digest; a failed analysis carries a reason.

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <packguard/analyzers/ast_analyzer.hpp>
#include <packguard/analyzers/bash_ast.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/core/sha256.hpp>
#include <packguard/rules/toml_rule_loader.hpp>

namespace {

using namespace packguard;
using namespace packguard::analyzers;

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

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size == 0) {
    return 0;
  }
  const auto kind = static_cast<shell::ScriptKind>(data[0] % 3);
  const std::string source(reinterpret_cast<const char*>(data) + 1, size - 1);  // NOLINT

  // Small budgets keep each run fast; every limit must fail cleanly.
  ScriptAnalysisOptions options;
  options.package_name = "fuzz";
  options.shipped_paths = {"/lib/systemd/system/fuzz.service"};
  options.parse_limits.timeout = std::chrono::milliseconds(2'000);
  options.parse_limits.max_nodes = 200'000;
  options.model_limits.max_commands = 20'000;

  // 1. Parser contract: every node of the tree lies inside the source.
  if (auto parsed = parser().parse(source, options.parse_limits); parsed) {
    if (parsed->source() != source) {
      __builtin_trap();
    }
    const auto start = parsed->start(parsed->root());
    const auto end = parsed->end(parsed->root());
    if (start > end || end > source.size()) {
      __builtin_trap();
    }
  } else if (parsed.error().detail.empty()) {
    __builtin_trap();
  }

  // 2. The full analysis as Worker B runs it.
  ScriptInput input;
  input.source = source;
  input.kind = kind;
  input.artifact_path = "control/postinst";
  auto digest = sha256_buffer(std::string_view(source));
  if (!digest) {
    __builtin_trap();
  }
  input.digest = *digest;
  const ScriptResult result = analyze_script_text(input, default_rules(), options, &parser());
  if (result.status != CoverageStatus::Analyzed && result.detail.empty()) {
    __builtin_trap();
  }
  if (result.detail.size() > kMaxCoverageDetailBytes) {
    __builtin_trap();
  }
  std::map<std::string, std::size_t> per_rule;
  for (const Finding& f : result.findings) {
    if (++per_rule[f.rule_id] > kMaxScriptFindingsPerRulePerScript) {
      __builtin_trap();
    }
    if (f.category != Category::Script || f.artifact_sha256 != input.digest ||
        !validate_finding(f).has_value() || !f.location.has_value() || f.location->line == 0 ||
        f.location->column == 0) {
      __builtin_trap();
    }
  }
  return 0;
}
