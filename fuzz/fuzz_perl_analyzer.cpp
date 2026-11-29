// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Fuzzes the Perl maintainer script path that runs inside Worker B (Phase
// 4B): the bounded lexer (quotes, here-documents, POD, interpolation and its
// nested code regions), the facts and constant folding, every detector, the
// rendering of commands and file operations as shell and their analysis by
// the Phase 3 shell analyzer.
//
// The first input byte selects small limits (so the limit paths are reached)
// and whether a Bash grammar is available; the rest is the script. A "#!"
// line is prepended unless the input starts with one, so most inputs get past
// the interpreter check.
//
// Invariants checked on every input:
//   * lexing and analysis never crash, hang or exceed their limits silently;
//   * every token lies inside its unit, brackets match symmetrically, quote
//     bodies lie inside the text, nested regions lie inside the unit;
//   * an analysed script yields well-formed Category::Script findings bound to
//     the input digest, at most kMaxScriptFindingsPerRulePerScript per rule,
//     each with a location; an unanalysable script carries a reason that
//     starts with "perl script not verifiable: " and fits the IPC bound.

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/analyzers/ast_analyzer.hpp>
#include <packguard/analyzers/bash_ast.hpp>
#include <packguard/analyzers/perl_analyzer.hpp>
#include <packguard/analyzers/perl_lexer.hpp>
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

void check_unit(const perl::Unit& u) {
  for (std::size_t i = 0; i < u.tokens.size(); ++i) {
    const perl::Token& t = u.tokens[i];
    if (t.offset > t.end || t.end > u.end || t.offset < u.begin) {
      __builtin_trap();
    }
    if (t.match != perl::kNoIndex &&
        (t.match >= u.tokens.size() || u.tokens[t.match].match != i)) {
      __builtin_trap();
    }
    if (t.kind == perl::TokenKind::Quote) {
      if (t.quote >= u.quotes.size()) {
        __builtin_trap();
      }
      const perl::Quote& q = u.quotes[t.quote];
      if (q.body > q.body_end || q.body_end > u.text.size() || q.body2 > q.body2_end ||
          q.body2_end > u.text.size()) {
        __builtin_trap();
      }
      for (const perl::Part& p : q.parts) {
        if (!p.literal && p.interpolation >= q.interpolations.size()) {
          __builtin_trap();
        }
      }
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size == 0) {
    return 0;
  }
  const std::uint8_t selector = data[0];
  std::string source(reinterpret_cast<const char*>(data) + 1, size - 1);  // NOLINT
  if (!source.starts_with("#!")) {
    source.insert(0, (selector & 4U) != 0 ? "#!/usr/bin/env perl\n" : "#!/usr/bin/perl -w\n");
  }

  ScriptAnalysisOptions options;
  options.package_name = "fuzz";
  options.shipped_paths = {"/lib/systemd/system/fuzz.service"};
  options.parse_limits.timeout = std::chrono::milliseconds(2'000);
  options.parse_limits.max_nodes = 200'000;
  options.model_limits.max_commands = 20'000;
  if ((selector & 1U) != 0) {
    options.perl_limits.max_tokens = 4'096;
    options.perl_limits.max_depth = 16;
    options.perl_limits.max_units = 32;
    options.perl_limits.max_effects = 64;
    options.perl_limits.max_value_bytes = 1'024;
    options.perl_limits.max_lexed_bytes = 64 * 1024;
  }
  const bool grammar = (selector & 2U) == 0;

  // 1. The lexer on the whole text, with its structural invariants.
  {
    perl::Unit unit;
    unit.text = source;
    unit.begin = 0;
    unit.end = static_cast<std::uint32_t>(source.size());
    std::vector<perl::NestedRegion> nested;
    std::size_t budget = options.perl_limits.max_tokens;
    const auto subs = perl::declared_subs(source);
    const auto problem = perl::lex(unit, subs, options.perl_limits, budget, nested);
    if (problem.has_value()) {
      if (problem->message.empty() || problem->offset > source.size()) {
        __builtin_trap();
      }
    } else {
      check_unit(unit);
      for (const perl::NestedRegion& r : nested) {
        if (r.begin > r.end || r.end > source.size()) {
          __builtin_trap();
        }
      }
    }
  }

  // 2. The full analysis as Worker B runs it.
  ScriptInput input;
  input.source = source;
  input.kind = shell::ScriptKind::DebianMaintainer;
  input.artifact_path = "control/postinst";
  auto digest = sha256_buffer(std::string_view(source));
  if (!digest) {
    __builtin_trap();
  }
  input.digest = *digest;
  const ScriptResult result =
      analyze_perl_text(input, default_rules(), options, grammar ? &parser() : nullptr);
  if (result.status != CoverageStatus::Analyzed &&
      !result.detail.starts_with("perl script not verifiable: ")) {
    __builtin_trap();
  }
  if (result.status == CoverageStatus::Analyzed && !result.detail.empty()) {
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
        f.artifact_path != input.artifact_path || !validate_finding(f).has_value() ||
        !f.location.has_value() || f.location->line == 0 || f.location->column == 0) {
      __builtin_trap();
    }
  }
  return 0;
}
