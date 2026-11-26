// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Fuzzes the declarative rule-pack loader the supervisor runs on
// /etc/packguard/rules.d and --rules-dir files, and the IPC frame that
// carries an accepted pack into Worker B.
//
// Invariants: rejected input fails with a policy (or size) error; an
// accepted pack validates, compiles (bounded PCRE2), survives the IPC round
// trip unchanged, and every rule respects the documented bounds.

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include <packguard/analyzers/ast_analyzer.hpp>
#include <packguard/rules/rule_pack.hpp>
#include <packguard/rules/toml_rule_loader.hpp>
#include <packguard/sandbox/ipc.hpp>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace packguard;
  using namespace packguard::rules;
  const std::string_view text(reinterpret_cast<const char*>(data), size);  // NOLINT
  auto parsed = parse_rule_pack(text, "fuzz.toml");
  if (!parsed) {
    const ErrorCode code = parsed.error().code;
    if (parsed.error().category() != ErrorCategory::Policy && code != ErrorCode::IoTooLarge) {
      __builtin_trap();
    }
    return 0;
  }
  RulePack pack;
  pack.rules = std::move(*parsed);
  pack.sources = {"fuzz.toml"};
  if (!validate_rule_pack(pack).has_value()) {
    // parse_rule_pack validates each rule; only pack-level checks remain
    // (duplicate identifiers), which must be policy errors.
    if (validate_rule_pack(pack).error().category() != ErrorCategory::Policy) {
      __builtin_trap();
    }
    return 0;
  }
  for (const ScriptRule& r : pack.rules) {
    if (!is_valid_rule_id(r.id) || !std::isfinite(r.score_weight) || r.score_weight < 0.0 ||
        r.score_weight > kMaxScoreWeight || r.scopes == 0 || r.contexts == 0) {
      __builtin_trap();
    }
  }
  if (!analyzers::CompiledRulePack::compile(pack).has_value()) {
    __builtin_trap();  // validation already compiled every pattern
  }
  const auto wire = sandbox::ipc::encode(pack);
  auto back = sandbox::ipc::decode_rule_pack(wire);
  if (!back || !(*back == pack)) {
    __builtin_trap();
  }
  return 0;
}
