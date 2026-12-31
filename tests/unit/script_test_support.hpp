// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Helpers for the Phase 3 script analyzer tests.
#pragma once

#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/analyzers/ast_analyzer.hpp>
#include <packguard/rules/toml_rule_loader.hpp>

namespace packguard::test {

inline const analyzers::CompiledRulePack& default_rules() {
  static const analyzers::CompiledRulePack pack = [] {
    auto loaded = rules::load_default_rule_pack();
    REQUIRE(loaded.has_value());
    auto compiled = analyzers::CompiledRulePack::compile(*loaded);
    REQUIRE(compiled.has_value());
    return std::move(*compiled);
  }();
  return pack;
}

inline analyzers::bash::BashParser& bash_parser() {
  static analyzers::bash::BashParser parser = [] {
    auto p = analyzers::bash::BashParser::create();
    REQUIRE(p.has_value());
    return std::move(*p);
  }();
  return parser;
}

struct ScriptRun {
  analyzers::ScriptResult result;
  [[nodiscard]] bool analyzed() const {
    return result.status == analyzers::CoverageStatus::Analyzed;
  }
  [[nodiscard]] std::map<std::string, std::size_t> counts() const {
    std::map<std::string, std::size_t> out;
    for (const Finding& f : result.findings) {
      ++out[f.rule_id];
    }
    return out;
  }
  [[nodiscard]] bool has(std::string_view rule) const {
    for (const Finding& f : result.findings) {
      if (f.rule_id == rule) {
        return true;
      }
    }
    return false;
  }
  [[nodiscard]] std::optional<Severity> severity(std::string_view rule) const {
    std::optional<Severity> worst;
    for (const Finding& f : result.findings) {
      if (f.rule_id == rule && (!worst || f.severity > *worst)) {
        worst = f.severity;
      }
    }
    return worst;
  }
  [[nodiscard]] const Finding* first(std::string_view rule) const {
    for (const Finding& f : result.findings) {
      if (f.rule_id == rule) {
        return &f;
      }
    }
    return nullptr;
  }
  [[nodiscard]] std::optional<Severity> max_severity() const {
    std::optional<Severity> worst;
    for (const Finding& f : result.findings) {
      if (!worst || f.severity > *worst) {
        worst = f.severity;
      }
    }
    return worst;
  }
  [[nodiscard]] std::string dump() const {
    std::string out = result.detail + "\n";
    for (const Finding& f : result.findings) {
      out += f.rule_id + " " + std::string(to_string(f.severity)) + " " + f.evidence + "\n";
    }
    return out;
  }
};

struct ScriptOptions {
  analyzers::shell::ScriptKind kind{analyzers::shell::ScriptKind::DebianMaintainer};
  std::optional<std::string> package{"packguard-fixture"};
  std::set<std::string> shipped;
  const analyzers::CompiledRulePack* rules{nullptr};
  std::function<bool(std::string_view)> system_runs;  // ScriptAnalysisOptions::system_runs
};

inline ScriptRun analyze_script(std::string_view source, const ScriptOptions& o = {}) {
  analyzers::ScriptInput input;
  input.source = source;
  input.kind = o.kind;
  input.artifact_path = "control/postinst";
  input.digest = Sha256Digest{};
  analyzers::ScriptAnalysisOptions options;
  options.package_name = o.package;
  options.shipped_paths = o.shipped;
  options.system_runs = o.system_runs;
  ScriptRun run;
  run.result = analyzers::analyze_script_text(
      input, o.rules != nullptr ? *o.rules : default_rules(), options, &bash_parser());
  return run;
}

inline ScriptRun analyze_pkgbuild(std::string_view source) {
  ScriptOptions o;
  o.kind = analyzers::shell::ScriptKind::ArchPkgbuild;
  return analyze_script(source, o);
}

inline ScriptRun analyze_install(std::string_view source) {
  ScriptOptions o;
  o.kind = analyzers::shell::ScriptKind::ArchInstall;
  return analyze_script(source, o);
}

}  // namespace packguard::test
