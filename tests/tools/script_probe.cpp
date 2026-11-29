// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// packguard_script_probe <kind> <file>... [--package NAME]
//
// Developer and test tool (never installed): runs the AST script analyzer
// on script files directly, WITHOUT the sandbox, and prints the coverage
// status and findings. <kind> is deb, install or pkgbuild. Used by the
// false-positive sweep over real maintainer scripts and for debugging rules.
// Phase 4B: Debian maintainer scripts whose #! line names perl are analysed
// by the Perl analyzer, exactly as Worker B dispatches them.
// Do not run it on untrusted input outside a disposable environment.

#include <cstdio>
#include <exception>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include <packguard/analyzers/ast_analyzer.hpp>
#include <packguard/analyzers/perl_analyzer.hpp>
#include <packguard/analyzers/text_scan.hpp>
#include <packguard/rules/toml_rule_loader.hpp>

using namespace packguard;

int main(int argc, char** argv) {
  if (argc < 3) {
    std::cerr << "usage: packguard_script_probe deb|install|pkgbuild <file>... [--package NAME]\n";
    return 64;
  }
  const std::string kind_name = argv[1];
  analyzers::shell::ScriptKind kind = analyzers::shell::ScriptKind::DebianMaintainer;
  if (kind_name == "install") {
    kind = analyzers::shell::ScriptKind::ArchInstall;
  } else if (kind_name == "pkgbuild") {
    kind = analyzers::shell::ScriptKind::ArchPkgbuild;
  } else if (kind_name != "deb") {
    std::cerr << "unknown kind\n";
    return 64;
  }
  std::vector<std::string> files;
  analyzers::ScriptAnalysisOptions options;
  for (int i = 2; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--package" && i + 1 < argc) {
      options.package_name = argv[++i];
    } else {
      files.push_back(a);
    }
  }
  auto pack = rules::load_default_rule_pack();
  if (!pack) {
    std::cerr << pack.error().describe() << '\n';
    return 1;
  }
  auto compiled = analyzers::CompiledRulePack::compile(*pack);
  if (!compiled) {
    std::cerr << compiled.error().describe() << '\n';
    return 1;
  }
  auto parser = analyzers::bash::BashParser::create();
  if (!parser) {
    std::cerr << parser.error().describe() << '\n';
    return 1;
  }
  int worst = 0;
  for (const std::string& file : files) {
    std::ifstream in(file, std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string content = ss.str();
    analyzers::ScriptInput input;
    input.source = content;
    input.kind = kind;
    input.artifact_path = file;
    const bool perl = kind == analyzers::shell::ScriptKind::DebianMaintainer &&
                      analyzers::is_perl_script(content);
    if (!perl && kind == analyzers::shell::ScriptKind::DebianMaintainer &&
        analyzers::detect_interpreter(content).kind == analyzers::InterpreterKind::Other) {
      std::cout << file << ": UNSUPPORTED interpreter "
                << analyzers::detect_interpreter(content).name << '\n';
      continue;
    }
    const auto r = perl ? analyzers::analyze_perl_text(input, *compiled, options, &*parser)
                        : analyzers::analyze_script_text(input, *compiled, options, &*parser);
    std::cout << file << ": " << (perl ? "[perl] " : "")
              << (r.status == analyzers::CoverageStatus::Analyzed ? "ANALYZED" : "GAP") << ' '
              << r.detail << '\n';
    for (const Finding& f : r.findings) {
      std::cout << "  " << f.rule_id << ' ' << to_string(f.severity) << '/'
                << to_string(f.confidence) << " line " << (f.location ? f.location->line : 0) << ':'
                << (f.location ? f.location->column : 0) << "  " << f.evidence << '\n';
      worst = std::max(worst, static_cast<int>(f.severity));
    }
  }
  return worst;
}
