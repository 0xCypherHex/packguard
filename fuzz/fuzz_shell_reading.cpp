// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Looks for scripts whose commands PackGuard does not see (1.0.4). The input
// is not a script but the choices of a generator that writes valid Bash
// (tests/unit/shell_script_generator.hpp) and knows which commands the script
// runs. The first byte is the size, each further byte one choice.
//
// Invariant checked on every input: when the script is read and no part of it
// is reported as unreadable, the model lists every command and connects every
// two commands that a pipe connects. A failure prints the script; check it
// with `bash -n` first, since a script Bash rejects proves nothing.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <set>
#include <string>
#include <utility>

#include <packguard/analyzers/bash_ast.hpp>
#include <packguard/analyzers/shell_model.hpp>

#include "shell_script_generator.hpp"

namespace {

using namespace packguard;
using namespace packguard::analyzers;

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
  if (size < 2) {
    return 0;
  }
  std::size_t next = 1;
  test::ScriptGenerator generator([&](std::uint32_t n) -> std::uint32_t {
    return n == 0 || next >= size ? 0U : data[next++] % n;
  });
  const test::GeneratedScript script = generator.generate(1U + data[0] % 24U);

  auto parsed = parser().parse(script.text);
  if (!parsed) {
    if (parsed.error().detail.empty()) {
      __builtin_trap();
    }
    return 0;
  }
  auto model = shell::build_model(*parsed, shell::ScriptKind::DebianMaintainer, parser(), {});
  if (!model || !model->opaque.empty()) {
    return 0;
  }
  std::set<std::string> seen;
  for (const shell::Command& c : model->commands) {
    seen.insert(c.base);
  }
  std::set<std::pair<std::string, std::string>> connected;
  for (const shell::Pipeline& p : model->pipelines) {
    for (std::size_t s = 1; s < p.stages.size(); ++s) {
      for (const std::uint32_t a : p.stages[s - 1]) {
        for (const std::uint32_t b : p.stages[s]) {
          connected.emplace(model->commands[a].base, model->commands[b].base);
        }
      }
    }
  }
  std::string missing;
  for (const std::string& name : script.commands) {
    missing += seen.count(name) == 0 ? " " + name : "";
  }
  for (const auto& [from, to] : script.pipes) {
    missing += connected.count({from, to}) == 0 ? " " + from + "|" + to : "";
  }
  if (!missing.empty()) {
    std::fprintf(stderr, "not seen:%s\n--- script\n%s---\n", missing.c_str(), script.text.c_str());
    __builtin_trap();
  }
  return 0;
}
