// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// packguard_elf_probe [--arch ARCH] [--privileged] [--max-image BYTES] [--any] <file>...
//
// Developer and test tool (never installed): runs the ELF hardening analyzer
// on files directly, WITHOUT the sandbox, and prints the object kind and
// every finding. The file's absolute path (without the leading '/') is used
// as its install path, so firmware, debug-info and $ORIGIN calibration
// behave as for a packaged file. Used for false-positive sweeps over a
// trusted system's binaries; do not run it on untrusted input outside a
// disposable environment.

#include <sys/stat.h>

#include <cstdio>
#include <exception>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/core/sha256.hpp>

using namespace packguard;

int main(int argc, char** argv) {
  analyzers::ElfOptions options;
  std::optional<std::string> arch;
  bool privileged = false;
  bool quiet = false;
  bool any = false;  // also analyse files without the ELF magic (fuzzer reproducers)
  std::vector<std::string> files;
  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--arch" && i + 1 < argc) {
      arch = argv[++i];
    } else if (a == "--privileged") {
      privileged = true;
    } else if (a == "--quiet") {
      quiet = true;
    } else if (a == "--any") {
      any = true;
    } else if (a == "--max-image" && i + 1 < argc) {
      options.max_image_bytes = std::stoull(argv[++i]);
    } else {
      files.push_back(a);
    }
  }
  if (files.empty()) {
    std::cerr << "usage: packguard_elf_probe [--arch ARCH] [--privileged] [--quiet] "
                 "[--max-image BYTES] [--any] <file>...\n";
    return 64;
  }
  std::map<std::string, std::size_t> per_rule;
  std::map<std::string, std::size_t> kinds;
  std::size_t analysed = 0;
  for (const std::string& file : files) {
    struct stat st {};
    if (::lstat(file.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) {
      continue;
    }
    std::ifstream in(file, std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string content = ss.str();
    if (!any && (content.size() < 4 || content.compare(0, 4,
                                                       "\x7f"
                                                       "ELF") != 0)) {
      continue;
    }
    analyzers::ElfObjectContext ctx;
    ctx.artifact_path = file;
    ctx.install_path = file.front() == '/' ? file.substr(1) : file;
    ctx.architecture = arch;
    if (privileged || (st.st_mode & (S_ISUID | S_ISGID)) != 0) {
      ctx.privilege = (st.st_mode & S_ISUID) != 0 ? "setuid" : "setgid";
    }
    auto digest = sha256_buffer(content);
    if (digest) {
      ctx.digest = *digest;
    }
    auto result = analyzers::analyze_elf_image(content, ctx, options);
    if (!result) {
      std::cerr << file << ": " << result.error().describe() << '\n';
      return 2;
    }
    ++analysed;
    ++kinds[std::string(analyzers::to_string(result->summary.kind))];
    if (!quiet || !result->findings.empty()) {
      std::cout << file << ": " << analyzers::to_string(result->summary.kind)
                << (result->summary.go ? " (Go)" : "") << '\n';
    }
    for (const Finding& f : result->findings) {
      ++per_rule[f.rule_id];
      std::cout << "  " << to_string(f.severity) << ' ' << f.rule_id << ": " << f.evidence << '\n';
    }
  }
  std::cout << "-- " << analysed << " ELF objects\n";
  for (const auto& [kind, n] : kinds) {
    std::cout << "   " << n << ' ' << kind << '\n';
  }
  for (const auto& [rule, n] : per_rule) {
    std::cout << "   " << n << ' ' << rule << '\n';
  }
  return 0;
}
