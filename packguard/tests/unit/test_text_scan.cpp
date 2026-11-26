// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <string>

#include <catch2/catch_approx.hpp>
#include <catch2/catch_test_macros.hpp>

#include <packguard/analyzers/text_scan.hpp>

using namespace packguard;
using namespace packguard::analyzers;

TEST_CASE("LineIndex reports 1-based lines and code-point columns", "[textscan]") {
  const std::string src = "a\nh\xC3\xA9llo world\n\tx";
  const LineIndex index(src);
  CHECK(index.locate(0) == SourceLocation{1, 1});
  CHECK(index.locate(2) == SourceLocation{2, 1});
  // "w" follows "h", "é" (2 bytes) and "llo " -> 7th code point.
  CHECK(index.locate(static_cast<std::uint32_t>(src.find('w'))) == SourceLocation{2, 7});
  CHECK(index.locate(static_cast<std::uint32_t>(src.find('x'))) == SourceLocation{3, 2});
  CHECK(index.line_at(4) == "h\xC3\xA9llo world");
  // Invalid UTF-8 bytes count one column each.
  const std::string bad = "\xFF\xFEz";
  CHECK(LineIndex(bad).locate(2) == SourceLocation{1, 3});
}

TEST_CASE("Strict UTF-8 decoding", "[textscan]") {
  CHECK(decode_utf8("\xE2\x80\xAE", 0).codepoint == 0x202E);
  CHECK(decode_utf8("\xE2\x80\xAE", 0).length == 3);
  CHECK_FALSE(decode_utf8("\xC0\xAF", 0).valid);          // overlong '/'
  CHECK_FALSE(decode_utf8("\xED\xA0\x80", 0).valid);      // surrogate
  CHECK_FALSE(decode_utf8("\xE2\x80", 0).valid);          // truncated
  CHECK_FALSE(decode_utf8("\xF4\x90\x80\x80", 0).valid);  // > U+10FFFF
  CHECK(decode_utf8("\xF0\x9F\x98\x80", 0).codepoint == 0x1F600);
}

TEST_CASE("Trojan Source and hidden characters are located exactly", "[textscan][unicode]") {
  // U+202E at line 2, column 8; U+200B at line 3, column 3; a BOM at offset 0 is ignored.
  const std::string src =
      "\xEF\xBB\xBF#!/bin/sh\n"
      "x=\"user\xE2\x80\xAE\" # admin\n"
      "ec\xE2\x80\x8Bho\n"
      "mid\xEF\xBB\xBF"
      "bom\n";
  std::size_t total = 0;
  const auto hits = find_invisible_characters(src, 16, total);
  REQUIRE(total == 3);
  REQUIRE(hits.size() == 3);
  const LineIndex index(src);
  CHECK(hits[0].codepoint == 0x202E);
  CHECK(index.locate(hits[0].offset) == SourceLocation{2, 8});
  CHECK(hits[1].codepoint == 0x200B);
  CHECK(index.locate(hits[1].offset) == SourceLocation{3, 3});
  CHECK(hits[2].codepoint == 0xFEFF);
  CHECK(unicode_name(0x202E) == "RIGHT-TO-LEFT OVERRIDE");
  CHECK(codepoint_label(0x2066) == "U+2066");
  for (const char32_t cp :
       {0x202AU, 0x202BU, 0x202CU, 0x202DU, 0x2066U, 0x2067U, 0x2068U, 0x2069U}) {
    CHECK(is_bidi_control(cp));
  }
  CHECK_FALSE(is_bidi_control(0x200E));

  std::size_t capped_total = 0;
  const std::string many = std::string(10, ' ') + "\xE2\x80\x8B\xE2\x80\x8B\xE2\x80\x8B";
  CHECK(find_invisible_characters(many, 2, capped_total).size() == 2);
  CHECK(capped_total == 3);
}

TEST_CASE("Shannon entropy", "[textscan][entropy]") {
  CHECK(shannon_entropy("") == 0.0);
  CHECK(shannon_entropy("aaaaaaaa") == 0.0);
  CHECK(shannon_entropy("abababab") == Catch::Approx(1.0));
  std::string all;
  for (int i = 0; i < 256; ++i) {
    all.push_back(static_cast<char>(i));
  }
  CHECK(shannon_entropy(all) == Catch::Approx(8.0));
  // Hex can never exceed 4 bits per character.
  CHECK(shannon_entropy("0123456789abcdef0123456789abcdef") <= 4.0);
}

TEST_CASE("Interpreter detection from the shebang", "[textscan][shebang]") {
  CHECK(detect_interpreter("echo hi\n").kind == InterpreterKind::None);
  const Interpreter sh = detect_interpreter("#!/bin/sh -e\nset -e\n");
  CHECK(sh.kind == InterpreterKind::Shell);
  CHECK(sh.name == "sh");
  CHECK(detect_interpreter("#! /bin/bash\n").name == "bash");
  CHECK(detect_interpreter("#!/usr/bin/env bash\n").kind == InterpreterKind::Shell);
  CHECK(detect_interpreter("#!/usr/bin/env -S bash -e\n").name == "bash");
  CHECK(detect_interpreter("#!/bin/busybox sh\n").kind == InterpreterKind::Shell);
  CHECK(detect_interpreter("#!/bin/dash\r\n").kind == InterpreterKind::Shell);
  const Interpreter perl = detect_interpreter("#!/usr/bin/perl -w\n");
  CHECK(perl.kind == InterpreterKind::Other);
  CHECK(perl.name == "perl");
  CHECK(detect_interpreter("#!/usr/bin/python3\n").kind == InterpreterKind::Other);
  CHECK(detect_interpreter("#!/bin/zsh\n").kind == InterpreterKind::Other);
  CHECK(detect_interpreter("#!\n").kind == InterpreterKind::Other);
}

TEST_CASE("Evidence excerpts are printable and bounded", "[textscan]") {
  CHECK(printable_excerpt("a\tb\nc\x01\xE2\x80\xAE", 64) == "a\\tb\\nc\\x01<U+202E>");
  CHECK(printable_excerpt(std::string(100, 'x'), 10) == std::string(10, 'x') + "...");
}
