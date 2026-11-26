// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Byte-level script scans that do not need a syntax tree: source locations,
// invisible / bidirectional Unicode controls (Trojan Source), Shannon
// entropy and interpreter (shebang) detection. All functions take untrusted
// bytes and never assume valid UTF-8.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/finding.hpp>

namespace packguard::analyzers {

// Maps byte offsets to 1-based (line, column) locations. Columns count
// Unicode code points from the start of the line; every byte of an invalid
// UTF-8 sequence counts as one column. A tab is one column.
class LineIndex {
 public:
  explicit LineIndex(std::string_view source);

  [[nodiscard]] SourceLocation locate(std::uint32_t offset) const noexcept;
  // The line containing `offset`, without its newline.
  [[nodiscard]] std::string_view line_at(std::uint32_t offset) const noexcept;

 private:
  std::string_view source_;
  std::vector<std::uint32_t> line_starts_;
};

struct DecodedChar {
  char32_t codepoint{0};
  std::size_t length{1};  // bytes consumed (>= 1)
  bool valid{false};      // false: invalid, overlong, surrogate or truncated sequence
};

// Strict UTF-8 decoding of the sequence starting at `offset`.
[[nodiscard]] DecodedChar decode_utf8(std::string_view text, std::size_t offset) noexcept;

// Bidirectional embedding/override/isolate controls: U+202A-U+202E, U+2066-U+2069.
[[nodiscard]] bool is_bidi_control(char32_t cp) noexcept;
// Hidden zero-width characters: U+200B-U+200D, and U+FEFF anywhere but offset 0.
[[nodiscard]] bool is_zero_width(char32_t cp) noexcept;
// "RIGHT-TO-LEFT OVERRIDE"
[[nodiscard]] std::string_view unicode_name(char32_t cp) noexcept;
// "U+202E"
[[nodiscard]] std::string codepoint_label(char32_t cp);

struct InvisibleChar {
  std::uint32_t offset{0};
  char32_t codepoint{0};
};

// Every bidi control and hidden zero-width character, in order, at most
// `max_hits` of them. `total` receives the full count.
[[nodiscard]] std::vector<InvisibleChar> find_invisible_characters(std::string_view source,
                                                                   std::size_t max_hits,
                                                                   std::size_t& total);

// Shannon entropy of the byte distribution, in bits per byte (0..8).
[[nodiscard]] double shannon_entropy(std::string_view text) noexcept;

// Renders untrusted text for evidence: printable ASCII is kept, everything
// else becomes \xHH or <U+XXXX>, and the result is clipped to `max` bytes.
[[nodiscard]] std::string printable_excerpt(std::string_view text, std::size_t max);

enum class InterpreterKind : std::uint8_t {
  None,   // no "#!" line
  Shell,  // a POSIX/Bourne-family shell the Bash grammar covers
  Other,  // anything else (perl, python, an ELF loader, ...)
};

struct Interpreter {
  InterpreterKind kind{InterpreterKind::None};
  std::string name;  // basename of the interpreter, after `env` and its options
};

[[nodiscard]] Interpreter detect_interpreter(std::string_view source);

}  // namespace packguard::analyzers
