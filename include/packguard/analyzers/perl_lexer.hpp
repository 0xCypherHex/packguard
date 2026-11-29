// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Bounded, non-executing tokenizer for Perl maintainer scripts (Phase 4B).
//
// Perl cannot be parsed completely without running it (prototypes, BEGIN
// blocks and source filters change the grammar at compile time), so this
// lexer recognises a conservative, statically decidable subset and reports a
// Problem for everything else. The Perl analyzer turns every Problem into a
// coverage gap (exit 2): a script is only ever certified when its token
// stream is unambiguous. In particular it rejects
//
//   * unterminated or unbalanced constructs (quotes, regexes, here-documents,
//     POD, brackets) and nesting deeper than Limits::max_depth;
//   * control characters, NUL bytes and non-ASCII bytes in code positions
//     (identifier rules for those depend on `use utf8`, the Perl version and
//     Latin-1 semantics); non-ASCII text in strings, comments, POD,
//     here-document bodies and the data section is fine;
//   * quote-like operators with alphanumeric, '#'-after-space or otherwise
//     ambiguous delimiters, `?PATTERN?` matches, `format` declarations,
//     POD markers in the middle of a statement, and here-documents whose
//     line also opens a multi-line quote.
//
// Interpolating bodies ("...", qq, here-documents, `...`, qx, patterns,
// substitution replacements, <glob>) are split into literal text and
// interpolated expressions. Expressions that carry code - subscripts
// ($h{EXPR}, $a[EXPR], ->[...]), ${ EXPR } / @{[ EXPR ]} blocks - and the
// replacement of s///e are returned as nested regions that the caller lexes
// as code of their own, so `"@{[ `id` ]}"` is seen as the command it runs.
//
// Every offset refers to Unit::text. Every loop is iterative and bounded.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace packguard::analyzers::perl {

inline constexpr std::uint32_t kNoIndex = 0xFFFFFFFFU;

struct Limits {
  std::size_t max_tokens{1'000'000};      // per script, all code units together
  std::uint32_t max_depth{256};           // bracket nesting within one unit
  std::uint32_t max_nesting{3};           // string eval / s///ee / interpolation depth
  std::size_t max_units{4096};            // code units (main + nested regions + eval strings)
  std::size_t max_lexed_bytes{std::size_t{16} * 1024U * 1024U};  // all code units together
  std::size_t max_nested_bytes{std::size_t{1} * 1024U * 1024U};  // owned eval text
  std::size_t max_effects{20'000};        // commands + file operations given to the shell analyzer
  std::size_t max_effect_bytes{std::size_t{2} * 1024U * 1024U};  // synthesized shell text
  std::size_t max_value_bytes{std::size_t{64} * 1024U};          // folded strings
};

enum class TokenKind : std::uint8_t {
  Identifier,  // bareword: print, Foo::Bar, CORE::system, __PACKAGE__, v5.36 is a Number
  Variable,    // $x @x %x &x *x $#x $::x $0 $& ${^NAME} ${x} (normalised to $x)
  Cast,        // a sigil that dereferences what follows: $ @ % & * $# before { or $
  Number,
  Quote,       // every quote-like construct, see Quote
  Operator,    // punctuation, including brackets, ',', ';', '=>', '->'
  FileTest,    // -e -f -d ... (text "-e")
  Prototype,   // sub NAME (PROTO): the raw prototype, parentheses included
};

enum class QuoteKind : std::uint8_t {
  Single,          // '...'  q(...)
  Double,          // "..."  qq(...)
  Words,           // qw(...)
  Command,         // `...`  qx(...)
  Heredoc,         // <<"EOF" <<'EOF' <<EOF <<~EOF <<\EOF
  HeredocCommand,  // <<`EOF`
  Match,           // m/.../  /.../
  Regex,           // qr/.../
  Substitute,      // s/.../.../
  Transliterate,   // tr/.../.../  y/.../.../
  Readline,        // <FH> <$fh> <> <<>> <*.c>
};

// One interpolated expression inside an interpolating body.
struct Interpolation {
  std::uint32_t offset{0};  // raw range of the whole expression ("$h{x}[0]")
  std::uint32_t end{0};
  char sigil{'$'};          // '$' or '@'
  std::string name;         // variable name without sigil ("x", "main::x", "0", "ENV"), "" for blocks
  bool simple{false};       // a plain $name / ${name} / @name: no subscript, no block
  bool element{false};      // $name[...] / $name{...}: an element of @name / %name
  // $ENV{KEY} / $ENV{'KEY'} / $ENV{"KEY"} with a constant key.
  std::optional<std::string> env_key;
};

// A run of an interpolating body: literal text (escapes decoded) or an
// interpolated expression.
struct Part {
  bool literal{true};
  std::string text;                     // literal only
  std::uint32_t interpolation{kNoIndex};  // index into Quote::interpolations
};

struct Quote {
  QuoteKind kind{QuoteKind::Single};
  char open{'\''};
  char close{'\''};
  std::uint32_t body{0};      // raw first body (pattern, string, here-document text)
  std::uint32_t body_end{0};
  std::uint32_t body2{0};     // s/// replacement, tr/// replacement list
  std::uint32_t body2_end{0};
  std::string flags;          // regex / substitution / transliteration modifiers
  bool interpolates{false};   // first body
  bool indented{false};       // <<~
  std::vector<Part> parts;    // first body of interpolating or literal strings/commands
  std::vector<Interpolation> interpolations;
  std::vector<std::string> words;  // qw
  // s///e: number of 'e' modifiers (the replacement is code; 2+ evaluates its value again).
  std::uint32_t eval_count{0};
};

struct Token {
  TokenKind kind{TokenKind::Operator};
  std::uint32_t offset{0};
  std::uint32_t end{0};
  std::string_view text;            // view into Unit::text (normalised for ${name})
  std::uint32_t quote{kNoIndex};    // index into Unit::quotes for Quote tokens
  std::uint32_t match{kNoIndex};    // matching bracket for ( ) [ ] { }
  bool space_before{false};         // whitespace or a comment precedes the token
};

// A region of Unit::text that is code of its own.
struct NestedRegion {
  std::uint32_t begin{0};
  std::uint32_t end{0};
  // Subscripts inside regular expressions may be character classes or
  // quantifiers ("$x[a-z]", "$x{2,3}"); when such a region does not lex as
  // Perl, it is data, not code.
  bool lenient{false};
  std::string_view how;  // "interpolated expression", "s///e replacement"
};

struct Problem {
  std::uint32_t offset{0};
  std::string message;
};

// A piece of Perl code: the whole script, a region of it, or the text of a
// constant string that is evaluated (owned by the caller).
struct Unit {
  std::string_view text;
  std::uint32_t begin{0};
  std::uint32_t end{0};
  // Set for text that is not part of the original source (a decoded string
  // given to eval): every location maps to this offset of the original.
  std::optional<std::uint32_t> anchor;
  std::uint32_t depth{0};
  bool lenient{false};
  // The unit starts where perl expects a statement (the script, an eval
  // string, an s///e replacement), so a line-initial "=word" may open POD.
  // Interpolated expressions are not statements.
  bool statements{true};
  std::string_view how;  // provenance for evidence ("" for the script itself)

  std::vector<Token> tokens;
  std::vector<Quote> quotes;
  // Offset where the __END__ / __DATA__ section starts (main unit only).
  std::optional<std::uint32_t> data_section;

  [[nodiscard]] std::uint32_t original(std::uint32_t offset) const noexcept {
    return anchor.has_value() ? *anchor : offset;
  }
};

// Names declared with `sub NAME` in the text, with the offset of their first
// declaration (also inside strings: the map only steers the '/' heuristics).
// Bounded.
using SubDeclarations = std::map<std::string, std::uint32_t, std::less<>>;
[[nodiscard]] SubDeclarations declared_subs(std::string_view text);

// Lexes unit.text[unit.begin, unit.end) into unit.tokens / unit.quotes and
// appends nested code regions to `nested`. `token_budget` is decremented by
// the number of tokens produced. nullopt on success.
//
// A declared sub makes perl expect a term after its name ("name /x/" is a
// call with a pattern) only once the declaration has been compiled: before
// it, "name / 2" is a division. Units of the script text honour that order;
// eval strings (units with an anchor) run after the whole file is compiled
// and see every declaration.
[[nodiscard]] std::optional<Problem> lex(Unit& unit, const SubDeclarations& subs,
                                         const Limits& limits, std::size_t& token_budget,
                                         std::vector<NestedRegion>& nested);

// Decoding of a double-quoted literal run ("\x41\n\t\101\x{263A}\N{U+41}").
// `unknown` is set for escapes whose value cannot be determined statically
// (\N{NAME}).
[[nodiscard]] std::string decode_double_escapes(std::string_view raw, bool& unknown);
// Decoding of a single-quoted body: only \\ and \<delimiter> are escapes.
[[nodiscard]] std::string decode_single_escapes(std::string_view raw, char open, char close);

}  // namespace packguard::analyzers::perl
