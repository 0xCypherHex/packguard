// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Textual edits that let tree-sitter-bash read valid shell scripts it would
// otherwise reject or misread (used by BashParser only, see bash_ast.hpp).
//
// An edit changes the private parse buffer, never the script: every offset and
// text the analyzers see comes from the original. It must be neutral: Bash
// would run the same commands with the same words, pipes, redirections and
// here-documents. The scan does not know whether it is inside quotes, a
// comment or a here-document, so most edits only change literal text, whose
// value is read from the original. The few that add quotes or a ';', or
// change backquotes, are listed in Edits, and the parser checks each of them
// in the tree. No edit removes a "$(", a '`' or a pipe from what Bash runs.
//
// Two sets exist. basic_edits() is the one of 1.0.0; extended_edits() (1.0.4)
// is tried only for a script that still cannot be read, so no script that
// 1.0.3 could read is parsed differently because of it.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace packguard::analyzers::bash {

struct Insertion {
  std::uint32_t offset;  // original offset the byte is inserted before
  char byte;
  friend bool operator==(const Insertion&, const Insertion&) = default;
};

class Edits {
 public:
  std::vector<Insertion> inserts;  // by offset; equal offsets in order of insertion
  // Words shown to the grammar as one quoted string: original [first, second).
  // The tree must show each of them as a string, or inside literal text.
  std::map<std::uint32_t, std::uint32_t> quoted;
  // Where a ';' was added after an assignment. The tree must show that the
  // assignment is no part of a command.
  std::set<std::uint32_t> assignments;
  // The text of `...` replaced with '_': original [first, second). The tree
  // must show a substitution around each; the script model reads the text.
  std::map<std::uint32_t, std::uint32_t> hidden;
  // `...` written as $(...): where the two backquotes are. The same.
  std::map<std::uint32_t, std::uint32_t> modern;

  // False when the same edit, or another replacement of the byte, is there.
  bool insert(std::uint32_t offset, std::string_view bytes);
  bool replace(std::uint32_t offset, char byte);
  // Adds a ';' after the assignment that ends at `offset`.
  bool end_assignment(std::uint32_t offset);
  // Replaces the byte whatever was there.
  void overwrite(std::uint32_t offset, char byte);
  // Hides the text of a `...`: `begin` after the first backquote, `end` at the
  // second.
  void hide(std::string_view source, std::uint32_t begin, std::uint32_t end);
  // `...` -> $(...): the backquotes are at `begin` and `end`.
  bool new_style(std::string_view source, std::uint32_t begin, std::uint32_t end);
  [[nodiscard]] std::string apply(std::string_view source) const;

 private:
  std::string replaced_;  // by original offset; NUL (never in a script): unchanged
};

//   '$' before ')'      -> filler ('$' is a literal character there)
//   '<>' redirection    -> '>>'   (same token class: a redirection to a file)
//   extglob !(a|b) etc. -> !_a_b_ (one word, as makepkg enables extglob)
//   ';;&' / ';&' before 'esac' -> ';; ' / ';;' (all case items are analysed anyway)
// Returns true when anything was added.
bool basic_edits(std::string_view source, Edits& edits, char filler = '_');

// Text whose exact value does not matter to the grammar:
//   a literal '$' ("^x$", "s/$//", "$ x"), '^' at the start of a word -> '.'
//   an escaped metacharacter or blank ("\(", "\;", "\ ") -> '..'; any other
//     backslash that quotes one character                 -> '.'
//   the text of $((...)) without quotes or command substitutions, and of
//     ((...)) when it is an expression                    -> digits
//   the operand of ${NAME<op>...} without quotes or command substitutions:
//     metacharacters and blanks -> '.', <offset> and <length> -> digits
//   "((" that can only be inside double quotes            -> '..'
//   the word "esac" as an argument                        -> "_sac"
// Words and operators the grammar does not know in some places:
//   the command '[' (an ordinary command for Bash)         -> '_'
//   the words "==" and "=~"                                -> "= "
//   the right side of "=", "!=", "=~" in [[ ]], and the patterns of a case
//     item                                                 -> one "..." string
//   "$1", "$?name", "$$`"  -> "${1}", "${?}name", "${$}`"
//   "0x$x", "10#$x", "$(a)b" in arithmetic                 -> an operator between
//   "<<<" -> "<  " (the model tells it from '<' by the original text)
//   ">&-" -> ">&1" (the grammar takes the next word for a target)
//   "*);;" -> "*) ;;"; an empty `...` or $( ) or "(x=)"    -> with ""
//   "((a) || b)" -> "( (a) || b)"
// Here-documents:
//   "<<EOF;" -> "<<EOF ;"; <<\EOF -> <<'EOF'; "<<=cut" -> "<<_cut"; without a
//     command -> with ""
//   ';', '&', "&&" and "||" at the end of its line          -> blanks
// Compound commands:
//   "for NAME do", "for NAME in; do" -> "for NAME; do"
//   "} then", "fi fi", "((a)) then", ... -> ';' between the two
//   '!', 'time' and 'coproc' in front of a command          -> blanks
//   "x=$(a) 2>f || b"                 -> "x=$(a); 2>f || b"
// `a``b` -> `a`""`b`; with `old_style`: every `...` -> $(...), or its text
// hidden when it holds a backslash. And basic_edits() with '.' as filler.
bool extended_edits(std::string_view source, Edits& edits, bool old_style);

// True for the words Bash treats as reserved where a command may start. A
// command with such a name in the tree is a construct the grammar misread.
[[nodiscard]] bool is_reserved_word(std::string_view word) noexcept;

// Offsets that the text alone does not tell.
struct KnownEnds {
  std::set<std::uint32_t> comments;  // where the comments end
  std::set<std::uint32_t> tests;     // where the commands [[ ... ]] and ((...)) end
  std::set<std::uint32_t> words;     // where substitutions and arrays end: ')' or '`'
};

// True when Bash can take the word at `offset` for one of the reserved words
// that end or divide a list. It does so only where a command may start, after
// a compound command or after another such word: in "echo fi" it is an
// argument.
[[nodiscard]] bool reserved_word_allowed(std::string_view source, std::size_t offset,
                                         const KnownEnds& ends) noexcept;

// The end of the arithmetic expansion $((...)) at `at`, or 0 when there is
// none or it holds quotes or command substitutions.
[[nodiscard]] std::size_t arithmetic_expansion_end(std::string_view source, std::size_t at);

// True for "((...))" with operands and operators in turn. dash runs the text
// as a command, and Bash fails on it, when it is something else: "((/x))".
[[nodiscard]] bool is_arithmetic_command(std::string_view text);

// The end of the expansion or substitution at `at` ("${x}", "$(cmd)"), or 0
// when it is not certain.
[[nodiscard]] std::size_t expansion_end(std::string_view source, std::size_t at);

// The end of the word at `at`, or 0 when it is not certain. `regex`: the word
// after "=~", which may hold "(a b|c)".
[[nodiscard]] std::size_t word_end(std::string_view source, std::size_t at, bool regex);

// True for a word that starts a compound command: "{", "if", "case", "(", ...
[[nodiscard]] bool starts_compound_command(std::string_view word) noexcept;

// True when `text` begins, after blanks and line continuations, with a
// reserved word that ends or divides a list: then, do, done, fi, else, elif,
// esac, '}'.
[[nodiscard]] bool closing_word_follows(std::string_view text) noexcept;

}  // namespace packguard::analyzers::bash
