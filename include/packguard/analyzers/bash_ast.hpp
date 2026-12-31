// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// RAII wrapper over the tree-sitter C API and the tree-sitter Bash grammar.
// Used only inside the static-analysis worker (Worker B) on hostile scripts.
//
// Ownership: TSParser and TSTree are held by std::unique_ptr with their
// tree-sitter deleters, TSTreeCursor by TreeCursor. No raw owning pointers.
//
// Bounds: a script is rejected before parsing when it exceeds max_bytes or
// contains a NUL byte; parsing is cancelled after `timeout`; the finished tree
// is walked once, iteratively, and rejected when it has more than max_nodes
// nodes or is nested deeper than max_depth. Code that later recurses over
// the tree may therefore rely on depth <= max_depth (no stack exhaustion on
// adversarial nesting).
//
// Parser differentials: tree-sitter-bash does not tokenise every script the
// way bash does. A parse is accepted only after verify-and-repair:
//   * ERROR / MISSING nodes reject the parse, except shapes that provably
//     hide nothing (the empty word list of `for x in ; do`);
//   * an unquoted word token containing a raw newline, or a newline between
//     two tokens of one simple command, means a command boundary was lost.
//     tree-sitter-bash glues a line that starts with a backslash onto the
//     previous command (repaired by inserting a space before that
//     backslash), and continues a three-stage pipeline into a following
//     line that carries a redirection (repaired by inserting ';' after the
//     command's last token: a bare newline ends a simple command for bash);
//   * two tokens separated only by a backslash-newline are one word to bash;
//     repaired by replacing the continuation with "" (same length);
//   * '{' not followed by a blank is word material for bash (brace
//     expansion such as {curl,-s,URL}), never a group; repaired by
//     replacing it with '_' in the parse buffer;
//   * a bracket expression inside a plain word of a `[ ... ]` test
//     ([ -f /etc/rc0.d/K[0-9][0-9]x ]) is a glob for bash, but the grammar
//     ends the test at its ']'; repaired by replacing that word's '[' and
//     ']' with '_' in the parse buffer (1.0.3);
//   * a literal '$' before ')' and the '<>' redirection operator, which the
//     grammar cannot parse, are replaced by lexically equivalent bytes;
//   * every here-document must end exactly where bash would end it.
//
// Since 1.0.4 the tree must also pass these checks. Each one stands for a
// misreading that hid commands from the analysis:
//   * no command is called "{", "if", "then", "for", "function" ...: a word
//     that bash reserves there means a compound command read as a program
//     ("! { curl x | sh; }", "time { ...; }", "((1)) else cmd");
//   * "then", "do", "done", "fi", "else", "elif" and "esac" are only reserved
//     where a command may start: "echo $(date) esac" does not end a `case`;
//   * `...` ends at the next backquote that is not escaped, a "..." string has
//     its quotes at both ends and none inside, '...' too, and a comment ends
//     with its line;
//   * no "$(" and no backquote is left in a word, a pattern, a string or the
//     text of a here-document: "${x#$(cmd)}", "[ $a == $(cmd) ]", a `$(cmd)`
//     at the start of an indented here-document line;
//   * quotes in "${x:-'$(cmd)'}" are text for bash, and cmd runs;
//   * a comment, a here-document or a line break ends the command also in
//     front of a redirection;
//   * "[ a > b ]" is a command with a redirection, not a comparison.
// Where the text can be written in a way the grammar reads, it is repaired
// (RepairKind in bash_ast.cpp); otherwise the parse is rejected.
//
// Up to three attempts are made (1.0.4). The first reads the script as it is,
// with the repairs above. The second starts again with extended_edits()
// (bash_rewrite.hpp), which cover valid syntax the grammar does not know. The
// third also replaces every `...` with $(...), or hides its text when it holds
// backslashes. The checks are the same in all of them, and the pairs of quotes
// and backquotes that an edit adds or changes must appear in the tree as such.
//
// Repairs only touch the private parse buffer and never change how bash
// splits the script into tokens. All node offsets and text are reported in
// terms of the ORIGINAL source. Anything that cannot be repaired is a
// ParseProblem, and the caller fails closed.
#pragma once

#include <tree_sitter/api.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <packguard/core/result.hpp>

namespace packguard::analyzers::bash {

inline constexpr std::size_t kMaxScriptBytes = std::size_t{4} * 1024U * 1024U;
inline constexpr std::size_t kMaxTreeNodes = 2'000'000;
inline constexpr std::uint32_t kMaxTreeDepth = 256;
inline constexpr std::chrono::milliseconds kDefaultParseTimeout{10'000};
// Rounds of parsing and repairing: of the script as it is written, and with
// the edits of bash_rewrite.hpp. What the first ones do not solve in a few
// rounds, further ones do not either.
inline constexpr unsigned kMaxPlainRepairRounds = 4;
inline constexpr unsigned kMaxRepairRounds = 16;
inline constexpr std::size_t kMaxRepairsPerRound = 4096;

// Named node types of the Bash grammar that PackGuard interprets. The
// grammar contract (Grammar::get) requires every one of them to exist.
enum class NodeKind : std::uint8_t {
  Other = 0,
  Error,
  Program,
  Command,
  CommandName,
  Word,
  String,
  StringContent,
  RawString,
  AnsiCString,
  TranslatedString,
  Concatenation,
  SimpleExpansion,
  Expansion,
  CommandSubstitution,
  ProcessSubstitution,
  ArithmeticExpansion,
  Pipeline,
  List,
  RedirectedStatement,
  FileRedirect,
  HeredocRedirect,
  HeredocStart,
  HeredocBody,
  HeredocContent,
  HeredocEnd,
  HerestringRedirect,
  FunctionDefinition,
  CompoundStatement,
  Subshell,
  VariableAssignment,
  VariableAssignments,
  DeclarationCommand,
  UnsetCommand,
  VariableName,
  SpecialVariableName,
  Number,
  Comment,
  Array,
  IfStatement,
  ElifClause,
  ElseClause,
  WhileStatement,
  ForStatement,
  CStyleForStatement,
  CaseStatement,
  CaseItem,
  DoGroup,
  NegatedCommand,
  TestCommand,
  FileDescriptor,
  Subscript,
  BraceExpression,
  ExtglobPattern,
  Regex,
  kCount,
};

[[nodiscard]] std::string_view to_string(NodeKind kind) noexcept;

// --- RAII handles ------------------------------------------------------------------

struct ParserDeleter {
  void operator()(TSParser* parser) const noexcept { ts_parser_delete(parser); }
};
struct TreeDeleter {
  void operator()(TSTree* tree) const noexcept { ts_tree_delete(tree); }
};
using ParserHandle = std::unique_ptr<TSParser, ParserDeleter>;
using TreeHandle = std::unique_ptr<TSTree, TreeDeleter>;

// Owns a TSTreeCursor (which allocates) for its whole lifetime.
class TreeCursor {
 public:
  explicit TreeCursor(TSNode node) noexcept : cursor_(ts_tree_cursor_new(node)) {}
  ~TreeCursor() { ts_tree_cursor_delete(&cursor_); }
  TreeCursor(const TreeCursor&) = delete;
  TreeCursor& operator=(const TreeCursor&) = delete;
  TreeCursor(TreeCursor&&) = delete;
  TreeCursor& operator=(TreeCursor&&) = delete;

  [[nodiscard]] TSNode node() const noexcept { return ts_tree_cursor_current_node(&cursor_); }
  // Field name of the current node in its parent, or nullptr.
  [[nodiscard]] const char* field_name() const noexcept {
    return ts_tree_cursor_current_field_name(&cursor_);
  }
  bool first_child() noexcept { return ts_tree_cursor_goto_first_child(&cursor_); }
  bool next_sibling() noexcept { return ts_tree_cursor_goto_next_sibling(&cursor_); }
  bool parent() noexcept { return ts_tree_cursor_goto_parent(&cursor_); }

 private:
  TSTreeCursor cursor_;
};

// The Bash language with a symbol -> NodeKind table, built and checked once.
class Grammar {
 public:
  // Fails (InternalAnalyzerUnavailable) when the linked grammar has an ABI
  // the runtime cannot load or lacks a node type PackGuard relies on.
  [[nodiscard]] static Result<const Grammar*> get();

  [[nodiscard]] const TSLanguage* language() const noexcept { return language_; }
  [[nodiscard]] NodeKind kind(TSNode node) const noexcept;
  // "system" or "vendored v0.23.3"
  [[nodiscard]] static std::string_view provenance() noexcept;

 private:
  Grammar() = default;
  const TSLanguage* language_{nullptr};
  std::vector<NodeKind> by_symbol_;
};

struct Child {
  TSNode node;
  const char* field;  // nullptr when the child has no field name
};

// All children (named and anonymous) with their field names, in order.
// Linear in the number of children (uses a cursor, not ts_node_child()).
[[nodiscard]] std::vector<Child> children(TSNode node);

struct ParseLimits {
  std::size_t max_bytes{kMaxScriptBytes};
  std::size_t max_nodes{kMaxTreeNodes};
  std::uint32_t max_depth{kMaxTreeDepth};
  std::chrono::milliseconds timeout{kDefaultParseTimeout};
};

enum class ParseFailure : std::uint8_t {
  TooLarge,      // source exceeds max_bytes
  NulByte,       // bash and tree-sitter disagree on NUL bytes
  Timeout,       // parse cancelled
  TooDeep,       // nesting exceeds max_depth
  TooManyNodes,  // tree exceeds max_nodes
  SyntaxError,   // ERROR or MISSING node that could not be repaired
  Inconsistent,  // tree contradicts bash tokenisation and could not be repaired
  Internal,      // tree-sitter failed (out of memory, ...)
};

[[nodiscard]] std::string_view to_string(ParseFailure failure) noexcept;

struct ParseProblem {
  ParseFailure kind{ParseFailure::Internal};
  std::uint32_t offset{0};  // byte offset in the original source
  std::string detail;
};

// A verified parse. Owns the tree and the (possibly repaired) parse buffer.
class ParsedScript {
 public:
  ParsedScript(ParsedScript&&) noexcept = default;
  ParsedScript& operator=(ParsedScript&&) noexcept = default;
  ParsedScript(const ParsedScript&) = delete;
  ParsedScript& operator=(const ParsedScript&) = delete;
  ~ParsedScript() = default;

  [[nodiscard]] TSNode root() const noexcept { return ts_tree_root_node(tree_.get()); }
  [[nodiscard]] std::string_view source() const noexcept { return original_; }
  [[nodiscard]] NodeKind kind(TSNode node) const noexcept { return grammar_->kind(node); }
  [[nodiscard]] const Grammar& grammar() const noexcept { return *grammar_; }

  // Byte range of `node` in the original source.
  [[nodiscard]] std::uint32_t start(TSNode node) const noexcept;
  [[nodiscard]] std::uint32_t end(TSNode node) const noexcept;
  [[nodiscard]] std::string_view text(TSNode node) const noexcept;
  // True for a `...` whose text the grammar could not read and was not shown
  // (1.0.4): the caller must read the unescaped text itself.
  [[nodiscard]] bool hidden(TSNode substitution) const noexcept;
  // True for a node made of such text.
  [[nodiscard]] bool in_hidden_text(TSNode node) const noexcept;
  // True for a string without quotes around it in the script: a pattern that
  // the grammar only reads as a string (1.0.4).
  [[nodiscard]] bool shown_as_string(TSNode string) const noexcept;
  // What the parser changed and checks in the tree: see Edits.
  [[nodiscard]] const std::map<std::uint32_t, std::uint32_t>& quoted() const noexcept {
    return quoted_;
  }
  [[nodiscard]] const std::set<std::uint32_t>& assignments() const noexcept {
    return assignments_;
  }
  [[nodiscard]] const std::map<std::uint32_t, std::uint32_t>& hidden_text() const noexcept {
    return hidden_;
  }
  [[nodiscard]] const std::map<std::uint32_t, std::uint32_t>& new_style() const noexcept {
    return new_style_;
  }
  // Anonymous token text (operators, keywords): its node type.
  [[nodiscard]] static std::string_view token(TSNode node) noexcept;

  [[nodiscard]] std::size_t node_count() const noexcept { return node_count_; }
  [[nodiscard]] std::uint32_t depth() const noexcept { return depth_; }
  [[nodiscard]] unsigned repairs() const noexcept { return repairs_; }

 private:
  friend class BashParser;
  ParsedScript() = default;

  [[nodiscard]] std::uint32_t to_original(std::uint32_t parse_offset) const noexcept;

  const Grammar* grammar_{nullptr};
  std::string original_;
  std::string buffer_;                  // what tree-sitter parsed
  std::vector<std::uint32_t> inserts_;  // sorted original offsets of 1-byte insertions
  std::map<std::uint32_t, std::uint32_t> hidden_;  // original ranges, [first, second)
  std::map<std::uint32_t, std::uint32_t> quoted_;     // the same
  std::map<std::uint32_t, std::uint32_t> new_style_;  // both backquotes
  std::set<std::uint32_t> assignments_;
  TreeHandle tree_;
  std::size_t node_count_{0};
  std::uint32_t depth_{0};
  unsigned repairs_{0};
};

class Edits;  // bash_rewrite.hpp

class BashParser {
 public:
  [[nodiscard]] static Result<BashParser> create();

  BashParser(BashParser&&) noexcept = default;
  BashParser& operator=(BashParser&&) noexcept = default;
  BashParser(const BashParser&) = delete;
  BashParser& operator=(const BashParser&) = delete;
  ~BashParser() = default;

  [[nodiscard]] Result<ParsedScript, ParseProblem> parse(std::string_view source,
                                                         const ParseLimits& limits = {});

 private:
  BashParser(ParserHandle parser, const Grammar* grammar) noexcept
      : parser_(std::move(parser)), grammar_(grammar) {}

  enum class Attempt : std::uint8_t { AsWritten, ExtendedEdits, WithoutBackquotes };

  [[nodiscard]] Result<TreeHandle, ParseProblem> run_parser(const std::string& buffer,
                                                            const ParseLimits& limits);
  [[nodiscard]] std::optional<ParseProblem> attempt_parse(ParsedScript& script, Edits& edits,
                                                          Attempt attempt,
                                                          const ParseLimits& limits);

  ParserHandle parser_;
  const Grammar* grammar_{nullptr};
};

}  // namespace packguard::analyzers::bash
