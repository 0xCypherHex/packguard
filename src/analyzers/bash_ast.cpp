// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>

#include <packguard/analyzers/bash_ast.hpp>
#include <packguard/analyzers/bash_rewrite.hpp>

extern "C" const TSLanguage* tree_sitter_bash(void);

#ifndef PACKGUARD_TREE_SITTER_BASH_SOURCE
#define PACKGUARD_TREE_SITTER_BASH_SOURCE "unknown"
#endif

namespace packguard::analyzers::bash {

namespace {

struct KindName {
  NodeKind kind;
  std::string_view name;
};

constexpr std::array<KindName, static_cast<std::size_t>(NodeKind::kCount) - 2> kKindNames{{
    {NodeKind::Program, "program"},
    {NodeKind::Command, "command"},
    {NodeKind::CommandName, "command_name"},
    {NodeKind::Word, "word"},
    {NodeKind::String, "string"},
    {NodeKind::StringContent, "string_content"},
    {NodeKind::RawString, "raw_string"},
    {NodeKind::AnsiCString, "ansi_c_string"},
    {NodeKind::TranslatedString, "translated_string"},
    {NodeKind::Concatenation, "concatenation"},
    {NodeKind::SimpleExpansion, "simple_expansion"},
    {NodeKind::Expansion, "expansion"},
    {NodeKind::CommandSubstitution, "command_substitution"},
    {NodeKind::ProcessSubstitution, "process_substitution"},
    {NodeKind::ArithmeticExpansion, "arithmetic_expansion"},
    {NodeKind::Pipeline, "pipeline"},
    {NodeKind::List, "list"},
    {NodeKind::RedirectedStatement, "redirected_statement"},
    {NodeKind::FileRedirect, "file_redirect"},
    {NodeKind::HeredocRedirect, "heredoc_redirect"},
    {NodeKind::HeredocStart, "heredoc_start"},
    {NodeKind::HeredocBody, "heredoc_body"},
    {NodeKind::HeredocContent, "heredoc_content"},
    {NodeKind::HeredocEnd, "heredoc_end"},
    {NodeKind::HerestringRedirect, "herestring_redirect"},
    {NodeKind::FunctionDefinition, "function_definition"},
    {NodeKind::CompoundStatement, "compound_statement"},
    {NodeKind::Subshell, "subshell"},
    {NodeKind::VariableAssignment, "variable_assignment"},
    {NodeKind::VariableAssignments, "variable_assignments"},
    {NodeKind::DeclarationCommand, "declaration_command"},
    {NodeKind::UnsetCommand, "unset_command"},
    {NodeKind::VariableName, "variable_name"},
    {NodeKind::SpecialVariableName, "special_variable_name"},
    {NodeKind::Number, "number"},
    {NodeKind::Comment, "comment"},
    {NodeKind::Array, "array"},
    {NodeKind::IfStatement, "if_statement"},
    {NodeKind::ElifClause, "elif_clause"},
    {NodeKind::ElseClause, "else_clause"},
    {NodeKind::WhileStatement, "while_statement"},
    {NodeKind::ForStatement, "for_statement"},
    {NodeKind::CStyleForStatement, "c_style_for_statement"},
    {NodeKind::CaseStatement, "case_statement"},
    {NodeKind::CaseItem, "case_item"},
    {NodeKind::DoGroup, "do_group"},
    {NodeKind::NegatedCommand, "negated_command"},
    {NodeKind::TestCommand, "test_command"},
    {NodeKind::FileDescriptor, "file_descriptor"},
    {NodeKind::Subscript, "subscript"},
    {NodeKind::BraceExpression, "brace_expression"},
    {NodeKind::ExtglobPattern, "extglob_pattern"},
    {NodeKind::Regex, "regex"},
}};

Unexpected<ParseProblem> problem(ParseFailure kind, std::uint32_t offset, std::string detail) {
  return Unexpected<ParseProblem>(ParseProblem{kind, offset, std::move(detail)});
}

// A newline at `i` of `text` is a line continuation when it is preceded by an
// odd number of backslashes.
bool is_continuation(std::string_view text, std::size_t i) noexcept {
  std::size_t backslashes = 0;
  while (backslashes < i && text[i - 1 - backslashes] == '\\') {
    ++backslashes;
  }
  return backslashes % 2 == 1;
}

// First newline in `text` that is not a line continuation.
std::optional<std::size_t> bare_newline(std::string_view text) noexcept {
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '\n' && !is_continuation(text, i)) {
      return i;
    }
  }
  return std::nullopt;
}

// After the bare newline at `i`, skip blank lines; if the next line starts
// with a backslash in column 0, return its index (the place where
// tree-sitter-bash loses the command boundary).
std::optional<std::size_t> column0_backslash_after(std::string_view text, std::size_t i) noexcept {
  std::size_t last_newline = i;
  std::size_t j = i + 1;
  while (j < text.size() && (text[j] == '\n' || text[j] == ' ' || text[j] == '\t')) {
    if (text[j] == '\n') {
      last_newline = j;
    }
    ++j;
  }
  const std::size_t candidate = last_newline + 1;
  if (candidate < text.size() && text[candidate] == '\\') {
    return candidate;
  }
  return std::nullopt;
}

bool is_space(char c) noexcept {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

bool is_operator_char(char c) noexcept {
  return std::string_view("|&;<>()").find(c) != std::string_view::npos;
}

// Characters of an unquoted word that need no further interpretation by bash
// besides pathname expansion: no quotes, '$', '`', '\\' or brace expansion.
bool is_plain_word_char(char c) noexcept {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
         std::string_view("._/+-,:=@%~^!*?#[]").find(c) != std::string_view::npos;
}

// How bash treats two tokens that the grammar split at a backslash-newline.
enum class Join : std::uint8_t { Separate, Concatenate, Ambiguous };

Join classify_join(char left, char right) noexcept {
  if (left == '$' || left == '`') {
    return Join::Ambiguous;  // "$\\\n{x}" is the expansion ${x}
  }
  const bool lop = is_operator_char(left);
  const bool rop = is_operator_char(right);
  if (lop && rop) {
    return Join::Ambiguous;  // "|\\\n|" is "||", "<\\\n<" is "<<"
  }
  if (lop || rop) {
    return Join::Separate;  // an operator next to a word stays two tokens
  }
  return Join::Concatenate;  // plain word material: one word for bash
}

// Quote removal on a here-document delimiter word.
std::string heredoc_delimiter(std::string_view raw) {
  std::string out;
  for (std::size_t i = 0; i < raw.size(); ++i) {
    const char c = raw[i];
    if (c == '\'') {
      const std::size_t close = raw.find('\'', i + 1);
      const std::size_t stop = close == std::string_view::npos ? raw.size() : close;
      out.append(raw.substr(i + 1, stop - i - 1));
      i = stop;
    } else if (c == '"') {
      std::size_t j = i + 1;
      for (; j < raw.size() && raw[j] != '"'; ++j) {
        if (raw[j] == '\\' && j + 1 < raw.size() &&
            (raw[j + 1] == '\\' || raw[j + 1] == '"' || raw[j + 1] == '$' || raw[j + 1] == '`')) {
          ++j;
        }
        out.push_back(raw[j]);
      }
      i = j;
    } else if (c == '\\' && i + 1 < raw.size()) {
      out.push_back(raw[++i]);
    } else {
      out.push_back(c);
    }
  }
  return out;
}

std::string_view strip_leading_tabs(std::string_view s) noexcept {
  const std::size_t n = s.find_first_not_of('\t');
  return n == std::string_view::npos ? std::string_view{} : s.substr(n);
}

std::string clip(std::string_view s, std::size_t max = 80) {
  std::string out(s.substr(0, max));
  for (char& c : out) {
    if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f) {
      c = ' ';
    }
  }
  return out;
}

enum class RepairKind : std::uint8_t {
  InsertSpace,        // ' ' before a column-0 backslash
  InsertSemicolon,    // ';' where a newline ends a simple command for bash, or where a
                      // command ends without a separator the grammar asks for
  EndAssignment,      // ';' between an assignment and what the grammar takes for a part of
                      // its command (1.0.4)
  JoinContinuation,   // backslash-newline -> ""
  NeutralizeBrace,    // '{' that is word material for bash -> '_'
  NeutralizeBracket,  // '[' or ']' inside a word of a `[ ... ]` test -> '_' (1.0.3)
  HideOldStyle,       // the text of `...` -> '_' up to `end`: read separately (1.0.4)
  NewStyle,           // `...` -> $(...): the backquotes are at `offset` and `end` (1.0.4)
  BraceName,          // "$name" -> "${name}": the name starts at `offset` (1.0.4)
  PlainOperand,       // the operator of ${x#word} -> '-': the grammar reads the word of
                      // ${x-word} piece by piece (1.0.4)
  LiteralDollar,      // '$' that starts no expansion -> '.' (1.0.4)
  CopyDescriptor,     // the '-' of ">&-" -> '1' (1.0.4)
  HeredocText,        // a blank in front of "$(" in a here-document -> '.' (1.0.4)
};

struct Repair {
  RepairKind kind;
  std::uint32_t offset;  // original offset
  std::uint32_t end{0};
};

struct Verification {
  std::size_t nodes{0};
  std::uint32_t depth{0};
  std::optional<ParseProblem> fatal;          // limits: never repaired
  std::optional<ParseProblem> syntax;         // first ERROR/MISSING
  std::optional<ParseProblem> inconsistency;  // first unrepairable inconsistency
  std::vector<Repair> repairs;
};

}  // namespace

std::string_view to_string(NodeKind kind) noexcept {
  if (kind == NodeKind::Error) {
    return "ERROR";
  }
  for (const KindName& k : kKindNames) {
    if (k.kind == kind) {
      return k.name;
    }
  }
  return "other";
}

std::string_view to_string(ParseFailure failure) noexcept {
  switch (failure) {
    case ParseFailure::TooLarge:
      return "too_large";
    case ParseFailure::NulByte:
      return "nul_byte";
    case ParseFailure::Timeout:
      return "timeout";
    case ParseFailure::TooDeep:
      return "too_deep";
    case ParseFailure::TooManyNodes:
      return "too_many_nodes";
    case ParseFailure::SyntaxError:
      return "syntax_error";
    case ParseFailure::Inconsistent:
      return "inconsistent";
    case ParseFailure::Internal:
      return "internal";
  }
  return "invalid";
}

// --- Grammar ----------------------------------------------------------------------

Result<const Grammar*> Grammar::get() {
  static const Result<const Grammar*> instance = []() -> Result<const Grammar*> {
    static Grammar grammar;
    const TSLanguage* language = tree_sitter_bash();
    if (language == nullptr) {
      return fail(ErrorCode::InternalAnalyzerUnavailable, "the Bash grammar is unavailable");
    }
    const ParserHandle probe{ts_parser_new()};
    if (!probe) {
      return fail(ErrorCode::InternalAnalyzerUnavailable, "ts_parser_new failed");
    }
    if (!ts_parser_set_language(probe.get(), language)) {
      return fail(ErrorCode::InternalAnalyzerUnavailable,
                  "the linked Bash grammar uses a language ABI this tree-sitter runtime cannot "
                  "load (runtime supports " +
                      std::to_string(TREE_SITTER_MIN_COMPATIBLE_LANGUAGE_VERSION) + "-" +
                      std::to_string(TREE_SITTER_LANGUAGE_VERSION) + ")");
    }
    const std::uint32_t count = ts_language_symbol_count(language);
    grammar.language_ = language;
    grammar.by_symbol_.assign(count, NodeKind::Other);
    std::array<bool, static_cast<std::size_t>(NodeKind::kCount)> seen{};
    for (std::uint32_t s = 0; s < count && s <= 0xffffU; ++s) {
      const auto symbol = static_cast<TSSymbol>(s);
      if (ts_language_symbol_type(language, symbol) != TSSymbolTypeRegular) {
        continue;
      }
      const char* name = ts_language_symbol_name(language, symbol);
      if (name == nullptr) {
        continue;
      }
      const std::string_view n{name};
      for (const KindName& k : kKindNames) {
        if (k.name == n) {
          grammar.by_symbol_[s] = k.kind;
          seen[static_cast<std::size_t>(k.kind)] = true;
        }
      }
    }
    for (const KindName& k : kKindNames) {
      if (!seen[static_cast<std::size_t>(k.kind)]) {
        return fail(ErrorCode::InternalAnalyzerUnavailable,
                    "the linked Bash grammar lacks the node type '" + std::string(k.name) +
                        "' that the script analyzer relies on");
      }
    }
    return &grammar;
  }();
  return instance;
}

NodeKind Grammar::kind(TSNode node) const noexcept {
  if (ts_node_is_null(node)) {
    return NodeKind::Other;
  }
  const TSSymbol symbol = ts_node_symbol(node);
  if (symbol < by_symbol_.size()) {
    const NodeKind k = by_symbol_[symbol];
    if (k != NodeKind::Other) {
      return k;
    }
  }
  if (ts_node_is_named(node)) {
    const char* type = ts_node_type(node);
    if (symbol == static_cast<TSSymbol>(-1) ||
        (type != nullptr && std::strcmp(type, "ERROR") == 0)) {
      return NodeKind::Error;
    }
  }
  return NodeKind::Other;
}

std::string_view Grammar::provenance() noexcept {
  return PACKGUARD_TREE_SITTER_BASH_SOURCE;
}

std::vector<Child> children(TSNode node) {
  std::vector<Child> out;
  out.reserve(ts_node_child_count(node));
  TreeCursor cursor(node);
  if (cursor.first_child()) {
    do {
      out.push_back(Child{cursor.node(), cursor.field_name()});
    } while (cursor.next_sibling());
  }
  return out;
}

// --- ParsedScript -----------------------------------------------------------------

std::uint32_t ParsedScript::to_original(std::uint32_t parse_offset) const noexcept {
  // Insertion k sits at inserts_[k] + k in the parse buffer.
  std::size_t lo = 0;
  std::size_t hi = inserts_.size();
  while (lo < hi) {
    const std::size_t mid = lo + (hi - lo) / 2;
    if (static_cast<std::size_t>(inserts_[mid]) + mid < parse_offset) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  const std::size_t original = parse_offset - lo;
  return static_cast<std::uint32_t>(std::min(original, original_.size()));
}

std::uint32_t ParsedScript::start(TSNode node) const noexcept {
  std::uint32_t at = to_original(ts_node_start_byte(node));
  // In a string the grammar takes the blanks in front of `...` for a part of
  // it (1.0.4).
  if (kind(node) == NodeKind::CommandSubstitution) {
    while (at < original_.size() && is_space(original_[at])) {
      ++at;
    }
  }
  return at;
}

std::uint32_t ParsedScript::end(TSNode node) const noexcept {
  return to_original(ts_node_end_byte(node));
}

std::string_view ParsedScript::text(TSNode node) const noexcept {
  const std::uint32_t s = start(node);
  const std::uint32_t e = end(node);
  if (e <= s) {
    return {};
  }
  return std::string_view(original_).substr(s, e - s);
}

bool ParsedScript::hidden(TSNode substitution) const noexcept {
  return hidden_.count(start(substitution) + 1) != 0;
}

bool ParsedScript::in_hidden_text(TSNode node) const noexcept {
  if (hidden_.empty()) {
    return false;
  }
  const std::uint32_t at = start(node);
  const auto after = hidden_.upper_bound(at);
  return after != hidden_.begin() && at < std::prev(after)->second;
}

bool ParsedScript::shown_as_string(TSNode string) const noexcept {
  const auto it = quoted_.find(start(string));
  return it != quoted_.end() && it->second == end(string);
}

std::string_view ParsedScript::token(TSNode node) noexcept {
  const char* type = ts_node_type(node);
  return type == nullptr ? std::string_view{} : std::string_view{type};
}

// --- BashParser -------------------------------------------------------------------

namespace {

#if defined(PACKGUARD_TS_HAVE_PARSE_WITH_OPTIONS)
struct ParseProgress {
  std::chrono::steady_clock::time_point deadline;
  bool expired{false};
};

bool parse_progress(TSParseState* state) {
  auto* progress = static_cast<ParseProgress*>(state->payload);
  if (std::chrono::steady_clock::now() >= progress->deadline) {
    progress->expired = true;
    return true;  // cancel
  }
  return false;
}

const char* read_buffer(void* payload, std::uint32_t byte_index, TSPoint /*position*/,
                        std::uint32_t* bytes_read) {
  const auto* buffer = static_cast<const std::string*>(payload);
  if (byte_index >= buffer->size()) {
    *bytes_read = 0;
    return "";
  }
  *bytes_read = static_cast<std::uint32_t>(buffer->size() - byte_index);
  return buffer->data() + byte_index;
}
#endif

// Verifies a tree against the bash tokenisation rules listed in the header.
class Verifier {
 public:
  Verifier(const ParsedScript& script, const ParseLimits& limits) : s_(script), limits_(limits) {
    for (const auto& [begin, end] : script.quoted()) {
      unseen_.insert(unseen_.end(), begin);
    }
    open_assignments_ = script.assignments();
    pairs_ = script.new_style();
    for (const auto& [begin, end] : script.hidden_text()) {
      pairs_[begin - 1] = end;
    }
  }

  Verification run() {
    walk();
    if (v_.fatal.has_value()) {
      return std::move(v_);
    }
    // Two backquotes only belong together when the tree shows a substitution
    // between them; the model reads the text that was hidden from there. The
    // quotes added around a word must be quotes for the grammar.
    if (!v_.inconsistency.has_value() && !pairs_.empty()) {
      v_.inconsistency = ParseProblem{ParseFailure::Inconsistent, pairs_.begin()->first,
                                      "a command substitution that is not in the syntax tree"};
    } else if (!v_.inconsistency.has_value() && !unseen_.empty()) {
      v_.inconsistency = ParseProblem{ParseFailure::Inconsistent, *unseen_.begin(),
                                      "a pattern that is not in the syntax tree"};
    } else if (!v_.inconsistency.has_value() && !open_assignments_.empty()) {
      v_.inconsistency = ParseProblem{ParseFailure::Inconsistent, *open_assignments_.begin(),
                                      "an assignment that is not in the syntax tree"};
    }
    if (v_.syntax.has_value() || v_.inconsistency.has_value()) {
      // "`" both opens and closes: with "$(" and ")" the grammar has fewer
      // readings to follow, and it gives up when there are too many.
      for (const auto& [at, end] : old_style_) {
        add_repair(RepairKind::NewStyle, at, end);
      }
    }
    return std::move(v_);
  }

 private:
  struct Ancestor {
    TSNode node;
    NodeKind kind;
  };

  void walk() {
    TreeCursor cursor(s_.root());
    std::uint32_t depth = 0;
    if (!visit(cursor.node(), 0)) {
      return;
    }
    for (;;) {
      if (cursor.first_child()) {
        ++depth;
        if (!visit(cursor.node(), depth)) {
          return;
        }
        continue;
      }
      for (;;) {
        if (cursor.next_sibling()) {
          if (!visit(cursor.node(), depth)) {
            return;
          }
          break;
        }
        if (!cursor.parent()) {
          return;
        }
        --depth;
      }
    }
  }

  // Returns false to stop the walk (a limit was exceeded).
  bool visit(TSNode node, std::uint32_t depth) {
    ++v_.nodes;
    v_.depth = std::max(v_.depth, depth);
    if (v_.nodes > limits_.max_nodes) {
      v_.fatal =
          ParseProblem{ParseFailure::TooManyNodes, s_.start(node),
                       "syntax tree exceeds " + std::to_string(limits_.max_nodes) + " nodes"};
      return false;
    }
    if (depth > limits_.max_depth) {
      v_.fatal = ParseProblem{ParseFailure::TooDeep, s_.start(node),
                              "nesting depth exceeds " + std::to_string(limits_.max_depth)};
      return false;
    }
    path_.resize(depth);
    path_.push_back(Ancestor{node, s_.kind(node)});
    if (s_.in_hidden_text(node) && !ts_node_is_missing(node) && s_.kind(node) != NodeKind::Error) {
      return true;  // read separately, by the script model
    }
    if (ts_node_is_missing(node)) {
      // "( ... )}" is accepted by bash (the ')' operator ends the list), but
      // the grammar wants ';' before '}'. The ';' it is missing is neutral.
      if (ParsedScript::token(node) == ";" &&
          (closes_after_paren(s_.start(node)) || separators_.count(s_.start(node)) != 0)) {
        add_repair(RepairKind::InsertSemicolon, s_.start(node));
        return true;
      }
      hide_old_style();
      note_syntax(node, "missing '" + std::string(ParsedScript::token(node)) + "'");
      return true;
    }
    switch (s_.kind(node)) {
      case NodeKind::Error:
        if (!benign_error(node)) {
          for (const Child& c : children(node)) {
            if (ends_before_closing_word(c.node)) {
              add_repair(RepairKind::InsertSemicolon, s_.end(c.node));
            }
          }
          hide_old_style();
          note_syntax(node, "unparsable shell syntax near '" + clip(s_.text(node), 40) + "'");
        }
        break;
      case NodeKind::Regex:
        check_pattern(node);
        check_pattern_end(node);
        break;
      case NodeKind::Word:
      case NodeKind::ExtglobPattern:
      case NodeKind::Number:
        check_pattern(node);
        // The operand of ${VAR:+...} may legitimately span lines.
        if (!inside(NodeKind::Expansion)) {
          check_token(node);
        }
        break;
      case NodeKind::VariableName:
        check_variable_name(node, inside(NodeKind::ArithmeticExpansion) ||
                                      inside(NodeKind::TestCommand) ||
                                      inside(NodeKind::CStyleForStatement));
        break;
      case NodeKind::Command:
        check_command(node);
        check_command_name(node);
        break;
      case NodeKind::Other:
        if (!ts_node_is_named(node)) {
          check_operator(node);
        }
        break;
      case NodeKind::FileRedirect:
        check_closed_descriptor(node);
        check_redirected(node);
        break;
      case NodeKind::RedirectedStatement:
      case NodeKind::HerestringRedirect:
      case NodeKind::FunctionDefinition:
        check_redirected(node);
        break;
      case NodeKind::VariableAssignment:
        if (parent_kind() != NodeKind::Command) {
          open_assignments_.erase(s_.end(node));
        }
        break;
      case NodeKind::String:
        check_string(node);
        break;
      case NodeKind::StringContent:
        check_string_content(node);
        break;
      case NodeKind::RawString:
        check_raw_string(node);
        check_quotes_in_expansion(node);
        break;
      case NodeKind::AnsiCString:
        check_quotes_in_expansion(node);
        break;
      case NodeKind::CommandSubstitution:
        check_old_style(node);
        break;
      case NodeKind::Comment:
        ends_.comments.insert(s_.end(node));
        if (s_.text(node).find('\n') != std::string_view::npos) {
          note_inconsistency(s_.start(node), "a comment ends with its line for bash");
        }
        literal_text(s_.start(node), s_.end(node));
        break;
      case NodeKind::HeredocBody:
        check_heredoc_text(node);
        break;
      case NodeKind::HeredocRedirect:
        check_heredoc(node);
        break;
      case NodeKind::CompoundStatement:
        check_brace_group(node);
        break;
      case NodeKind::TestCommand:
        if (const std::string_view test = s_.text(node);
            test.ends_with("]]") || test.ends_with("))")) {
          ends_.tests.insert(s_.end(node));
        }
        if (s_.text(node).starts_with("((") && !is_arithmetic_command(s_.text(node))) {
          add_repair(RepairKind::InsertSpace, s_.start(node) + 1);  // "( (/x))"
        }
        check_test_brackets(node);
        break;
      default:
        break;
    }
    switch (s_.kind(node)) {
      case NodeKind::CommandSubstitution:
      case NodeKind::ProcessSubstitution:
      case NodeKind::ArithmeticExpansion:
      case NodeKind::Array:
      case NodeKind::ExtglobPattern:
        if (!s_.text(node).starts_with("((")) {  // an arithmetic command
          ends_.words.insert(s_.end(node));
        }
        break;
      default:
        break;
    }
    if (s_.kind(node) != NodeKind::HeredocBody && s_.kind(node) != NodeKind::HeredocRedirect &&
        s_.kind(node) != NodeKind::Comment && ts_node_child_count(node) > 1) {
      check_continuations(node);
    }
    if (ts_node_has_error(node) && s_.kind(node) != NodeKind::Error) {
      find_separators(node);
    }
    return true;
  }

  // The ';' the grammar misses between a compound command and the reserved
  // word after it. (Asked of the parent: the position of an empty node does
  // not lead back to it.)
  void find_separators(TSNode node) {
    const auto kids = children(node);
    for (std::size_t k = 0; k + 1 < kids.size(); ++k) {
      if (ts_node_is_missing(kids[k + 1].node) &&
          ParsedScript::token(kids[k + 1].node) == ";" &&
          ends_before_closing_word(kids[k].node)) {
        separators_.insert(s_.start(kids[k + 1].node));
      }
    }
  }

  // A variable name is [A-Za-z_][A-Za-z0-9_]* or a positional parameter.
  // The grammar accepts "$\<newline>" as the expansion of a variable named
  // "\<newline>", while bash removes the line continuation first, so that
  // "$", backslash, newline, "{x}" is ${x}; any such name means the tree is
  // not what bash runs. In arithmetic a word that starts with a digit is a
  // number ("0x1F", "0x" in front of "$id") and never names a command.
  void check_variable_name(TSNode node, bool arithmetic) {
    std::string_view name = s_.text(node);
    const std::uint32_t start = s_.start(node);
    // The grammar attaches a line continuation that follows a name to the
    // name token ("$pkgver\<newline>  -DX"). Bash removes the continuation
    // and keeps reading the name, so this is the same name only when the
    // next line starts with a blank; a space before the backslash then
    // states the same word boundary for the grammar.
    const bool continued = name.size() >= 2 && name.ends_with("\\\n");
    if (continued) {
      name.remove_suffix(2);
    }
    const auto is_alpha = [](char c) {
      return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
    };
    const auto is_digit = [](char c) { return c >= '0' && c <= '9'; };
    bool valid = !name.empty();
    if (valid && is_alpha(name.front())) {
      valid =
          std::all_of(name.begin(), name.end(), [&](char c) { return is_alpha(c) || is_digit(c); });
    } else if (valid) {
      valid = is_digit(name.front()) &&
              std::all_of(name.begin(), name.end(),
                          [&](char c) { return is_digit(c) || (arithmetic && is_alpha(c)); });
    }
    if (!valid) {
      note_inconsistency(start,
                         "'" + clip(s_.text(node), 40) + "' is not a variable name for bash");
      return;
    }
    if (continued) {
      const std::string_view src = s_.source();
      const std::uint32_t end = s_.end(node);
      const char next = end < src.size() ? src[end] : '\n';
      if (next == ' ' || next == '\t' || next == '\n') {
        add_repair(RepairKind::InsertSpace, start + static_cast<std::uint32_t>(name.size()));
      } else {
        note_inconsistency(start + static_cast<std::uint32_t>(name.size()),
                           "a line continuation joins the variable name '" + clip(name, 40) +
                               "' with the next line for bash");
      }
    }
  }

  // The node that contains the current one (of kind Other for the root).
  NodeKind parent_kind() const {
    return path_.size() < 2 ? NodeKind::Other : path_[path_.size() - 2].kind;
  }

  // True when a node of this kind contains the current one.
  bool inside(NodeKind kind) const {
    return path_.size() > 1 && std::any_of(path_.begin(), path_.end() - 1,
                                           [&](const Ancestor& a) { return a.kind == kind; });
  }

  // True for the current node or one that contains it: `...`.
  bool is_old_style(const Ancestor& a) const {
    return a.kind == NodeKind::CommandSubstitution && s_.text(a.node).starts_with('`');
  }

  // True when `offset` sits between a ')' and a '}' (only blanks between).
  bool closes_after_paren(std::uint32_t offset) const {
    const std::string_view src = s_.source();
    std::size_t before = offset;
    while (before > 0 && is_space(src[before - 1])) {
      --before;
    }
    std::size_t after = offset;
    while (after < src.size() && is_space(src[after])) {
      ++after;
    }
    return before > 0 && src[before - 1] == ')' && after < src.size() && src[after] == '}';
  }

  // True when `node` ends with a compound command (its ')', '}', "fi",
  // "done" or "esac") and a reserved word follows: "( a ) then", "fi }".
  // Bash needs no separator there, the grammar does (1.0.4).
  bool ends_before_closing_word(TSNode node) const {
    if (ts_node_is_null(node)) {
      return false;
    }
    const std::uint32_t end = s_.end(node);
    const std::string_view src = s_.source();
    if (end == 0 || !(closing_word_follows(src.substr(end)) ||
                      (src[end - 1] == ')' &&
                       closing_word_follows(" " + std::string(src.substr(end, 8)))))) {
      return false;
    }
    for (unsigned level = 0; level < limits_.max_depth; ++level) {
      switch (s_.kind(node)) {
        case NodeKind::Subshell:
        case NodeKind::CompoundStatement:
        case NodeKind::IfStatement:
        case NodeKind::WhileStatement:
        case NodeKind::ForStatement:
        case NodeKind::CStyleForStatement:
        case NodeKind::CaseStatement:
        case NodeKind::FunctionDefinition:
          return true;
        case NodeKind::TestCommand:  // "[[ ... ]]" and "((...))", not "[ ... ]"
          return s_.text(node).ends_with("]]") || s_.text(node).ends_with("))");
        case NodeKind::List:
        case NodeKind::Pipeline:
        case NodeKind::NegatedCommand:
          break;
        default:
          return false;
      }
      const std::uint32_t count = ts_node_named_child_count(node);
      if (count == 0) {
        return false;
      }
      node = ts_node_named_child(node, count - 1);
      if (s_.end(node) != end) {
        return false;
      }
    }
    return false;
  }

  // The backquote that ends the `...` that opens at `at`: the next one that is
  // not escaped. Quotes and comments inside do not matter.
  std::optional<std::uint32_t> closing_backquote(std::uint32_t at) const {
    return at < s_.source().size() && s_.source()[at] == '`' ? next_backquote(at + 1)
                                                             : std::nullopt;
  }

  std::optional<std::uint32_t> next_backquote(std::uint32_t from) const {
    const std::string_view src = s_.source();
    for (std::uint32_t i = from; i < src.size(); ++i) {
      if (src[i] == '\\') {
        ++i;
      } else if (src[i] == '`') {
        return i;
      }
    }
    return std::nullopt;
  }

  // Asks for the `...` at `at` to be written as $(...), which the grammar
  // reads in every place.
  void modernize(std::uint32_t at) {
    if (at < modern_until_) {
      return;  // inside the last one, or the backquote that ends it
    }
    if (const auto end = closing_backquote(at); end.has_value()) {
      add_repair(RepairKind::NewStyle, at, *end);
      modern_until_ = *end + 1;
    }
  }

  // The shell removes one level of backslashes from the text of `...` before
  // it reads it, so `echo \"a (b)\"` inside double quotes is not what the
  // grammar sees. The script model reads such text separately, the way the
  // shell does; when the grammar fails inside it, it need not read it at all.
  void hide_old_style() {
    for (auto a = path_.rbegin(); a != path_.rend(); ++a) {
      if (a->kind != NodeKind::CommandSubstitution) {
        continue;
      }
      const std::uint32_t at = s_.start(a->node);
      const auto end = closing_backquote(at);
      if (end.has_value() && *end + 1 == s_.end(a->node) &&
          s_.text(a->node).find('\\') != std::string_view::npos) {
        add_repair(RepairKind::HideOldStyle, at + 1, *end);
        return;
      }
    }
  }

  // Bash never runs a program called "{", "if" or "fi" where a command may
  // start: the word is reserved there. A command of that name means that the
  // grammar misread a compound command ("! { curl x | sh; }" as the program
  // "{" with the arguments "curl" and "x") and what it runs is not in the
  // tree (1.0.4).
  void check_command_name(TSNode node) {
    const auto kids = children(node);
    for (std::size_t k = 0; k < kids.size(); ++k) {
      if (s_.kind(kids[k].node) != NodeKind::CommandName) {
        continue;
      }
      // "{ {" and "} }" are one word for the grammar.
      std::string_view name = s_.text(kids[k].node);
      if (name.starts_with("((") && name.ends_with("))")) {
        // "((a)) else cmd": an arithmetic command has no arguments.
        const std::uint32_t end = s_.end(kids[k].node);
        for (std::size_t a = k + 1; a < kids.size(); ++a) {
          if (words_touch(kids[a].node, kids[a].node)) {
            if (closing_word_follows(s_.source().substr(end))) {
              add_repair(RepairKind::InsertSemicolon, end);
            } else {
              note_inconsistency(end, "words after an arithmetic command");
            }
            return;
          }
        }
        return;
      }
      name = name.substr(0, name.find_first_of(" \t\\"));
      if (is_reserved_word(name)) {
        note_inconsistency(s_.start(kids[k].node),
                           "'" + std::string(name) +
                               "' starts or ends a compound command for bash, it is not a program");
      } else if (name == "time" || name == "coproc") {
        // Reserved words too; dash runs them as programs, which is why the
        // name alone is accepted.
        for (std::size_t a = k + 1; a < kids.size() && a < k + 4; ++a) {
          if (starts_compound_command(s_.text(kids[a].node))) {
            note_inconsistency(s_.start(kids[a].node),
                               "'" + std::string(name) + "' is followed by a compound command");
            break;
          }
        }
      }
      return;
    }
  }

  // Inside `...` the next backquote ends the substitution; the grammar lets
  // another one start there (1.0.4).
  void check_old_style(TSNode node) {
    const std::string_view text = s_.text(node);
    if (text.starts_with("$`")) {
      // The grammar has a token "$`"; for Bash the '$' is a character.
      add_repair(RepairKind::LiteralDollar, s_.start(node));
      return;
    }
    if (!text.starts_with('`')) {
      return;
    }
    if (modernize_enclosing()) {
      note_inconsistency(s_.start(node), "a backquote ends the substitution for bash");
      return;
    }
    const auto end = closing_backquote(s_.start(node));
    if (!end.has_value() || *end + 1 != s_.end(node)) {
      // "`a` `b` `c`" read as one substitution around the others.
      std::optional<std::uint32_t> at = s_.start(node);
      while (at.has_value() && *at < s_.end(node) && v_.repairs.size() <= kMaxRepairsPerRound) {
        modernize(*at);
        const auto close = closing_backquote(*at);
        at = close.has_value() ? next_backquote(*close + 1) : std::nullopt;
      }
      note_inconsistency(s_.start(node), "a command substitution ends elsewhere for bash");
      return;
    }
    if (const auto pair = pairs_.find(s_.start(node));
        pair != pairs_.end() && pair->second == *end) {
      pairs_.erase(pair);
    } else if (old_style_.size() <= kMaxRepairsPerRound) {
      old_style_.emplace_back(s_.start(node), *end);
    }
  }

  // Words shown as a quoted string that are inside literal text: the quotes
  // are literal there too.
  void literal_text(std::uint32_t begin, std::uint32_t end) {
    unseen_.erase(unseen_.lower_bound(begin), unseen_.lower_bound(end));
    open_assignments_.erase(open_assignments_.lower_bound(begin),
                            open_assignments_.upper_bound(end));
    for (auto it = pairs_.lower_bound(begin); it != pairs_.end() && it->first < end;) {
      it = it->second < end ? pairs_.erase(it) : std::next(it);
    }
  }

  void check_heredoc_text(TSNode node) {
    std::uint32_t at = s_.start(node);
    for (const Child& c : children(node)) {
      if (s_.kind(c.node) == NodeKind::CommandSubstitution) {
        literal_text(at, s_.start(c.node));
        at = s_.end(c.node);
      }
    }
    literal_text(at, s_.end(node));
  }

  // '...' ends at the next quote; the edits may have removed it (1.0.4).
  void check_raw_string(TSNode node) {
    const std::string_view text = s_.text(node);
    if (text.size() < 2 || text.front() != '\'' || text.find('\'', 1) != text.size() - 1) {
      note_inconsistency(s_.start(node), "a quoted string ends elsewhere for bash");
      return;
    }
    literal_text(s_.start(node), s_.end(node));
  }

  // "..." starts and ends with a quote, except the words that the edits show
  // as strings and the empty strings they add (1.0.4).
  void check_string(TSNode node) {
    if (s_.shown_as_string(node)) {
      unseen_.erase(s_.start(node));
      return;
    }
    const std::string_view text = s_.text(node);
    const bool added = text.empty() || text == "\\\n";
    if (!added && (text.size() < 2 || !(text.starts_with('"') || text.starts_with("$\"")) ||
                   text.back() != '"')) {
      note_inconsistency(s_.start(node), "a quoted string ends elsewhere for bash");
    }
  }

  // A quote or a substitution that the grammar took for text (1.0.4).
  void check_string_content(TSNode node) {
    // In a word shown as a string the quotes are text for the grammar.
    const bool own_quotes = path_.size() > 1 &&
                            path_[path_.size() - 2].kind == NodeKind::String &&
                            s_.shown_as_string(path_[path_.size() - 2].node);
    open_assignments_.erase(open_assignments_.lower_bound(s_.start(node)),
                            open_assignments_.upper_bound(s_.end(node)));
    const std::string_view text = s_.text(node);
    for (std::size_t i = 0; i < text.size(); ++i) {
      if (text[i] == '\\') {
        ++i;
      } else if ((text[i] == '"' && !own_quotes) || text[i] == '`' ||
                 (text[i] == '$' && i + 1 < text.size() && text[i + 1] == '(')) {
        note_inconsistency(s_.start(node) + static_cast<std::uint32_t>(i),
                           "a quote or a command substitution is read as text");
        return;
      }
    }
  }

  // "${x:-'$(cmd)'}": inside double quotes and in a here-document these
  // quotes are text, and cmd runs; the grammar shows a quoted string (1.0.4).
  void check_quotes_in_expansion(TSNode node) {
    if (s_.text(node).substr(1).find('`') == std::string_view::npos &&
        s_.text(node).substr(1).find("$(") == std::string_view::npos) {
      return;
    }
    for (std::size_t k = path_.size() - 1; k > 0; --k) {
      const NodeKind kind = path_[k - 1].kind;
      if (kind == NodeKind::String || kind == NodeKind::HeredocBody) {
        note_inconsistency(s_.start(node), "a command substitution between quotes that are text");
        return;
      }
      if (kind != NodeKind::Expansion && kind != NodeKind::Concatenation) {
        return;
      }
    }
  }

  // Rewrites the outermost `...` around the current node; false without one.
  bool modernize_enclosing() {
    const auto outermost = std::find_if(path_.begin(), path_.end() - 1,
                                        [&](const Ancestor& a) { return is_old_style(a); });
    if (outermost == path_.end() - 1) {
      return false;
    }
    modernize(s_.start(outermost->node));
    return true;
  }

  void check_operator(TSNode node) {
    const std::string_view token = ParsedScript::token(node);
    if (token == "$") {
      if (parent_kind() != NodeKind::SimpleExpansion) {
        check_literal_dollar(node);
      }
      return;
    }
    if (token == "<" || token == ">" || token == "<=" || token == ">=") {
      check_test_operator();
      return;
    }
    if (token == "``" && inside(NodeKind::CommandSubstitution)) {
      // `a``b` are two substitutions; the grammar has a token "``".
      modernize_enclosing();
      note_inconsistency(s_.start(node),
                         "two adjacent command substitutions are read as one");
      return;
    }
    // "$(case x in a) echo esac;; b) cmd;; esac)": the first "esac" is an
    // argument, but the grammar ends the command there and takes the rest for
    // text (1.0.4).
    if ((token == "then" || token == "do" || token == "done" || token == "fi" ||
         token == "else" || token == "elif" || token == "esac") &&
        (!reserved_word_allowed(s_.source(), s_.start(node), ends_) ||
         (token == "esac" && follows_other_in(node)))) {
      note_inconsistency(s_.start(node),
                         "'" + std::string(token) + "' is an argument here for bash");
    }
  }

  // "[ a > b ]" writes to the file b: '[' is a command, and only "[[" has
  // these operators (1.0.4).
  void check_test_operator() {
    for (std::size_t k = path_.size() - 1; k > 0; --k) {
      const Ancestor& a = path_[k - 1];
      if (a.kind == NodeKind::TestCommand) {
        const std::string_view text = s_.text(a.node);
        if (text.starts_with('[') && !text.starts_with("[[")) {
          add_repair(RepairKind::NeutralizeBracket, s_.start(a.node));
        }
        return;
      }
      if (a.kind != NodeKind::Other) {
        return;
      }
    }
  }

  // "cmd in esac": the word "in" before "esac" is not the one of the case.
  bool follows_other_in(TSNode esac) const {
    const std::string_view src = s_.source();
    std::size_t before = s_.start(esac);
    while (before > 0 && is_space(src[before - 1])) {
      --before;
    }
    if (!src.substr(0, before).ends_with("in") ||
        (before > 2 && !is_space(src[before - 3]) && src[before - 3] != '\n')) {
      return false;
    }
    const TSNode sibling = ts_node_prev_sibling(esac);
    return ts_node_is_null(sibling) || ParsedScript::token(sibling) != "in" ||
           s_.end(sibling) != before;
  }

  // ">&- cmd" closes a descriptor and runs cmd; the grammar takes the word
  // for a target (1.0.4).
  void check_closed_descriptor(TSNode node) {
    const auto kids = children(node);
    for (std::size_t k = 0; k + 1 < kids.size(); ++k) {
      const std::string_view token = ParsedScript::token(kids[k].node);
      if (!ts_node_is_named(kids[k].node) && (token == ">&-" || token == "<&-")) {
        add_repair(RepairKind::CopyDescriptor, s_.end(kids[k].node) - 1);
        return;
      }
    }
  }

  // A line break ends the command, also in front of a redirection and after
  // its target ("a | b >f<newline>if ..." is read as ">f if ...").
  void check_redirected(TSNode node) {
    const auto kids = children(node);
    for (std::size_t k = 0; k + 1 < kids.size(); ++k) {
      const std::uint32_t a = s_.end(kids[k].node);
      const std::uint32_t b = s_.start(kids[k + 1].node);
      if (b <= a || s_.kind(kids[k].node) == NodeKind::Comment) {
        continue;
      }
      if (s_.kind(node) == NodeKind::FunctionDefinition &&
          (s_.kind(kids[k].node) == NodeKind::Word || !ts_node_is_named(kids[k].node))) {
        continue;  // "f()<newline>{": still before the body
      }
      const bool line_break = bare_newline(s_.source().substr(a, b - a)).has_value();
      if (s_.kind(kids[k].node) == NodeKind::HeredocRedirect) {
        // Nothing can be added to the line of the delimiter.
        if (line_break) {
          note_inconsistency(b, "the command ends with its here-document for bash");
        }
      } else if (line_break ||
                 (s_.kind(kids[k + 1].node) == NodeKind::Comment && k + 2 < kids.size())) {
        add_repair(RepairKind::InsertSemicolon, a);
        return;
      }
    }
  }

  // The empty word list of `for x in ; do ... done` is valid bash; the grammar
  // wraps the lone `in` keyword in an ERROR node that contains nothing else.
  bool benign_error(TSNode node) const {
    if (parent_kind() != NodeKind::ForStatement) {
      return false;
    }
    const auto kids = children(node);
    return kids.size() == 1 && !ts_node_is_named(kids[0].node) &&
           ParsedScript::token(kids[0].node) == "in";
  }

  void note_syntax(TSNode node, std::string detail) {
    if (!v_.syntax.has_value()) {
      v_.syntax = ParseProblem{ParseFailure::SyntaxError, s_.start(node), std::move(detail)};
    }
  }

  void note_inconsistency(std::uint32_t offset, std::string detail) {
    hide_old_style();
    if (!v_.inconsistency.has_value()) {
      v_.inconsistency = ParseProblem{ParseFailure::Inconsistent, offset, std::move(detail)};
    }
  }

  void add_repair(RepairKind kind, std::uint32_t offset, std::uint32_t end = 0) {
    // More than the limit are not applied: no need to count them all.
    if (v_.repairs.size() <= kMaxRepairsPerRound && known_.emplace(kind, offset).second) {
      v_.repairs.push_back(Repair{kind, offset, end});
    }
  }

  // The grammar reads some patterns as one piece of text ("[ a == $(cmd) ]",
  // "[[ a =~ ^`cmd`$ ]]", "${a#$(cmd)}"), but Bash runs the substitutions in
  // them (1.0.4).
  void check_pattern(TSNode node) {
    const std::string_view text = s_.text(node);
    for (std::size_t i = 0; i < text.size(); ++i) {
      if (text[i] == '\\') {
        ++i;
      } else if (const std::size_t end = arithmetic_expansion_end(text, i); end != 0) {
        i = end - 1;  // no command in it
      } else if (text[i] == '`' ||
                 (i + 1 < text.size() && text[i + 1] == '(' &&
                  (text[i] == '$' || text[i] == '<' || text[i] == '>'))) {
        modernize(s_.start(node) + static_cast<std::uint32_t>(i));
        if (parent_kind() == NodeKind::Expansion) {
          simplify_operator(path_[path_.size() - 2].node, node);
        }
        note_inconsistency(s_.start(node) + static_cast<std::uint32_t>(i),
                           "a substitution inside a pattern is not in the syntax tree");
        return;
      }
    }
  }

  // The pattern after "==" or "=~" is one word; the grammar may read on after
  // a blank: "[ \( a == $((1)) \) ]" (1.0.4).
  void check_pattern_end(TSNode node) {
    if (parent_kind() == NodeKind::Expansion ||
        s_.text(node).find_first_of(" \t\n") == std::string_view::npos) {
      return;
    }
    const std::string_view src = s_.source();
    const std::uint32_t start = s_.start(node);
    std::size_t before = start;
    while (before > 0 && is_space(src[before - 1])) {
      --before;
    }
    if (word_end(src, start, src.substr(0, before).ends_with("=~")) != s_.end(node)) {
      note_inconsistency(start, "a pattern ends elsewhere for bash");
    }
  }

  // The operator between the name and `operand` in ${name#operand}.
  void simplify_operator(TSNode expansion, TSNode operand) {
    const auto kids = children(expansion);
    for (std::size_t k = 1; k < kids.size() && s_.start(kids[k].node) < s_.start(operand); ++k) {
      const std::string_view token = s_.text(kids[k].node);
      if (!ts_node_is_named(kids[k].node) && s_.end(kids[k - 1].node) == s_.start(kids[k].node) &&
          (token == "#" || token == "##" || token == "%" || token == "%%" || token == "/" ||
           token == "//" || token == "/#" || token == "/%" || token == ":" || token == "^" ||
           token == "^^" || token == "," || token == ",,")) {
        const NodeKind before = s_.kind(kids[k - 1].node);
        if (before == NodeKind::VariableName || before == NodeKind::SpecialVariableName ||
            before == NodeKind::Subscript) {
          add_repair(RepairKind::PlainOperand, s_.start(kids[k].node), s_.end(kids[k].node));
          return;
        }
      }
    }
  }

  // "/$name" read as the text "/$" and the word "name": in some states the
  // grammar misses that '$' starts an expansion; "${name}" it does not miss
  // (1.0.4).
  void check_literal_dollar(TSNode node) {
    const std::string_view src = s_.source();
    const std::uint32_t end = s_.end(node);
    if (end == 0 || end >= src.size() || src[end - 1] != '$' || s_.start(node) == end) {
      return;
    }
    std::uint32_t backslashes = 0;
    while (backslashes + 1 < end && src[end - 2 - backslashes] == '\\') {
      ++backslashes;
    }
    std::uint32_t stop = end;
    const auto name_char = [](char c) {
      return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
    };
    while (stop < src.size() && name_char(src[stop])) {
      ++stop;
    }
    if (stop > end && src[end] >= '0' && src[end] <= '9') {
      stop = end + 1;  // "$2x" is ${2}x
    }
    if (backslashes % 2 == 0 && stop > end) {
      add_repair(RepairKind::BraceName, end, stop);
    }
  }

  // A bare newline inside an unquoted token means tree-sitter merged two
  // lines that bash executes as separate commands.
  void check_token(TSNode node) {
    check_literal_dollar(node);
    const std::string_view text = s_.text(node);
    const auto nl = bare_newline(text);
    if (!nl.has_value()) {
      return;
    }
    const std::uint32_t base = s_.start(node);
    if (const auto bs = column0_backslash_after(text, *nl); bs.has_value()) {
      add_repair(RepairKind::InsertSpace, base + static_cast<std::uint32_t>(*bs));
      return;
    }
    note_inconsistency(base + static_cast<std::uint32_t>(*nl),
                       "a word spans a line break that ends the command for bash");
  }

  // "x=$(cmd) 2>/dev/null" is a command without a name: Bash opens the file
  // and assigns. The grammar has no such command and invents a name; with a
  // ';' between the two it reads both (1.0.4).
  void separate_redirections(const std::vector<Child>& kids) {
    const auto redirection = [&](TSNode n) {
      return s_.kind(n) == NodeKind::FileRedirect || s_.kind(n) == NodeKind::HerestringRedirect;
    };
    const auto assignment = [&](TSNode n) { return s_.kind(n) == NodeKind::VariableAssignment; };
    // The invented name is empty, or it is the next command and the operator
    // between them ("x=1 2>f || cmd") is an ERROR.
    const auto end = std::find_if(kids.begin(), kids.end(), [&](const Child& c) {
      return s_.kind(c.node) == NodeKind::Error ||
             (s_.kind(c.node) == NodeKind::CommandName && s_.end(c.node) == s_.start(c.node));
    });
    if (end == kids.end()) {
      return;
    }
    const auto count = static_cast<std::size_t>(end - kids.begin());
    for (std::size_t k = 0; k + 1 < count; ++k) {
      const TSNode a = kids[k].node;
      const TSNode b = kids[k + 1].node;
      if (assignment(a) && redirection(b)) {
        add_repair(RepairKind::EndAssignment, s_.end(a));
      } else if (redirection(a) && assignment(b)) {
        add_repair(RepairKind::InsertSemicolon, s_.end(a));
      }
    }
  }

  // "x=${y}`cmd` 2>f": the grammar needs a command name, so it cuts the value
  // in two. The assignment ends where the last touching word does.
  void end_assignment(const std::vector<Child>& kids, std::size_t k) {
    while (k + 1 < kids.size() && s_.start(kids[k + 1].node) == s_.end(kids[k].node) &&
           words_touch(kids[k].node, kids[k + 1].node)) {
      ++k;
    }
    if (k + 1 == kids.size() || s_.kind(kids[k + 1].node) == NodeKind::FileRedirect ||
        s_.kind(kids[k + 1].node) == NodeKind::HerestringRedirect) {
      add_repair(RepairKind::EndAssignment, s_.end(kids[k].node));
    }
  }

  // Two words with nothing in between: Bash reads one word.
  bool words_touch(TSNode a, TSNode b) const {
    const auto word = [&](TSNode n) {
      switch (s_.kind(n)) {
        case NodeKind::CommandName:
        case NodeKind::VariableAssignment:
        case NodeKind::Word:
        case NodeKind::String:
        case NodeKind::RawString:
        case NodeKind::AnsiCString:
        case NodeKind::TranslatedString:
        case NodeKind::Concatenation:
        case NodeKind::SimpleExpansion:
        case NodeKind::Expansion:
        case NodeKind::CommandSubstitution:
        case NodeKind::ArithmeticExpansion:
        case NodeKind::Number:
        case NodeKind::BraceExpression:
        case NodeKind::ExtglobPattern:
        case NodeKind::Regex:
          return true;
        default:
          return false;
      }
    };
    return word(a) && word(b) && s_.end(b) > s_.start(b);
  }

  // An assignment or a redirection that the grammar ends too early. (Other
  // touching words are joined by the script model.)
  bool cut_short(TSNode a, TSNode b) const {
    const NodeKind k = s_.kind(a);
    return s_.start(b) == s_.end(a) &&
           (k == NodeKind::VariableAssignment
                ? words_touch(a, b)
                : (k == NodeKind::FileRedirect || k == NodeKind::HerestringRedirect) &&
                      s_.kind(b) != NodeKind::FileRedirect && words_touch(b, b));
  }

  void check_command(TSNode node) {
    const auto kids = children(node);
    separate_redirections(kids);
    const std::string_view src = s_.source();
    for (std::size_t k = 0; k + 1 < kids.size(); ++k) {
      const std::uint32_t a = s_.end(kids[k].node);
      const std::uint32_t b = s_.start(kids[k + 1].node);
      if (cut_short(kids[k].node, kids[k + 1].node)) {
        if (s_.kind(kids[k].node) == NodeKind::VariableAssignment) {
          if (src[b] == '`') {
            modernize(b);
          } else {
            end_assignment(kids, k + 1);
          }
        }
        note_inconsistency(a, "'" + clip(s_.text(kids[k].node), 40) + "' and '" +
                                        clip(s_.text(kids[k + 1].node), 40) +
                                        "' are one word for bash");
      }
      if (b <= a || s_.kind(kids[k].node) == NodeKind::Comment) {
        continue;
      }
      const std::string_view gap = src.substr(a, b - a);
      const auto nl = bare_newline(gap);
      if (!nl.has_value()) {
        // "x=1 >f # text<newline>cmd": the comment ends the command as well.
        if (s_.kind(kids[k + 1].node) == NodeKind::Comment && k + 2 < kids.size()) {
          add_repair(RepairKind::InsertSemicolon, a);
          return;
        }
        continue;
      }
      if (const auto bs = column0_backslash_after(gap, *nl); bs.has_value()) {
        add_repair(RepairKind::InsertSpace, a + static_cast<std::uint32_t>(*bs));
        continue;
      }
      // A bare newline always ends a simple command for bash. The grammar
      // sometimes continues it (e.g. "a | b | c" followed by a line with a
      // redirection); an explicit ';' after the last token of the command
      // states the same boundary. The words after it belong to other
      // commands: "then" and "do" may be among them, where a ';' is an error.
      add_repair(RepairKind::InsertSemicolon, a);
      return;
    }
  }

  // '{' is a reserved word only when a blank follows it. "{curl,-s,x}|sh" is
  // a brace-expansion word for bash, but the grammar opens a group there.
  void check_brace_group(TSNode node) {
    const auto kids = children(node);
    if (kids.empty() || ts_node_is_named(kids.front().node) ||
        ParsedScript::token(kids.front().node) != "{") {
      return;
    }
    const std::uint32_t open = s_.start(kids.front().node);
    const std::string_view src = s_.source();
    if (open + 1 < src.size() && !is_space(src[open + 1])) {
      add_repair(RepairKind::NeutralizeBrace, open);
    }
  }

  // `[` is an ordinary command for bash: its words end only at blanks and
  // operators, and its last word must be exactly "]". A bracket expression
  // inside an unquoted word ("/etc/rc0.d/K[0-9][0-9]name", "/dev/sd[a-z]") is
  // word material (a glob), but the grammar closes the test at the first ']'
  // it meets, so the rest of the word, and the real ']', become a separate
  // command or an ERROR (unattended-upgrades' postinst; 1.0.3). When the
  // closing ']' of a `[ ... ]` test is glued to other word characters, every
  // '[' and ']' of that word is replaced with '_' in the parse buffer: same
  // length, still one word, the same boundaries for bash. Only plain words
  // qualify (no quotes, expansions, escapes or braces) and the word must hold
  // a bracket expression ('[' before ']'); anything else is left to the other
  // checks, which fail closed.
  void check_test_brackets(TSNode node) {
    const auto kids = children(node);
    if (kids.size() < 2) {
      return;
    }
    const TSNode open = kids.front().node;
    const TSNode close = kids.back().node;
    if (ts_node_is_named(open) || ts_node_is_named(close) || ParsedScript::token(open) != "[" ||
        ParsedScript::token(close) != "]" || ts_node_is_missing(close)) {
      return;
    }
    const std::string_view src = s_.source();
    const std::uint32_t at = s_.start(close);
    if (at >= src.size() || src[at] != ']') {
      return;
    }
    const auto ends_word = [](char c) { return is_space(c) || is_operator_char(c); };
    const bool glued_left = at > 0 && !ends_word(src[at - 1]);
    const bool glued_right = at + 1 < src.size() && !ends_word(src[at + 1]);
    if (!glued_left && !glued_right) {
      return;
    }
    std::size_t begin = at;
    while (begin > 0 && is_plain_word_char(src[begin - 1])) {
      --begin;
    }
    std::size_t stop = at + 1;
    while (stop < src.size() && is_plain_word_char(src[stop])) {
      ++stop;
    }
    // The word must end at a blank or an operator on both sides (a quote,
    // '$', '`' or '\\' next to it means it is not a plain word), and it must
    // not be the test's own opening '['.
    if ((begin > 0 && !ends_word(src[begin - 1])) || (stop < src.size() && !ends_word(src[stop])) ||
        begin <= s_.start(open)) {
      return;
    }
    const std::string_view word = src.substr(begin, stop - begin);
    const std::size_t lb = word.find('[');
    if (lb == std::string_view::npos || word.find(']', lb + 1) == std::string_view::npos) {
      return;
    }
    for (std::size_t i = begin; i < stop; ++i) {
      if (src[i] == '[' || src[i] == ']') {
        add_repair(RepairKind::NeutralizeBracket, static_cast<std::uint32_t>(i));
      }
    }
  }

  // The grammar skips "\ " between two tokens like a blank; for Bash it is
  // part of a word, so "x=\  cmd" assigns a blank and runs cmd (1.0.4).
  void check_escaped_blank(std::uint32_t a, std::uint32_t b) {
    const std::string_view src = s_.source();
    for (std::uint32_t i = a; i + 1 < b; ++i) {
      if (src[i] == '\\') {
        if (src[i + 1] == ' ' || src[i + 1] == '\t') {
          note_inconsistency(i, "an escaped blank is part of a word for bash");
          return;
        }
        ++i;
      } else if (src[i] == '#') {
        return;
      }
    }
  }

  // Tokens separated only by a backslash-newline are a single word to bash.
  void check_continuations(TSNode node) {
    const auto kids = children(node);
    const std::string_view src = s_.source();
    for (std::size_t k = 0; k + 1 < kids.size(); ++k) {
      const std::uint32_t a = s_.end(kids[k].node);
      const std::uint32_t b = s_.start(kids[k + 1].node);
      check_escaped_blank(a, b);
      if (b != a + 2 || src[a] != '\\' || src[a + 1] != '\n') {
        continue;
      }
      if (a == 0 || b >= src.size() || is_space(src[a - 1]) || is_space(src[b])) {
        continue;
      }
      // "$cu\<newline>rl" is ${curl} for bash: the name keeps going across the
      // continuation, so it cannot be split into ${cu} and "rl".
      const auto name_char = [](char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
               c == '_';
      };
      if (name_char(src[b])) {
        // Does the left token end in an unbraced expansion ($name)?
        const std::string_view left = s_.text(kids[k].node);
        std::size_t i = left.size();
        while (i > 0 && name_char(left[i - 1])) {
          --i;
        }
        const bool expansion = i > 0 && i < left.size() && left[i - 1] == '$' &&
                               (left[i] < '0' || left[i] > '9') && (i < 2 || left[i - 2] != '\\');
        if (expansion) {
          note_inconsistency(a, "a backslash-newline continues the variable name '" +
                                    clip(left.substr(i), 40) + "' for bash");
          continue;
        }
      }
      switch (classify_join(src[a - 1], src[b])) {
        case Join::Separate:
          break;
        case Join::Concatenate:
          add_repair(RepairKind::JoinContinuation, a);
          break;
        case Join::Ambiguous:
          note_inconsistency(a,
                             "a backslash-newline joins characters into a token the grammar "
                             "splits");
          break;
      }
    }
  }

  // An operator ("|", "&&", "||") and the command after it on another line.
  bool continues_on_next_line(TSNode op, TSNode next) const {
    if (ts_node_is_named(op) || !ts_node_is_named(next) ||
        s_.kind(next) == NodeKind::HeredocStart || s_.kind(next) == NodeKind::HeredocBody ||
        s_.kind(next) == NodeKind::HeredocEnd) {
      return false;
    }
    const std::uint32_t a = s_.end(op);
    const std::uint32_t b = s_.start(next);
    return b > a && bare_newline(s_.source().substr(a, b - a)).has_value();
  }

  // In a here-document the grammar misses an expansion that is the first thing
  // on an indented line ("  $(cmd)"), and the backslash in "  \$(cmd)". With a
  // character in front of it, it reads both. (`...` is read by the script
  // model.) What it still takes for text is no text for Bash (1.0.4).
  void check_heredoc_substitutions(TSNode body) {
    std::uint32_t at = s_.start(body);
    bool repaired = false;
    for (const Child& c : children(body)) {
      if (!ts_node_is_named(c.node) || s_.kind(c.node) == NodeKind::HeredocContent) {
        continue;
      }
      repaired = repair_indented(at, s_.start(c.node)) || repaired;
      if (const auto indent = indentation(s_.start(c.node) - 1);
          s_.start(c.node) > 0 && s_.source()[s_.start(c.node) - 1] == '\\' && indent.has_value()) {
        add_repair(RepairKind::HeredocText, *indent);
        repaired = true;
      }
      at = s_.end(c.node);
    }
    repaired = repair_indented(at, s_.end(body)) || repaired;
    if (repaired) {
      return;
    }
    at = s_.start(body);
    for (const Child& c : children(body)) {
      if (ts_node_is_named(c.node) && s_.kind(c.node) != NodeKind::HeredocContent) {
        check_heredoc_gap(at, s_.start(c.node));
        at = s_.end(c.node);
      }
    }
    check_heredoc_gap(at, s_.end(body));
  }

  // The last blank in front of `at` when nothing else precedes it on its line.
  std::optional<std::uint32_t> indentation(std::uint32_t at) const {
    const std::string_view src = s_.source();
    std::uint32_t line = at;
    while (line > 0 && (src[line - 1] == ' ' || src[line - 1] == '\t')) {
      --line;
    }
    return line < at && (line == 0 || src[line - 1] == '\n') ? std::optional<std::uint32_t>(at - 1)
                                                              : std::nullopt;
  }

  bool repair_indented(std::uint32_t from, std::uint32_t to) {
    const std::string_view src = s_.source();
    bool repaired = false;
    for (std::uint32_t i = from; i + 1 < to; ++i) {
      if (src[i] == '\\') {
        ++i;
      } else if (src[i] == '$' && (src[i + 1] == '(' || src[i + 1] == '{')) {
        const auto indent = indentation(i);
        const std::size_t end = expansion_end(src, i);
        if (indent.has_value()) {
          add_repair(RepairKind::HeredocText, *indent);
          repaired = true;
        }
        if (end == 0) {
          return repaired;  // the lines after it may belong to it
        }
        i = static_cast<std::uint32_t>(end) - 1;
      }
    }
    return repaired;
  }

  void check_heredoc_gap(std::uint32_t from, std::uint32_t to) {
    const std::string_view src = s_.source();
    for (std::uint32_t i = from; i + 1 < to; ++i) {
      if (src[i] == '\\') {
        ++i;
      } else if (src[i] == '$' && src[i + 1] == '(') {
        note_inconsistency(i, "a command substitution in a here-document is read as text");
        return;
      }
    }
  }

  // The here-document must end exactly where bash ends it.
  void check_heredoc(TSNode node) {
    const auto kids = children(node);
    std::optional<TSNode> start;
    std::optional<TSNode> body;
    std::optional<TSNode> end;
    bool strip_tabs = false;
    for (const Child& c : kids) {
      switch (s_.kind(c.node)) {
        case NodeKind::HeredocStart:
          start = c.node;
          break;
        case NodeKind::HeredocBody:
          body = c.node;
          break;
        case NodeKind::HeredocEnd:
          end = c.node;
          break;
        default:
          if (!ts_node_is_named(c.node) && ParsedScript::token(c.node) == "<<-") {
            strip_tabs = true;
          }
          break;
      }
    }
    if (!start.has_value()) {
      note_inconsistency(s_.start(node), "here-document without a delimiter");
      return;
    }
    // "cat <<EOF |" continues after the document. The grammar continues on the
    // next line and takes the text of the document for commands (1.0.4).
    for (std::size_t k = 0; k + 1 < kids.size(); ++k) {
      if (continues_on_next_line(kids[k].node, kids[k + 1].node) ||
          (s_.kind(kids[k].node) == NodeKind::Pipeline && [&] {
            const auto stages = children(kids[k].node);
            for (std::size_t s = 0; s + 1 < stages.size(); ++s) {
              if (continues_on_next_line(stages[s].node, stages[s + 1].node)) {
                return true;
              }
            }
            return false;
          }())) {
        note_inconsistency(s_.end(kids[k].node),
                           "the command after the operator follows the here-document for bash");
        return;
      }
    }
    if (body.has_value() && s_.text(*start).find_first_of("'\"\\") == std::string_view::npos) {
      check_heredoc_substitutions(*body);
    }
    const std::string delimiter = heredoc_delimiter(s_.text(*start));
    if (body.has_value()) {
      std::string_view rest = s_.text(*body);
      while (!rest.empty()) {
        const std::size_t nl = rest.find('\n');
        std::string_view line = rest.substr(0, nl);
        if (strip_tabs) {
          line = strip_leading_tabs(line);
        }
        if (line == delimiter) {
          note_inconsistency(s_.start(*body),
                             "here-document body contains its own delimiter line '" +
                                 clip(delimiter, 40) + "', where bash ends it");
          return;
        }
        if (nl == std::string_view::npos) {
          break;
        }
        rest.remove_prefix(nl + 1);
      }
    }
    if (end.has_value()) {
      std::string_view terminator = s_.text(*end);
      if (strip_tabs) {
        terminator = strip_leading_tabs(terminator);
      }
      if (terminator != delimiter) {
        note_inconsistency(s_.start(*end), "here-document terminator '" + clip(terminator, 40) +
                                               "' differs from its delimiter '" +
                                               clip(delimiter, 40) + "'");
      }
      return;
    }
    // Delimited by end of file: only valid if nothing follows the body.
    const std::uint32_t stop = s_.end(node);
    const std::string_view after = s_.source().substr(stop);
    if (after.find_first_not_of(" \t\r\n") != std::string_view::npos) {
      note_inconsistency(stop, "here-document '" + clip(delimiter, 40) +
                                   "' is not terminated, but code follows it");
    }
  }

  const ParsedScript& s_;
  const ParseLimits& limits_;
  Verification v_;
  std::vector<Ancestor> path_;  // from the root to the current node
  KnownEnds ends_;              // of the comments and tests met so far
  std::set<std::uint32_t> separators_;  // missing ';' that Bash does not need
  std::set<std::pair<RepairKind, std::uint32_t>> known_;
  std::map<std::uint32_t, std::uint32_t> pairs_;  // edited `...`, not met so far
  std::set<std::uint32_t> unseen_;  // words shown as a string, not met so far
  std::set<std::uint32_t> open_assignments_;  // ends with an added ';', not met so far
  std::vector<std::pair<std::uint32_t, std::uint32_t>> old_style_;  // `...` met so far
  std::uint32_t modern_until_{0};  // end of the last `...` to be rewritten
};

// Adds the edits of the repairs; false when all of them were there already.
bool apply_repairs(const std::vector<Repair>& repairs, std::string_view source, Edits& edits,
                   unsigned& count) {
  bool progressed = false;
  for (const Repair& r : repairs) {
    bool added = false;
    switch (r.kind) {
      case RepairKind::InsertSpace:
        added = edits.insert(r.offset, " ");
        break;
      case RepairKind::InsertSemicolon:
        added = edits.insert(r.offset, ";");
        break;
      case RepairKind::EndAssignment:
        added = edits.end_assignment(r.offset);
        break;
      case RepairKind::NeutralizeBrace:
      case RepairKind::NeutralizeBracket:
        added = edits.replace(r.offset, '_');
        break;
      case RepairKind::JoinContinuation:
        if (r.offset + 1 < source.size()) {
          added = edits.replace(r.offset, '"');
          added = edits.replace(r.offset + 1, '"') || added;
        }
        break;
      case RepairKind::BraceName:
        added = edits.insert(r.offset, "{");
        added = edits.insert(r.end, "}") || added;
        break;
      case RepairKind::LiteralDollar:
      case RepairKind::HeredocText:
        added = edits.replace(r.offset, '.');
        break;
      case RepairKind::CopyDescriptor:
        added = edits.replace(r.offset, '1');
        break;
      case RepairKind::PlainOperand:
        added = edits.replace(r.end - 1, '-');
        if (r.end - r.offset == 2) {
          added = edits.replace(r.offset, ':') || added;
        }
        break;
      case RepairKind::NewStyle:
        added = edits.new_style(source, r.offset, r.end);
        break;
      case RepairKind::HideOldStyle:
        edits.hide(source, r.offset, r.end);
        added = true;
        break;
    }
    if (added) {
      progressed = true;
      ++count;
    }
  }
  return progressed;
}

}  // namespace

Result<BashParser> BashParser::create() {
  auto grammar = Grammar::get();
  if (!grammar) {
    return fail(std::move(grammar).error());
  }
  ParserHandle parser{ts_parser_new()};
  if (!parser) {
    return fail(ErrorCode::InternalAnalyzerUnavailable, "ts_parser_new failed");
  }
  if (!ts_parser_set_language(parser.get(), (*grammar)->language())) {
    return fail(ErrorCode::InternalAnalyzerUnavailable, "cannot load the Bash grammar");
  }
  return BashParser(std::move(parser), *grammar);
}

Result<TreeHandle, ParseProblem> BashParser::run_parser(const std::string& buffer,
                                                        const ParseLimits& limits) {
  // A new parser every time: the scanner of tree-sitter-bash keeps
  // here-document state that ts_parser_reset() does not clear, so the tree of
  // a script would depend on the scripts parsed before it (1.0.4).
  parser_.reset(ts_parser_new());
  if (!parser_ || !ts_parser_set_language(parser_.get(), grammar_->language())) {
    return problem(ParseFailure::Internal, 0, "tree-sitter could not create a parser");
  }
#if defined(PACKGUARD_TS_HAVE_PARSE_WITH_OPTIONS)
  ParseProgress progress{std::chrono::steady_clock::now() + limits.timeout};
  TSInput input{};
  input.payload = const_cast<void*>(static_cast<const void*>(&buffer));  // read-only use
  input.read = &read_buffer;
  input.encoding = TSInputEncodingUTF8;
  TSParseOptions options{};
  options.payload = &progress;
  options.progress_callback = &parse_progress;
  TreeHandle tree{ts_parser_parse_with_options(parser_.get(), nullptr, input, options)};
  const bool timed_out = progress.expired;
#else
  const auto micros = std::chrono::duration_cast<std::chrono::microseconds>(limits.timeout).count();
  ts_parser_set_timeout_micros(parser_.get(), static_cast<std::uint64_t>(micros > 0 ? micros : 1));
  TreeHandle tree{ts_parser_parse_string(parser_.get(), nullptr, buffer.data(),
                                         static_cast<std::uint32_t>(buffer.size()))};
  const bool timed_out = !tree;
#endif
  if (!tree) {
    if (timed_out) {
      return problem(ParseFailure::Timeout, 0,
                     "parsing exceeded " + std::to_string(limits.timeout.count()) + " ms");
    }
    return problem(ParseFailure::Internal, 0, "tree-sitter failed to parse the script");
  }
  return tree;
}

Result<ParsedScript, ParseProblem> BashParser::parse(std::string_view source,
                                                     const ParseLimits& limits) {
  if (source.size() > limits.max_bytes) {
    return problem(
        ParseFailure::TooLarge, 0,
        "script exceeds the analyzer limit of " + std::to_string(limits.max_bytes) + " bytes");
  }
  if (const std::size_t nul = source.find('\0'); nul != std::string_view::npos) {
    return problem(ParseFailure::NulByte, static_cast<std::uint32_t>(nul),
                   "script contains a NUL byte, which shells and parsers treat differently");
  }

  ParsedScript script;
  script.grammar_ = grammar_;
  script.original_.assign(source);
  // First the script as it is, with repairs that follow from the tree. When
  // that fails, from the original text again with the extended edits, which
  // cover valid syntax the grammar does not know; and at last without any
  // `...` for the grammar to read. The first problem is the one reported.
  std::optional<ParseProblem> first;
  for (const Attempt attempt :
       {Attempt::AsWritten, Attempt::ExtendedEdits, Attempt::WithoutBackquotes}) {
    const bool backquotes = attempt == Attempt::WithoutBackquotes;
    Edits edits;
    if (attempt != Attempt::AsWritten &&
        ((backquotes && source.find('`') == std::string_view::npos) ||
         !extended_edits(script.original_, edits, backquotes))) {
      continue;
    }
    std::optional<ParseProblem> failure = attempt_parse(script, edits, attempt, limits);
    if (!failure.has_value()) {
      return script;
    }
    if (failure->kind != ParseFailure::SyntaxError && failure->kind != ParseFailure::Inconsistent) {
      return Unexpected<ParseProblem>(std::move(*failure));  // a limit
    }
    if (!first.has_value()) {
      first = std::move(failure);
    }
  }
  return Unexpected<ParseProblem>(std::move(*first));
}

// Parses, verifies and repairs until the tree is right or nothing changes.
std::optional<ParseProblem> BashParser::attempt_parse(ParsedScript& script, Edits& edits,
                                                      Attempt attempt, const ParseLimits& limits) {
  bool basic = attempt != Attempt::AsWritten;  // the extended edits include them
  unsigned repairs = basic ? 1 : 0;
  const unsigned rounds = basic ? kMaxRepairRounds : kMaxPlainRepairRounds;
  for (unsigned round = 1;; ++round) {
    script.buffer_ = edits.apply(script.original_);
    script.quoted_ = edits.quoted;
    script.assignments_ = edits.assignments;
    script.hidden_ = edits.hidden;
    script.new_style_ = edits.modern;
    script.inserts_.clear();
    for (const Insertion& ins : edits.inserts) {
      script.inserts_.push_back(ins.offset);
    }
    auto tree = run_parser(script.buffer_, limits);
    if (!tree) {
      return std::move(tree).error();
    }
    script.tree_ = std::move(*tree);

    Verification v = Verifier(script, limits).run();
    if (v.fatal.has_value()) {
      return std::move(v.fatal);
    }
    if (!v.syntax.has_value() && !v.inconsistency.has_value() && v.repairs.empty()) {
      script.node_count_ = v.nodes;
      script.depth_ = v.depth;
      script.repairs_ = repairs;
      return std::nullopt;
    }
    bool progressed = false;
    if (round < rounds && v.repairs.size() <= kMaxRepairsPerRound) {
      progressed = apply_repairs(v.repairs, script.original_, edits, repairs);
      if (v.syntax.has_value() && !basic) {
        basic = true;
        if (basic_edits(script.original_, edits)) {
          progressed = true;
          ++repairs;
        }
      }
    }
    if (!progressed) {
      return v.inconsistency.value_or(v.syntax.value_or(ParseProblem{
          ParseFailure::Inconsistent, v.repairs.empty() ? 0 : v.repairs.front().offset,
          "the parse could not be reconciled with bash tokenisation"}));
    }
  }
}

}  // namespace packguard::analyzers::bash
