// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <utility>

#include <packguard/analyzers/bash_ast.hpp>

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
  InsertSpace,       // ' ' before a column-0 backslash
  InsertSemicolon,   // ';' where a newline ends a simple command for bash
  JoinContinuation,  // backslash-newline -> ""
  NeutralizeBrace,   // '{' that is word material for bash -> '_'
  NeutralizeBracket,  // '[' or ']' inside a word of a `[ ... ]` test -> '_' (1.0.3)
};

struct Insertion {
  std::uint32_t offset;  // original offset the byte is inserted before
  char byte;
  friend bool operator==(const Insertion&, const Insertion&) = default;
};

struct Repair {
  RepairKind kind;
  std::uint32_t offset;  // original offset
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
  return to_original(ts_node_start_byte(node));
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
  Verifier(const ParsedScript& script, const ParseLimits& limits) : s_(script), limits_(limits) {}

  Verification run() {
    TreeCursor cursor(s_.root());
    std::uint32_t depth = 0;
    path_.assign(1, NodeKind::Program);
    if (!visit(cursor.node(), 0)) {
      return std::move(v_);
    }
    for (;;) {
      if (cursor.first_child()) {
        ++depth;
        if (!visit(cursor.node(), depth)) {
          return std::move(v_);
        }
        continue;
      }
      for (;;) {
        if (cursor.next_sibling()) {
          if (!visit(cursor.node(), depth)) {
            return std::move(v_);
          }
          break;
        }
        if (!cursor.parent()) {
          return std::move(v_);
        }
        --depth;
      }
    }
  }

 private:
  // Returns false to stop the walk (a limit was exceeded).
  bool visit(TSNode node, std::uint32_t depth) {
    ++v_.nodes;
    v_.depth = std::max(v_.depth, depth);
    if (depth < limits_.max_depth + 2) {
      path_.resize(depth + 1);
      path_[depth] = s_.kind(node);
    }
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
    if (ts_node_is_missing(node)) {
      // "( ... )}" is accepted by bash (the ')' operator ends the list), but
      // the grammar wants ';' before '}'. The ';' it is missing is neutral.
      if (ParsedScript::token(node) == ";" && closes_after_paren(s_.start(node))) {
        add_repair(RepairKind::InsertSemicolon, s_.start(node));
        return true;
      }
      note_syntax(node, "missing '" + std::string(ParsedScript::token(node)) + "'");
      return true;
    }
    switch (s_.kind(node)) {
      case NodeKind::Error:
        if (!benign_error(node)) {
          note_syntax(node, "unparsable shell syntax near '" + clip(s_.text(node), 40) + "'");
        }
        break;
      case NodeKind::Word:
      case NodeKind::ExtglobPattern:
      case NodeKind::Number:
        // The operand of ${VAR:+...} may legitimately span lines.
        if (!inside(NodeKind::Expansion, depth)) {
          check_token(node);
        }
        break;
      case NodeKind::VariableName:
        check_variable_name(node);
        break;
      case NodeKind::Command:
        check_command(node);
        break;
      case NodeKind::HeredocRedirect:
        check_heredoc(node);
        break;
      case NodeKind::CompoundStatement:
        check_brace_group(node);
        break;
      case NodeKind::TestCommand:
        check_test_brackets(node);
        break;
      default:
        break;
    }
    if (s_.kind(node) != NodeKind::HeredocBody && s_.kind(node) != NodeKind::HeredocRedirect &&
        s_.kind(node) != NodeKind::Comment && ts_node_child_count(node) > 1) {
      check_continuations(node);
    }
    return true;
  }

  // A variable name is [A-Za-z_][A-Za-z0-9_]* or a positional parameter.
  // The grammar accepts "$\<newline>" as the expansion of a variable named
  // "\<newline>", while bash removes the line continuation first, so that
  // "$", backslash, newline, "{x}" is ${x}; any such name means the tree is
  // not what bash runs.
  void check_variable_name(TSNode node) {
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
      valid = std::all_of(name.begin(), name.end(), is_digit);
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

  bool inside(NodeKind kind, std::uint32_t depth) const {
    const std::size_t n = std::min<std::size_t>(depth, path_.size());
    return std::find(path_.begin(), path_.begin() + static_cast<std::ptrdiff_t>(n), kind) !=
           path_.begin() + static_cast<std::ptrdiff_t>(n);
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

  // The empty word list of `for x in ; do ... done` is valid bash; the grammar
  // wraps the lone `in` keyword in an ERROR node that contains nothing else.
  bool benign_error(TSNode node) const {
    const TSNode parent = ts_node_parent(node);
    if (ts_node_is_null(parent) || s_.kind(parent) != NodeKind::ForStatement) {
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
    if (!v_.inconsistency.has_value()) {
      v_.inconsistency = ParseProblem{ParseFailure::Inconsistent, offset, std::move(detail)};
    }
  }

  void add_repair(RepairKind kind, std::uint32_t offset) {
    for (const Repair& r : v_.repairs) {
      if (r.kind == kind && r.offset == offset) {
        return;
      }
    }
    v_.repairs.push_back(Repair{kind, offset});
  }

  // A bare newline inside an unquoted token means tree-sitter merged two
  // lines that bash executes as separate commands.
  void check_token(TSNode node) {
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

  void check_command(TSNode node) {
    const auto kids = children(node);
    const std::string_view src = s_.source();
    for (std::size_t k = 0; k + 1 < kids.size(); ++k) {
      const std::uint32_t a = s_.end(kids[k].node);
      const std::uint32_t b = s_.start(kids[k + 1].node);
      if (b <= a) {
        continue;
      }
      const std::string_view gap = src.substr(a, b - a);
      const auto nl = bare_newline(gap);
      if (!nl.has_value()) {
        continue;
      }
      if (const auto bs = column0_backslash_after(gap, *nl); bs.has_value()) {
        add_repair(RepairKind::InsertSpace, a + static_cast<std::uint32_t>(*bs));
        continue;
      }
      // A bare newline always ends a simple command for bash. The grammar
      // sometimes continues it (e.g. "a | b | c" followed by a line with a
      // redirection); an explicit ';' after the last token of the command
      // states the same boundary.
      add_repair(RepairKind::InsertSemicolon, a);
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

  // Tokens separated only by a backslash-newline are a single word to bash.
  void check_continuations(TSNode node) {
    const auto kids = children(node);
    const std::string_view src = s_.source();
    for (std::size_t k = 0; k + 1 < kids.size(); ++k) {
      const std::uint32_t a = s_.end(kids[k].node);
      const std::uint32_t b = s_.start(kids[k + 1].node);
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
  std::vector<NodeKind> path_;  // node kinds from the root to the current node
};

std::string build_buffer(std::string_view original, const std::vector<Insertion>& inserts,
                         const std::map<std::uint32_t, char>& replacements) {
  std::string out;
  out.reserve(original.size() + inserts.size());
  std::size_t next_insert = 0;
  for (std::uint32_t i = 0; i <= original.size(); ++i) {
    while (next_insert < inserts.size() && inserts[next_insert].offset == i) {
      out.push_back(inserts[next_insert].byte);
      ++next_insert;
    }
    if (i == original.size()) {
      break;
    }
    const auto r = replacements.find(i);
    out.push_back(r == replacements.end() ? original[i] : r->second);
  }
  return out;
}

// Lexically neutral substitutions for constructs the grammar cannot parse:
//   '$' before ')'      -> '_'    ($ is a literal character there for bash)
//   '<>' redirection    -> '>>'   (same token class: a redirection to a file)
//   extglob !(a|b) etc. -> !_a_b_ (one word for bash, as makepkg enables extglob)
//   ';;&' / ';&' before 'esac' -> ';; ' / ';;' (all case items are analysed anyway)
bool add_neutral_substitutions(std::string_view original,
                               std::map<std::uint32_t, char>& replacements) {
  bool added = false;
  const auto put = [&](std::size_t at, char c) {
    added = replacements.emplace(static_cast<std::uint32_t>(at), c).second || added;
  };
  const auto next_word_is_esac = [&](std::size_t from) {
    while (from < original.size() && is_space(original[from])) {
      ++from;
    }
    return original.substr(from, 4) == "esac" &&
           (from + 4 >= original.size() || is_space(original[from + 4]) ||
            original[from + 4] == ';' || original[from + 4] == ')');
  };
  for (std::size_t i = 0; i + 1 < original.size(); ++i) {
    const char c = original[i];
    const char n = original[i + 1];
    if (c == '$' && n == ')' && (i == 0 || original[i - 1] != '\\')) {
      put(i, '_');
    } else if (c == '<' && n == '>' && (i == 0 || original[i - 1] != '<')) {
      put(i, '>');
    } else if (std::string_view("!@*+?").find(c) != std::string_view::npos && n == '(' &&
               (i == 0 ||
                std::string_view("$<>\\").find(original[i - 1]) == std::string_view::npos)) {
      std::size_t j = i + 2;
      while (j < original.size() && j < i + 258 && original[j] != ')' && original[j] != '(' &&
             !is_space(original[j]) && original[j] != ';' && original[j] != '&') {
        ++j;
      }
      if (j < original.size() && original[j] == ')' && j > i + 2) {
        put(i + 1, '_');
        put(j, '_');
        for (std::size_t k = i + 2; k < j; ++k) {
          if (original[k] == '|') {
            put(k, '_');
          }
        }
        i = j;
      }
    } else if (c == ';' && n == ';' && i + 2 < original.size() && original[i + 2] == '&' &&
               next_word_is_esac(i + 3)) {
      put(i + 2, ' ');
    } else if (c == ';' && n == '&' && (i == 0 || original[i - 1] != ';') &&
               next_word_is_esac(i + 2)) {
      put(i + 1, ';');
    }
  }
  return added;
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
  ts_parser_reset(parser_.get());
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
    ts_parser_reset(parser_.get());  // never resume a cancelled parse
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
  std::vector<Insertion> inserts;
  std::map<std::uint32_t, char> replacements;
  bool tried_substitutions = false;
  unsigned repairs = 0;

  for (unsigned round = 0;; ++round) {
    script.buffer_ =
        round == 0 ? script.original_ : build_buffer(script.original_, inserts, replacements);
    script.inserts_.clear();
    for (const Insertion& ins : inserts) {
      script.inserts_.push_back(ins.offset);
    }
    auto tree = run_parser(script.buffer_, limits);
    if (!tree) {
      return Unexpected<ParseProblem>(std::move(tree).error());
    }
    script.tree_ = std::move(*tree);

    Verification v = Verifier(script, limits).run();
    if (v.fatal.has_value()) {
      return Unexpected<ParseProblem>(std::move(*v.fatal));
    }
    if (!v.syntax.has_value() && !v.inconsistency.has_value() && v.repairs.empty()) {
      script.node_count_ = v.nodes;
      script.depth_ = v.depth;
      script.repairs_ = repairs;
      return script;
    }
    if (round + 1 >= kMaxRepairRounds || v.repairs.size() > kMaxRepairsPerRound) {
      ParseProblem p = v.inconsistency.value_or(v.syntax.value_or(
          ParseProblem{ParseFailure::Inconsistent, v.repairs.empty() ? 0 : v.repairs.front().offset,
                       "the parse could not be reconciled with bash tokenisation"}));
      return Unexpected<ParseProblem>(std::move(p));
    }

    bool progressed = false;
    for (const Repair& r : v.repairs) {
      if (r.kind == RepairKind::InsertSpace || r.kind == RepairKind::InsertSemicolon) {
        const Insertion ins{r.offset, r.kind == RepairKind::InsertSpace ? ' ' : ';'};
        if (std::find(inserts.begin(), inserts.end(), ins) == inserts.end()) {
          const auto at = std::upper_bound(
              inserts.begin(), inserts.end(), ins,
              [](const Insertion& x, const Insertion& y) { return x.offset < y.offset; });
          inserts.insert(at, ins);
          progressed = true;
          ++repairs;
        }
      } else if (r.kind == RepairKind::NeutralizeBrace ||
                 r.kind == RepairKind::NeutralizeBracket) {
        if (replacements.emplace(r.offset, '_').second) {
          progressed = true;
          ++repairs;
        }
      } else if (r.offset + 1 < script.original_.size()) {
        const bool a = replacements.emplace(r.offset, '"').second;
        const bool b = replacements.emplace(r.offset + 1, '"').second;
        progressed = progressed || a || b;
        repairs += (a || b) ? 1U : 0U;
      }
    }
    if (v.syntax.has_value() && !tried_substitutions) {
      tried_substitutions = true;
      if (add_neutral_substitutions(script.original_, replacements)) {
        progressed = true;
        ++repairs;
      }
    }
    if (!progressed) {
      ParseProblem p = v.inconsistency.value_or(v.syntax.value_or(ParseProblem{
          ParseFailure::Inconsistent, 0, "the parse could not be reconciled with bash"}));
      return Unexpected<ParseProblem>(std::move(p));
    }
  }
}

}  // namespace packguard::analyzers::bash
