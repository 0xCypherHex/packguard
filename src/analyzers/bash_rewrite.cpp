// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <array>
#include <cstddef>
#include <set>
#include <utility>

#include <packguard/analyzers/bash_rewrite.hpp>

namespace packguard::analyzers::bash {

namespace {

constexpr std::size_t kNone = std::string_view::npos;
// Longest ${...} or $((...)) that is edited, and how deep they may nest.
constexpr std::size_t kMaxSpan = 4096;
constexpr std::size_t kMaxExpansion = 65536;  // that expansion_end() follows
constexpr unsigned kMaxNesting = 8;
// Reserved words in a row ("fi fi done") that are followed back: no script
// within the depth limit of the parser has more.
constexpr unsigned kMaxClosingChain = 256;
// Bytes read in all to find the ends of here-documents.
constexpr std::size_t kMaxSearch = std::size_t{8} * 1024U * 1024U;

bool is_blank(char c) noexcept {
  return c == ' ' || c == '\t';
}

bool is_space(char c) noexcept {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

bool is_digit(char c) noexcept {
  return c >= '0' && c <= '9';
}

bool is_name_char(char c) noexcept {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || is_digit(c);
}

bool one_of(char c, std::string_view set) noexcept {
  return set.find(c) != std::string_view::npos;
}

template <std::size_t N>
bool contains(const std::array<std::string_view, N>& list, std::string_view word) noexcept {
  return std::find(list.begin(), list.end(), word) != list.end();
}

constexpr std::array<std::string_view, 8> kClosing = {"then", "do",   "done", "fi",
                                                      "else", "elif", "esac", "}"};
// Words after which a command starts, besides operators and line ends.
constexpr std::array<std::string_view, 10> kOpening = {"if",    "then",  "elif", "else", "do",
                                                       "while", "until", "!",    "time", "{"};
// Compound commands the grammar does not accept after '!', 'time', 'coproc'.
constexpr std::array<std::string_view, 12> kCompound = {
    "{", "if", "while", "until", "for", "case", "select", "function", "[[", "!", "time", "coproc"};

// The word at `i`: up to a blank, a line end or an operator.
std::string_view word_at(std::string_view s, std::size_t i) noexcept {
  std::size_t end = i;
  while (end < s.size() && !is_space(s[end]) && !one_of(s[end], ";&|()<>`")) {
    ++end;
  }
  return s.substr(i, end - i);
}

// First position from `i` that is neither a blank nor a line continuation.
std::size_t skip_blanks(std::string_view s, std::size_t i) noexcept {
  while (i < s.size()) {
    if (is_blank(s[i])) {
      ++i;
    } else if (s[i] == '\\' && i + 1 < s.size() && s[i + 1] == '\n') {
      i += 2;
    } else {
      break;
    }
  }
  return i;
}

// An odd number of backslashes before `i`.
bool is_escaped(std::string_view s, std::size_t i) noexcept {
  std::size_t n = 0;
  while (n < i && s[i - 1 - n] == '\\') {
    ++n;
  }
  return n % 2 == 1;
}

// A backslash-newline at `i`.
bool is_continuation(std::string_view s, std::size_t i) noexcept {
  return i + 1 < s.size() && s[i] == '\\' && s[i + 1] == '\n';
}

// Where the text before `i` ends, without blanks and line continuations. A
// comment ends with its line even when a backslash is its last character.
struct Before {
  std::size_t end{0};
  bool comment{false};  // a comment and its line end come before `i`
};

Before text_before(std::string_view s, std::size_t i, const KnownEnds* known) noexcept {
  std::size_t j = i;
  while (j > 0) {
    if (is_blank(s[j - 1]) && !is_escaped(s, j - 1)) {
      --j;
    } else if (j >= 2 && is_continuation(s, j - 2) && !is_escaped(s, j - 2)) {
      if (known != nullptr && known->comments.count(static_cast<std::uint32_t>(j - 1)) != 0) {
        return Before{j, true};
      }
      j -= 2;
    } else {
      break;
    }
  }
  return Before{j, false};
}

std::size_t word_begin(std::string_view s, std::size_t end) noexcept {
  std::size_t begin = end;
  while (begin > 0 && !is_space(s[begin - 1]) && !one_of(s[begin - 1], ";&|()<>`")) {
    --begin;
  }
  return begin;
}

// True when Bash looks for a command at `i`, so that a reserved word there is
// one: after an operator, a line end or a reserved word that is itself in such
// a place. `known`: null when the offsets are not known.
bool at_command_position(std::string_view s, std::size_t i, const KnownEnds* known = nullptr,
                         unsigned depth = 0) noexcept {
  const Before before = text_before(s, i, known);
  const std::size_t j = before.end;
  if (j == 0 || before.comment) {
    return true;
  }
  if (is_escaped(s, j - 1)) {
    return false;
  }
  const char c = s[j - 1];
  if (one_of(c, "\n;()`")) {
    return known == nullptr || known->words.count(static_cast<std::uint32_t>(j)) == 0;
  }
  if (c == '&') {
    return j < 2 || !one_of(s[j - 2], "<>");
  }
  if (c == '|') {
    return j < 2 || s[j - 2] != '>';
  }
  if (j == i || depth >= kMaxNesting) {
    return false;  // glued to the previous word
  }
  std::size_t begin = word_begin(s, j);
  std::string_view word = s.substr(begin, j - begin);
  if (word == "-p") {  // time -p { ...; }
    const std::size_t end = text_before(s, begin, known).end;
    begin = word_begin(s, end);
    word = s.substr(begin, end - begin);
    if (word != "time") {
      return false;
    }
  }
  if (!contains(kOpening, word)) {
    return false;
  }
  if (at_command_position(s, begin, known, depth + 1)) {
    return true;
  }
  const std::size_t stop = text_before(s, begin, known).end;
  const std::size_t previous = word_begin(s, stop);
  const std::string_view last = s.substr(previous, stop - previous);
  if (stop == begin || last.empty()) {
    return false;
  }
  if (last == "}" || last == "fi" || last == "done" || last == "esac") {
    return at_command_position(s, previous, known, depth + 1);  // "fi else"
  }
  // "for NAME do", "function NAME {"
  const std::size_t end = text_before(s, previous, known).end;
  const std::string_view first = s.substr(word_begin(s, end), end - word_begin(s, end));
  return end < previous &&
         ((word == "do" && first == "for") || (word == "{" && first == "function"));
}

// The scans look ahead from many places. A script that makes them read the
// same text again and again is left as it is after this many steps.
class Steps {
 public:
  bool spend(std::size_t n) noexcept {
    left_ = n < left_ ? left_ - n : 0;
    return left_ > 0;
  }

 private:
  std::size_t left_{std::size_t{32} * 1024U * 1024U};
};

// Finds where quoted text, expansions and words end. Every function returns
// the position after the text, or kNone when it is not certain.
class TextScanner {
 public:
  TextScanner(std::string_view source, Steps& steps) : s_(source), steps_(steps) {}

  // `i` at a character that is neither a blank nor a line end. `pattern`: the
  // word may hold extended globs "@(a|b)"; `regex`: also "(a|b)" and "a|b".
  // Returns `i` for an operator.
  [[nodiscard]] std::size_t word(std::size_t i, std::size_t limit, bool regex) const {
    std::size_t k = i;
    while (k < limit && steps_.spend(1)) {
      const char c = s_[k];
      if (is_space(c) || (c == '\\' && k + 1 < limit && s_[k + 1] == '\n')) {
        return c == '\\' ? kNone : k;
      }
      if (c == '(') {
        const bool glob = k > i && one_of(s_[k - 1], "?*+@!");
        if (!glob && !regex) {
          return k == i ? k : kNone;
        }
        k = parentheses(k, limit, false, 0);
      } else if (c == '|' && regex) {
        ++k;
      } else if (one_of(c, ";&|<>)")) {
        return one_of(c, "<>") && k + 1 < limit && s_[k + 1] == '(' ? kNone : k;
      } else {
        k = piece(k, limit, 0);
      }
      if (k == kNone) {
        return kNone;
      }
    }
    return kNone;
  }

  // `i` at a '(' of an arithmetic expression or a subshell.
  [[nodiscard]] std::size_t group(std::size_t i, std::size_t limit) const {
    return parentheses(i, limit, true, 0);
  }

  // One character, or the quoted text, expansion or substitution that starts
  // at `i`. `quoted`: `i` is inside double quotes.
  [[nodiscard]] std::size_t piece(std::size_t i, std::size_t limit, unsigned depth,
                                  bool quoted = false) const {
    if (i >= limit || depth > kMaxNesting || !steps_.spend(1)) {
      return kNone;
    }
    switch (s_[i]) {
      case '\\':
        return i + 1 < limit ? i + 2 : kNone;
      case '\'': {
        if (quoted) {
          return i + 1;
        }
        const std::size_t close = s_.substr(0, limit).find('\'', i + 1);
        return steps_.spend(std::min(close, limit) - i) && close != kNone ? close + 1 : kNone;
      }
      case '"':
        return double_quotes(i, limit, depth);
      case '`':
        for (std::size_t k = i + 1; k < limit && steps_.spend(1); ++k) {
          if (s_[k] == '\\') {
            ++k;
          } else if (s_[k] == '`') {
            return k + 1;
          }
        }
        return kNone;
      case '$':
        break;
      default:
        return i + 1;
    }
    if (i + 1 >= limit) {
      return i + 1;
    }
    switch (s_[i + 1]) {
      case '(':
        return parentheses(i + 1, limit, true, depth + 1);
      case '{':
        return braces(i + 1, limit, depth + 1, quoted);
      case '\'':
        if (quoted) {
          return i + 1;
        }
        for (std::size_t k = i + 2; k < limit && steps_.spend(1); ++k) {
          if (s_[k] == '\\') {
            ++k;
          } else if (s_[k] == '\'') {
            return k + 1;
          }
        }
        return kNone;
      case '"':
        return quoted ? i + 1 : double_quotes(i + 1, limit, depth);
      default:
        return i + 1;
    }
  }

 private:
  [[nodiscard]] std::size_t double_quotes(std::size_t i, std::size_t limit, unsigned depth) const {
    for (std::size_t k = i + 1; k < limit;) {
      if (s_[k] == '"') {
        return k + 1;
      }
      k = piece(k, limit, depth + 1, true);
      if (k == kNone) {
        return kNone;
      }
    }
    return kNone;
  }

  // `i` at '('. `code`: shell code, where a comment, a here-document or a case
  // pattern may hold a ')' that closes nothing.
  [[nodiscard]] std::size_t parentheses(std::size_t i, std::size_t limit, bool code,
                                        unsigned depth) const {
    unsigned open = 0;
    for (std::size_t k = i; k < limit && steps_.spend(1);) {
      const char c = s_[k];
      if (code && ((c == '#' && is_space(s_[k - 1])) || s_.substr(k, 2) == "<<" ||
                   (c == 'c' && word_at(s_, k) == "case"))) {
        return kNone;
      }
      if (c == '(') {
        ++open;
        ++k;
      } else if (c == ')') {
        ++k;
        if (--open == 0) {
          return k;
        }
      } else {
        k = piece(k, limit, depth + 1);
        if (k == kNone) {
          return kNone;
        }
      }
    }
    return kNone;
  }

  // `i` at the '{' of "${".
  [[nodiscard]] std::size_t braces(std::size_t i, std::size_t limit, unsigned depth,
                                   bool quoted) const {
    for (std::size_t k = i + 1; k < limit;) {
      if (s_[k] == '}') {
        return k + 1;
      }
      if (quoted && s_[k] == '\'') {
        return kNone;  // a quote or a character: it depends on the operator
      }
      k = piece(k, limit, depth + 1);
      if (k == kNone) {
        return kNone;
      }
    }
    return kNone;
  }

  std::string_view s_;
  Steps& steps_;
};

class ExtendedEdits {
 public:
  ExtendedEdits(std::string_view source, Edits& edits, bool old_style)
      : s_(source), text_(source, steps_), edits_(edits), rewrite_old_style_(old_style) {}

  using Replacements = std::vector<std::pair<std::size_t, char>>;

  bool run() {
    for (std::size_t i = 0; i < s_.size();) {
      while (quoted_end_ < pending_.size() && i >= pending_[quoted_end_].end) {
        // After the edits of the last character of the word ("$1" -> "${1}").
        insert(pending_[quoted_end_].end, "\"");
        ++quoted_end_;
      }
      while (next_literal_ < literals_.size() && i >= literals_[next_literal_].end) {
        ++next_literal_;
      }
      if (next_literal_ < literals_.size() && i >= literals_[next_literal_].begin) {
        i = literals_[next_literal_].end;
        continue;
      }
      i = step(i);
    }
    for (; quoted_end_ < pending_.size(); ++quoted_end_) {
      insert(pending_[quoted_end_].end, "\"");
    }
    return added_;
  }

  // Operands and operators in turn: "a + $b", not "a b", "/x" or "a > /x".
  [[nodiscard]] bool is_expression(std::size_t k, std::size_t end) const {
    static constexpr std::array<std::string_view, 32> kOperators = {
        "<<=", ">>=", "**", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||",
        "+=",  "-=",  "*=", "/=", "%=", "&=", "^=", "|=", "+",  "-",  "*",
        "/",   "%",   "<",  ">",  "&",  "^",  "|",  "?",  ":",  ","};
    bool operand = false;  // the last thing was one
    unsigned open = 0;
    while (k < end) {
      const char c = s_[k];
      if (is_space(c)) {
        ++k;
      } else if (!operand && one_of(c, "+-!~(")) {
        open += c == '(' ? 1U : 0U;
        ++k;
      } else if (!operand) {
        const std::size_t start = k;
        while (k < end && (is_name_char(s_[k]) || s_[k] == '$' || (s_[k] == '#' && k > start))) {
          const std::size_t next = text_.piece(k, end, 0);
          if (next == kNone) {
            return false;
          }
          k = next;
        }
        if (k < end && s_[k] == '[') {
          Replacements ignored;
          k = subscript(k, end, ignored);
        }
        if (k == start || k == kNone) {
          return false;
        }
        operand = true;
      } else if (c == ')') {
        if (open-- == 0) {
          return false;
        }
        ++k;
      } else if (s_.substr(k, 2) == "++" || s_.substr(k, 2) == "--") {
        k += 2;
      } else {
        const std::string_view rest = s_.substr(k, end - k);
        const auto op = std::find_if(kOperators.begin(), kOperators.end(),
                                     [&](std::string_view o) { return rest.starts_with(o); });
        if (op == kOperators.end() && c != '=') {
          return false;
        }
        k += op == kOperators.end() ? 1 : op->size();
        operand = false;
      }
    }
    return operand && open == 0;
  }

  // `first` after "((" or "$((": returns the position after "))" and fills
  // `list` with the edits, or kNone when this is no arithmetic, or holds
  // something that must stay visible (quotes, command substitutions).
  std::size_t arithmetic(std::size_t first, Replacements* list, unsigned depth) const {
    std::size_t k = first;
    unsigned open = 2;
    const std::size_t limit = std::min(s_.size(), first + kMaxSpan);
    while (k < limit && steps_.spend(1)) {
      const char c = s_[k];
      if (one_of(c, "'\"`\\;\n") || depth > kMaxNesting) {
        return kNone;
      }
      if (c == '$' && k + 1 < limit && one_of(s_[k + 1], "({")) {
        Replacements ignored;
        const bool nested = s_[k + 1] == '(' && k + 2 < limit && s_[k + 2] == '(';
        k = s_[k + 1] == '{' ? expansion(k, ignored, depth + 1)
            : nested         ? arithmetic(k + 3, nullptr, depth + 1)
                             : kNone;
        if (k == kNone) {
          return kNone;
        }
        continue;
      }
      if (c == '(') {
        ++open;
      } else if (c == ')' && --open == 0) {
        // "$((a) | b)" is a command substitution: the last two do not touch.
        if (k <= first || s_[k - 1] != ')') {
          return kNone;
        }
        if (list != nullptr) {
          for (std::size_t at = first; at + 1 < k; ++at) {
            list->emplace_back(at, '1');
          }
        }
        return k + 1;
      }
      ++k;
    }
    return kNone;
  }

 private:
  // Handles the text at `i`; returns where to go on.
  std::size_t step(std::size_t i) {
    if (is_name_char(s_[i]) && !is_digit(s_[i]) && word_start(i)) {
      assignment(i);
    }
    switch (s_[i]) {
      case '\\':
        return escape(i);
      case '$':
        return dollar(i);
      case '[':
        // For Bash "[" is a command like any other; the grammar parses its
        // arguments as an expression and rejects many it does not know.
        if (i + 1 < s_.size() && (is_blank(s_[i + 1]) || continuation(i + 1)) && word_start(i)) {
          put(i, '_');
        } else if (s_.substr(i, 2) == "[[" && word_start(i) && command_position(i) &&
                   (i == 0 || s_[i - 1] != ')')) {
          comparisons(i + 2);
        }
        return i + 1;
      case '=':
        // "==" and "=~" make the grammar read the next word as one pattern
        // token, substitutions included; "=" is the same operator.
        if (i + 2 < s_.size() && one_of(s_[i + 1], "=~") && is_space(s_[i + 2]) && word_start(i)) {
          put(i + 1, ' ');
          return i + 2;
        }
        return i + 1;
      case '^':
        if (word_start(i)) {
          put(i, '.');
        }
        return i + 1;
      case '<':
        return less(i);
      case '>':
        close_descriptor(i);
        return i + 1;
      case '(':
        if (s_.substr(i, 2) != "((") {
          return i + 1;
        }
        if (in_text(i)) {
          put(i, '.');
          put(i + 1, '.');
          return i + 2;
        }
        return command_position(i) ? two_parentheses(i) : i + 1;
      case ';':
        if (i + 1 < s_.size() && one_of(s_[i + 1], ";&")) {
          i += s_.substr(i, 3) == ";;&" ? 3U : 2U;
          patterns(i);
          return i;
        }
        return i + 1;
      case '`': {
        if (rewrite_old_style_ && i != closing_backquote_) {
          return old_style(i);
        }
        // `a``b`: the grammar joins the two in the middle. An empty
        // substitution it does not know.
        const std::size_t next = skip_spaces(i + 1);
        if (next < s_.size() && s_[next] == '`') {
          insert(i + 1, "\"\"");
          return next + 1;
        }
        return i + 1;
      }
      case ')':
        // "*"$x"*);;": the grammar wants a blank there.
        if (s_.substr(i + 1, 2) == ";;") {
          insert(i + 1, " ");
        }
        return i + 1;
      case '!':
      case '}':
      case 'c':
      case 'd':
      case 'e':
      case 'f':
      case 't':
        return word_start(i) ? reserved(i) : i + 1;
      default:
        return i + 1;
    }
  }

  // `...`: either $(...), or without its text when that holds backslashes,
  // which the shell reads before the grammar sees them.
  std::size_t old_style(std::size_t i) {
    const std::size_t end = text_.piece(i, s_.size(), 0);
    if (end == kNone) {
      return i + 1;
    }
    const auto begin = static_cast<std::uint32_t>(i);
    const auto close = static_cast<std::uint32_t>(end - 1);
    added_ = true;
    if (s_.substr(i, end - i).find('\\') != kNone) {
      edits_.hide(s_, begin + 1, close);
      return end;
    }
    edits_.new_style(s_, begin, close);
    closing_backquote_ = close;
    return i + 1;
  }

  void put(std::size_t i, char c) {
    added_ = edits_.replace(static_cast<std::uint32_t>(i), c) || added_;
  }
  void insert(std::size_t i, std::string_view bytes) {
    added_ = edits_.insert(static_cast<std::uint32_t>(i), bytes) || added_;
  }
  void commit(const Replacements& list) {
    for (const auto& [at, c] : list) {
      put(at, c);
    }
  }

  // --- position in the command line ---------------------------------------------------

  [[nodiscard]] bool escaped(std::size_t i) const noexcept { return is_escaped(s_, i); }
  [[nodiscard]] bool continuation(std::size_t i) const noexcept { return is_continuation(s_, i); }
  [[nodiscard]] bool command_position(std::size_t i) const noexcept {
    return at_command_position(s_, i);
  }

  [[nodiscard]] bool word_start(std::size_t i) const noexcept {
    return i == 0 || ((is_space(s_[i - 1]) || one_of(s_[i - 1], ";&|()`")) && !escaped(i - 1)) ||
           (i >= 2 && continuation(i - 2) && word_start_after_continuation(i - 2));
  }
  [[nodiscard]] bool word_start_after_continuation(std::size_t i) const noexcept {
    return i == 0 || is_space(s_[i - 1]) || one_of(s_[i - 1], ";&|()`");
  }

  [[nodiscard]] std::size_t skip_spaces(std::size_t i) const noexcept {
    while (i < s_.size() && (is_space(s_[i]) || continuation(i))) {
      i += s_[i] == '\\' ? 2U : 1U;
    }
    return i;
  }

  // --- patterns ---------------------------------------------------------------------------

  // The words on the right side of "=", "==", "!=" and "=~" in [[ ... ]]
  // ("$dir/$name", "[b]*", "^(a|$b)$", "*"a b"*") and the patterns of a case
  // item. The grammar fails on many that Bash takes. As one quoted string it
  // reads them, with the expansions and substitutions in them.
  struct Span {
    std::size_t begin;
    std::size_t end;
  };

  // The grammar has no trouble with one string in double quotes, nor with a
  // plain word, "$name", "*.deb" or '...' in a case item.
  [[nodiscard]] bool is_simple(Span w, bool case_item) const {
    const std::string_view t = s_.substr(w.begin, w.end - w.begin);
    if (t.front() == '"' || (case_item && t.front() == '\'')) {
      return text_.piece(w.begin, w.end, 0) == w.end;
    }
    const std::string_view name = t.front() == '$' ? t.substr(1) : t;
    return case_item && std::all_of(name.begin(), name.end(), [&](char c) {
             return is_name_char(c) || (t.front() != '$' && one_of(c, "*?.,:/+-%@"));
           });
  }

  // A test inside a substitution of another test comes before the words of
  // the outer one.
  static void keep_sorted(std::vector<Span>& list, std::size_t from, Span item) {
    list.insert(std::upper_bound(list.begin() + static_cast<std::ptrdiff_t>(from), list.end(), item,
                                 [](Span a, Span b) { return a.end < b.end; }),
                item);
  }

  // In a here-document and in "..." the quotes of '$(cmd)' are text and cmd
  // runs, and the scan does not know where it is: such a word is left alone.
  [[nodiscard]] bool may_hide_code(Span w) const {
    bool open = false;
    for (std::size_t k = w.begin; k < w.end;) {
      const bool ansi = s_[k] == '$' && k + 1 < w.end && s_[k + 1] == '\'';
      std::size_t next = k + 1;
      if (s_[k] == '"') {
        open = !open;
      } else {
        next = text_.piece(k, w.end, 0, open);
        if (next == kNone || (!open && (s_[k] == '\'' || ansi) &&
                              s_.substr(k + 1, next - k - 1).find_first_of("$`") != kNone)) {
          return true;
        }
      }
      k = next;
    }
    return false;
  }

  void quote(Span w, bool case_item) {
    if (is_simple(w, case_item) || may_hide_code(w)) {
      return;
    }
    insert(w.begin, "\"");
    keep_sorted(pending_, quoted_end_, w);
    edits_.quoted[static_cast<std::uint32_t>(w.begin)] = static_cast<std::uint32_t>(w.end);
    // The quotes inside become text, and so does what they protect.
    bool open = false;
    for (std::size_t k = w.begin; k < w.end;) {
      const char c = s_[k];
      const bool ansi = c == '$' && k + 1 < w.end && s_[k + 1] == '\'';
      if (c == '"') {
        put(k, '.');
        open = !open;
        ++k;
      } else if (!open && c == '$' && k + 1 < w.end && s_[k + 1] == '"') {
        put(k, '.');
        ++k;
      } else if (!open && (c == '\'' || ansi)) {
        const std::size_t end = text_.piece(k, w.end, 0);
        for (std::size_t at = k; at < end; ++at) {
          if (one_of(s_[at], "'\"`$\\")) {
            put(at, '.');
          }
        }
        keep_sorted(literals_, next_literal_, Span{k, end});
        k = end;
      } else {
        k = text_.piece(k, w.end, 0, open);
      }
    }
  }

  // `i` after "[[".
  void comparisons(std::size_t i) {
    const std::size_t limit = std::min(s_.size(), i + kMaxSpan);
    std::vector<Span> found;
    bool right = false;  // the next word is the right side
    bool regex = false;
    for (std::size_t k = skip_spaces(i); k < limit; k = skip_spaces(k)) {
      const std::size_t end = s_[k] == '#' ? kNone : text_.word(k, limit, right && regex);
      if (end == kNone) {
        return;
      }
      if (end == k) {
        const bool two = k + 1 < limit && s_[k + 1] == s_[k];
        if (!one_of(s_[k], "()<>") && (s_[k] == ';' || !two)) {
          return;  // no operator of a test
        }
        k += one_of(s_[k], "&|") ? 2U : 1U;
        right = false;
        continue;
      }
      const std::string_view w = s_.substr(k, end - k);
      if (w == "]]") {
        for (const Span& p : found) {
          quote(p, false);
        }
        return;
      }
      if (right) {
        found.push_back(Span{k, end});
        right = false;
      } else {
        regex = w == "=~";
        right = regex || w == "=" || w == "==" || w == "!=";
      }
      k = end;
    }
  }

  // `i` after "in" or ";;": the patterns of the next case item.
  void patterns(std::size_t i) {
    const std::size_t limit = std::min(s_.size(), i + kMaxSpan);
    std::size_t k = skip_spaces(i);
    while (k < limit && s_[k] == '#') {
      k = skip_spaces(std::min(s_.find('\n', k), limit));
    }
    if (k < limit && s_[k] == '(') {
      k = skip_blanks(s_, k + 1);
    }
    if (word_at(s_, std::min(k, limit)) == "esac") {
      return;
    }
    std::vector<Span> found;
    for (;;) {
      const std::size_t end = k < limit ? text_.word(k, limit, false) : kNone;
      if (end == kNone || end == k) {
        return;
      }
      found.push_back(Span{k, end});
      k = skip_blanks(s_, end);
      if (k >= limit || !one_of(s_[k], "|)")) {
        return;
      }
      if (s_[k] == ')') {
        break;
      }
      k = skip_blanks(s_, k + 1);
    }
    for (const Span& p : found) {
      quote(p, true);
    }
  }

  // "((" that can only be inside double quotes: "$a(($b)+$c)". There the
  // grammar takes it for the start of an expression.
  [[nodiscard]] bool in_text(std::size_t i) const noexcept {
    if (i == 0 || !(is_name_char(s_[i - 1]) || one_of(s_[i - 1], "\"'}.,:=/%-~^"))) {
      return false;
    }
    const std::string_view word = s_.substr(word_begin(s_, i), i - word_begin(s_, i));
    return word != "for" && !contains(kOpening, word);
  }

  // "((" where a command starts: arithmetic when the second one is closed by
  // the first of "))", otherwise a subshell in a subshell.
  std::size_t two_parentheses(std::size_t i) {
    const std::size_t limit = std::min(s_.size(), i + kMaxSpan);
    const std::size_t inner = text_.group(i + 1, limit);
    if (inner != kNone && (inner >= s_.size() || s_[inner] != ')')) {
      insert(i + 1, " ");  // "((a) || (b))"
      return i + 1;
    }
    // Like $((...)). dash has no such command and runs the text in a subshell:
    // only what cannot be a command with arguments or a path is left out.
    Replacements list;
    const std::size_t end = arithmetic(i + 2, &list, 0);
    if (end == kNone || !is_expression(i + 2, end - 2)) {
      return i + 1;
    }
    commit(list);
    if (closing_word_follows(s_.substr(end))) {
      insert(end, ";");  // "((a)) then"
    }
    return end;
  }

  // "$((" that is not plain arithmetic: "$((a) | b)" is a substitution with a
  // subshell. In "$((0x$(a) + $(b)_C))" the grammar allows no text next to a
  // substitution; an operator between them changes the number only.
  void mixed_arithmetic(std::size_t i) {
    const std::size_t limit = std::min(s_.size(), i + kMaxSpan);
    const std::size_t inner = text_.group(i + 2, limit);
    if (inner == kNone) {
      return;
    }
    if (inner >= s_.size() || s_[inner] != ')') {
      insert(i + 2, " ");
      return;
    }
    for (std::size_t k = i + 3; k + 1 < inner;) {
      const std::size_t next = text_.piece(k, inner, 0);
      if (next == kNone) {
        return;
      }
      if (s_[k] == '`' || (s_[k] == '$' && next > k + 1)) {
        if (is_name_char(s_[k - 1]) && !base_prefix(k)) {
          insert(k, "+");
        }
        if (is_name_char(s_[next]) || one_of(s_[next], "$`")) {
          insert(next, "+");
        }
      }
      k = next;
    }
  }

  // Whether the ')' or '`' in front of `i` ends a word ("$(a)", "`a`") and not
  // a subshell or the pattern of a case item. Quotes may mislead this search:
  // what depends on it is checked in the tree.
  [[nodiscard]] bool after_word(std::size_t i) const noexcept {
    std::size_t k = text_before(s_, i, nullptr).end;
    if (k > 0 && s_[k - 1] == '`') {
      return k != i;
    }
    if (k == 0 || s_[k - 1] != ')') {
      return false;
    }
    unsigned open = 0;
    const std::size_t limit = k > kMaxSpan ? k - kMaxSpan : 0;
    for (--k; k > limit && steps_.spend(1); --k) {
      const char c = s_[k - 1];
      if (c == ')') {
        ++open;
      } else if (c == '(' && open-- == 0) {
        return k > 1 && one_of(s_[k - 2], "$<>=?*+@!");
      } else if (c == ';' && open == 0) {
        return false;
      }
    }
    return false;
  }

  // "x=$(a) 2>f || b": a command without a name. The grammar wants one; with
  // a ';' in between it reads the assignment and the redirections.
  void assignment(std::size_t i) {
    const std::size_t limit = std::min(s_.size(), i + kMaxSpan);
    std::size_t k = i;
    std::size_t end = kNone;  // of the last assignment
    while (k < limit && is_name_char(s_[k]) && !is_digit(s_[k])) {
      std::size_t value = k;
      while (value < limit && is_name_char(s_[value])) {
        ++value;
      }
      if (value < limit && s_[value] == '[') {
        Replacements ignored;
        value = subscript(value, limit, ignored);
      }
      if (value < limit && s_[value] == '+') {
        ++value;
      }
      if (value >= limit || s_[value] != '=' ||
          (end == kNone && (!command_position(i) || after_word(i)))) {
        return;
      }
      ++value;
      const bool empty = value < limit && (is_space(s_[value]) || one_of(s_[value], ";&|<>)"));
      if (value < limit && s_[value] == ')') {
        insert(value, "\"\"");  // "(x=)": the grammar misses the end
      }
      end = empty ? value : text_.word(value, limit, false);
      if (end == kNone) {
        return;
      }
      k = skip_blanks(s_, end);
    }
    bool redirected = false;
    while (end != kNone && k < limit) {
      std::size_t op = k;
      while (op < limit && is_digit(s_[op])) {
        ++op;
      }
      if (s_.substr(k, 2) == "&>") {
        op = k + 1;
      }
      if (op >= limit || !one_of(s_[op], "<>") || s_.substr(op, 2) == "<<") {
        break;
      }
      std::size_t target = op + 1;
      while (target < limit && one_of(s_[target], "<>&|")) {
        ++target;
      }
      target = skip_blanks(s_, target);
      const std::size_t stop = target < limit ? text_.word(target, limit, false) : kNone;
      if (stop == kNone || stop == target) {
        return;
      }
      redirected = true;
      k = skip_blanks(s_, stop);
    }
    if (redirected && (k >= s_.size() || one_of(s_[k], "\n;&|)#`"))) {
      added_ = edits_.end_assignment(static_cast<std::uint32_t>(end)) || added_;
    }
  }

  // ">&- word": the grammar takes the word for the target. A copy of a
  // descriptor instead of a closed one runs the same commands.
  void close_descriptor(std::size_t i) {
    if (s_.substr(i + 1, 2) == "&-" &&
        (i + 3 >= s_.size() || is_space(s_[i + 3]) || one_of(s_[i + 3], ";&|()<>"))) {
      put(i + 2, '1');
    }
  }

  // --- here-documents and here-strings --------------------------------------------------

  std::size_t less(std::size_t i) {
    if (i + 2 >= s_.size() || s_[i + 1] != '<') {
      close_descriptor(i);
      return i + 1;
    }
    if (s_[i + 2] == '<') {
      // "cmd >f <<< word": the grammar allows no here-string after another
      // redirection. The script model recognises "<<<" in the original.
      put(i + 1, ' ');
      put(i + 2, ' ');
      return i + 3;
    }
    if (command_position(i)) {
      insert(i, "\"\" ");  // a here-document needs no command for Bash
    }
    const bool tabs = s_[i + 2] == '-';
    const std::size_t begin = skip_blanks(s_, i + (tabs ? 3 : 2));
    const std::size_t limit = std::min(s_.size(), begin + 256);
    const std::size_t end = begin < limit ? text_.word(begin, limit, false) : kNone;
    if (end == kNone || end == begin) {
      return i + 2;
    }
    const std::string_view word = s_.substr(begin, end - begin);
    if (word.front() == '\\' && std::all_of(word.begin() + 1, word.end(), is_name_char)) {
      put(begin, '\'');  // <<\EOF -> <<'EOF'
      insert(end, "'");
    } else if (word.front() == '=') {
      delimiter_line(end, word, tabs, begin);
    }
    if (one_of(s_[end], ";&|()<>")) {
      insert(end, " ");  // "<<EOF;": the operator would become part of the word
    }
    line_end(end);
    return i + 2;
  }

  // "<<=cut": the grammar allows no '=' there. Another first character on
  // both ends means the same.
  void delimiter_line(std::size_t from, std::string_view word, bool tabs, std::size_t begin) {
    std::size_t line = s_.find('\n', from);
    while (line != kNone && ++line < s_.size() && searched_ < kMaxSearch) {
      const std::size_t stop = std::min(s_.find('\n', line), s_.size());
      searched_ += stop - line + 1;
      std::size_t at = line;
      while (tabs && at < stop && s_[at] == '\t') {
        ++at;
      }
      if (s_.substr(at, stop - at) == word) {
        put(begin, '_');
        put(at, '_');
        return;
      }
      line = stop < s_.size() ? stop : kNone;
    }
  }

  // "<<EOF &", "<<EOF >file;", "<<EOF ||": these operators at the end of the
  // line change nothing about which commands exist, and the grammar does not
  // expect them there (after "||" it reads the document as commands). "|"
  // stays: it says where the output goes.
  void line_end(std::size_t k) {
    Span last{0, 0};
    const std::size_t limit = std::min(s_.size(), k + kMaxSpan);
    for (k = skip_blanks(s_, k); k < limit && s_[k] != '\n'; k = skip_blanks(s_, k)) {
      if (one_of(s_[k], ";&|")) {
        const bool two = k + 1 < limit && s_[k + 1] == s_[k];
        last = Span{k, k + (two ? 2 : 1)};
        k = last.end;
        continue;
      }
      last = Span{0, 0};
      const std::size_t end = s_[k] == '#' ? kNone : text_.word(k, limit, false);
      if (end == kNone) {
        return;
      }
      k = end == k ? k + 1 : end;
    }
    const std::string_view op = s_.substr(last.begin, last.end - last.begin);
    if (op == ";" || op == "&" || op == "&&" || op == "||") {
      for (std::size_t at = last.begin; at < last.end; ++at) {
        put(at, ' ');
      }
    }
  }

  // --- reserved words -------------------------------------------------------------------

  std::size_t reserved(std::size_t i) {
    const std::string_view word = word_at(s_, i);
    const std::size_t end = i + word.size();
    if (word == "!" || word == "time" || word == "coproc") {
      return prefix(i, word);
    }
    if (word == "case" && command_position(i)) {
      const std::size_t limit = std::min(s_.size(), i + kMaxSpan);
      const std::size_t subject = skip_spaces(end);
      const std::size_t stop = subject < limit ? text_.word(subject, limit, false) : kNone;
      const std::size_t in = stop == kNone || stop == subject ? kNone : skip_spaces(stop);
      if (in != kNone && in > stop && word_at(s_, std::min(in, s_.size())) == "in") {
        patterns(in + 2);
      }
      return end;
    }
    if (word == "for") {
      // The word list of a loop and its separator are optional.
      const std::size_t name = skip_blanks(s_, end);
      std::size_t stop = name;
      while (stop < s_.size() && is_name_char(s_[stop])) {
        ++stop;
      }
      const std::size_t next = skip_blanks(s_, stop);
      if (name == end || stop == name || next == stop || !command_position(i)) {
        return end;
      }
      if (word_at(s_, next) == "do") {
        insert(stop, ";");
      } else if (word_at(s_, next) == "in") {
        // An empty list: the body never runs, but it is read like any other.
        const std::size_t list = skip_blanks(s_, next + 2);
        if (list < s_.size() && one_of(s_[list], ";\n#")) {
          put(next, ' ');
          put(next + 1, ' ');
          if (s_[list] != ';') {
            insert(stop, ";");
          }
        }
      }
      return end;
    }
    if (word == "esac" && (!reserved_word_allowed(s_, i, KnownEnds{}) || after_word(i))) {
      put(i, '_');  // "$(case x in a) echo esac;; ...)": an argument
      return end;
    }
    if (word == "}" || word == "fi" || word == "done" || word == "esac") {
      // "{ a; } then", "fi }": Bash needs no separator after a compound
      // command, the grammar does.
      if (closing_word_follows(s_.substr(end)) && command_position(i)) {
        insert(end, ";");
      }
      return end;
    }
    return i + 1;
  }

  // '!', 'time' and 'coproc' change how the exit status, the time or the
  // descriptors of a command are used, not which commands run. The grammar
  // takes a compound command after them for a program called "{" or "if",
  // and "time" itself for a program.
  std::size_t prefix(std::size_t i, std::string_view word) {
    const std::size_t end = i + word.size();
    std::size_t next = skip_blanks(s_, end);
    if (next == end || !command_position(i)) {
      return end;
    }
    const auto compound = [&](std::size_t at) {
      return contains(kCompound, word_at(s_, at)) || (at < s_.size() && s_[at] == '(');
    };
    std::size_t stop = end;
    if (word == "time") {
      if (word_at(s_, next) == "-p") {
        stop = next + 2;
      }
    } else if (word == "coproc" && !compound(next)) {
      // coproc NAME { ...; }: a name only before a compound command.
      const std::size_t name_end = next + word_at(s_, next).size();
      if (const std::size_t body = skip_blanks(s_, name_end); body > name_end && compound(body)) {
        stop = name_end;
      }
    }
    for (std::size_t k = i; k < stop; ++k) {
      if (!is_space(s_[k]) && s_[k] != '\\') {
        put(k, ' ');
      }
    }
    return stop;
  }

  // --- characters -----------------------------------------------------------------------

  // A backslash takes the meaning of the next character away, inside double
  // quotes both are text, and inside single quotes too. A quote after a
  // backslash is left alone: it may be the one that ends a '...' string.
  std::size_t escape(std::size_t i) {
    if (i + 1 < s_.size()) {
      if (one_of(s_[i + 1], kEscapable)) {
        put(i, '.');
        put(i + 1, '.');
      } else if (!one_of(s_[i + 1], "'\"`\n")) {
        put(i, '.');  // "\c" is an ordinary character
      }
    }
    return i + 2;
  }

  [[nodiscard]] bool base_prefix(std::size_t i) const noexcept {
    return i >= 2 && is_digit(s_[i - 2]) &&
           (s_[i - 1] == '#' || (s_[i - 1] == 'x' && s_[i - 2] == '0'));
  }

  std::size_t dollar(std::size_t i) {
    if (i + 1 >= s_.size()) {
      return i + 1;
    }
    const char n = s_[i + 1];
    // "$((0x$(cmd)))", "$((10#$n))": the grammar knows no base in front of an
    // expansion. With an operator there it reads both.
    if (base_prefix(i)) {
      put(i - 1, '+');
    }
    if (n == '$') {
      // The process ID. The grammar misses the end of `...$$`.
      if (i + 2 < s_.size() && s_[i + 2] == '`') {
        insert(i + 1, "{");
        insert(i + 2, "}");
      }
      return i + 2;
    }
    if (n == '{') {
      Replacements list;
      const std::size_t end = expansion(i, list, 0);
      if (end == kNone) {
        return i + 2;
      }
      commit(list);
      return end;
    }
    if (n == '(' && i + 2 < s_.size() && is_space(s_[i + 2])) {
      // An empty substitution the grammar does not know.
      if (const std::size_t next = skip_spaces(i + 2); next < s_.size() && s_[next] == ')') {
        insert(i + 2, "\"\"");
      }
      return i + 2;
    }
    if (n == '(' && i + 2 < s_.size() && s_[i + 2] == '(') {
      Replacements list;
      const std::size_t end = arithmetic(i + 3, &list, 0);
      if (end == kNone) {
        mixed_arithmetic(i);
        return i + 2;
      }
      commit(list);
      return end;
    }
    if (is_digit(n) || (one_of(n, "@*#?-!") && i + 2 < s_.size() && is_name_char(s_[i + 2]))) {
      // "$1_x" is ${1}_x and "$?x" ${?}x for Bash; the grammar reads the
      // names "1_x" and "?x".
      insert(i + 1, "{");
      insert(i + 2, "}");
      return i + 2;
    }
    if (literal_dollar(i)) {
      put(i, '.');
    }
    return i + 1;
  }

  // '$' starts an expansion only before a name, a digit, a special parameter,
  // '{', '(', '[' or a quote. "$\<newline>" is joined with the next line.
  [[nodiscard]] bool literal_dollar(std::size_t i) const noexcept {
    const char n = s_[i + 1];
    if (n == '\\') {
      return i + 2 < s_.size() && s_[i + 2] != '\n';
    }
    // "$`": the backquote ends or starts a substitution, '$' is literal.
    return is_space(n) || one_of(n, "/.,:;|&)]}=%^~+<>`");
  }

  // --- ${...} and $((...)) ----------------------------------------------------------------

  // `i` at "${": returns the position after the matching '}' and fills `list`
  // with the edits of its operand, or kNone when it must stay as it is.
  std::size_t expansion(std::size_t i, Replacements& list, unsigned depth) const {
    const std::size_t limit = std::min(s_.size(), i + kMaxSpan);
    if (depth > kMaxNesting) {
      return kNone;
    }
    std::size_t k = i + 2;
    if (k + 1 < limit && (s_[k] == '#' || s_[k] == '!') && s_[k + 1] != '}' &&
        !one_of(s_[k + 1], ":%-=+/")) {
      ++k;  // ${#NAME}, ${!NAME}
    }
    const std::size_t name = k;
    while (k < limit && is_name_char(s_[k])) {
      ++k;
    }
    if (k == name && k < limit && one_of(s_[k], "@*#?-$!")) {
      ++k;
    }
    if (k == name) {
      return kNone;
    }
    if (k < limit && s_[k] == '[') {
      k = subscript(k, limit, list);
      if (k == kNone) {
        return kNone;
      }
    }
    if (k >= limit) {
      return kNone;
    }
    if (s_[k] == '}') {
      return k + 1;
    }
    if (s_[k] == ':' && k + 1 < limit && !one_of(s_[k + 1], "-=+?")) {
      return operand(k + 1, limit, list, depth, true);
    }
    if (s_[k] == ':') {
      return operand(k + 2, limit, list, depth, false);
    }
    if (one_of(s_[k], "-=+?")) {
      return operand(k + 1, limit, list, depth, false);
    }
    if (one_of(s_[k], "#%^,/")) {
      const char op = s_[k];
      ++k;
      if (k < limit && (s_[k] == op || (op == '/' && one_of(s_[k], "#%")))) {
        ++k;
      }
      return operand(k, limit, list, depth, false);
    }
    return kNone;
  }

  // `k` at '['. "[10#$n]": see dollar().
  std::size_t subscript(std::size_t k, std::size_t limit, Replacements& list) const {
    unsigned open = 0;
    for (; k < limit && steps_.spend(1); ++k) {
      if (s_[k] == '$' && base_prefix(k)) {
        list.emplace_back(k - 1, '+');
      }
      if (one_of(s_[k], "'\"`\\\n") || (s_[k] == '$' && k + 1 < limit && s_[k + 1] == '(')) {
        return kNone;
      }
      if (s_[k] == '[') {
        ++open;
      } else if (s_[k] == ']' && --open == 0) {
        return k + 1;
      }
    }
    return kNone;
  }

  // The word after the operator. Its text only matters for the value, which
  // is read from the original; what Bash executes in it is a command
  // substitution, and quotes change where it ends: both stop the edit.
  std::size_t operand(std::size_t k, std::size_t limit, Replacements& list, unsigned depth,
                      bool number) const {
    const std::size_t first = k;
    const std::size_t outer = list.size();
    while (k < limit && steps_.spend(1)) {
      const char c = s_[k];
      if (c == '}') {
        if (number) {
          list.resize(outer);
          for (std::size_t at = first; at < k; ++at) {
            list.emplace_back(at, '1');
          }
        }
        return k + 1;
      }
      if (one_of(c, "'\"`\n")) {
        return kNone;
      }
      if (c == '\\') {
        if (k + 1 >= limit || s_[k + 1] == '\n') {
          return kNone;
        }
        if (one_of(s_[k + 1], kEscapable)) {
          list.emplace_back(k, '.');
          list.emplace_back(k + 1, '.');
        }
        k += 2;
        continue;
      }
      if (c == '$' && k + 1 < limit) {
        const char n = s_[k + 1];
        if (n == '{') {
          k = expansion(k, list, depth + 1);
        } else if (n == '(') {
          k = k + 2 < limit && s_[k + 2] == '(' ? arithmetic(k + 3, &list, depth + 1) : kNone;
        } else if (is_name_char(n)) {
          k += 2;
          while (k < limit && !is_digit(n) && is_name_char(s_[k])) {
            ++k;
          }
        } else if (literal_dollar(k)) {
          list.emplace_back(k, '.');
          ++k;
        } else {
          k = one_of(n, "'\"`\\") ? kNone : k + 2;
        }
        if (k == kNone) {
          return kNone;
        }
        continue;
      }
      if (one_of(c, "()[]{;&|<> \t")) {
        list.emplace_back(k, '.');
      }
      ++k;
    }
    return kNone;
  }

  static constexpr std::string_view kEscapable = "()[]{};&|<>#!*?$\\ \t";

  std::string_view s_;
  mutable Steps steps_;  // before text_, which refers to it
  TextScanner text_;
  Edits& edits_;
  std::vector<Span> pending_;   // words that get quotes, in order
  std::vector<Span> literals_;  // '...' inside them: nothing more to edit
  std::size_t quoted_end_{0};
  std::size_t next_literal_{0};
  std::size_t searched_{0};
  std::size_t closing_backquote_{kNone};  // of the last `...` made $(...)
  bool rewrite_old_style_;
  bool added_{false};
};

}  // namespace

// --- Edits --------------------------------------------------------------------------------

bool Edits::insert(std::uint32_t offset, std::string_view bytes) {
  const auto [first, last] =
      std::equal_range(inserts.begin(), inserts.end(), Insertion{offset, '\0'},
                       [](const Insertion& a, const Insertion& b) { return a.offset < b.offset; });
  std::string present;
  for (auto it = first; it != last; ++it) {
    present.push_back(it->byte);
  }
  if (present.find(bytes) != std::string::npos) {
    return false;
  }
  std::vector<Insertion> added;
  for (const char c : bytes) {
    added.push_back(Insertion{offset, c});
  }
  inserts.insert(last, added.begin(), added.end());
  return true;
}

bool Edits::end_assignment(std::uint32_t offset) {
  assignments.insert(offset);
  return insert(offset, ";");
}

bool Edits::replace(std::uint32_t offset, char byte) {
  if (offset < replaced_.size() && replaced_[offset] != '\0') {
    return false;
  }
  overwrite(offset, byte);
  return true;
}

void Edits::overwrite(std::uint32_t offset, char byte) {
  if (offset >= replaced_.size()) {
    replaced_.resize(static_cast<std::size_t>(offset) + 1, '\0');
  }
  replaced_[offset] = byte;
}

void Edits::hide(std::string_view source, std::uint32_t begin, std::uint32_t end) {
  for (std::uint32_t i = begin; i < end; ++i) {
    // Lines stay lines: a comment must not grow over the next one.
    overwrite(i, source[i] == '\n' ? '\n' : '_');
  }
  std::erase_if(inserts,
                [&](const Insertion& ins) { return ins.offset >= begin && ins.offset <= end; });
  quoted.erase(quoted.lower_bound(begin), quoted.lower_bound(end));
  assignments.erase(assignments.lower_bound(begin), assignments.upper_bound(end));
  modern.erase(modern.lower_bound(begin - 1), modern.lower_bound(end));
  // Ranges are kept apart: one inside another adds nothing.
  const auto after = hidden.upper_bound(begin);
  if (after != hidden.begin() && end <= std::prev(after)->second) {
    return;
  }
  hidden.erase(hidden.lower_bound(begin), hidden.lower_bound(end));
  hidden[begin] = end;
}

bool Edits::new_style(std::string_view source, std::uint32_t begin, std::uint32_t end) {
  modern[begin] = end;
  bool added = insert(begin, "$");
  overwrite(begin, '(');
  overwrite(end, ')');
  const std::string_view text = source.substr(begin + 1, end - begin - 1);
  if (text.starts_with('(')) {
    added = insert(begin + 1, " ") || added;  // "$((" is arithmetic
  } else if (std::all_of(text.begin(), text.end(), is_space)) {
    added = insert(begin + 1, "\"\"") || added;  // the grammar wants a command
  }
  if (text.find('#') != std::string_view::npos) {
    added = insert(end, "\n") || added;  // a comment ends at the backquote
  }
  return added;
}

std::string Edits::apply(std::string_view source) const {
  std::string out;
  out.reserve(source.size() + inserts.size());
  std::size_t next = 0;
  for (std::size_t i = 0; i <= source.size(); ++i) {
    while (next < inserts.size() && inserts[next].offset == i) {
      out.push_back(inserts[next].byte);
      ++next;
    }
    if (i == source.size()) {
      break;
    }
    out.push_back(i < replaced_.size() && replaced_[i] != '\0' ? replaced_[i] : source[i]);
  }
  return out;
}

// --- The two sets -------------------------------------------------------------------------

bool basic_edits(std::string_view source, Edits& edits, char filler) {
  bool added = false;
  const auto put = [&](std::size_t at, char c) {
    added = edits.replace(static_cast<std::uint32_t>(at), c) || added;
  };
  const auto next_word_is_esac = [&](std::size_t from) {
    while (from < source.size() && is_space(source[from])) {
      ++from;
    }
    return source.substr(from, 4) == "esac" &&
           (from + 4 >= source.size() || is_space(source[from + 4]) || source[from + 4] == ';' ||
            source[from + 4] == ')');
  };
  for (std::size_t i = 0; i + 1 < source.size(); ++i) {
    const char c = source[i];
    const char n = source[i + 1];
    if (c == '$' && n == '$') {
      ++i;  // the process ID: "$$)"
    } else if (c == '$' && n == ')' && (i == 0 || source[i - 1] != '\\')) {
      put(i, filler);
    } else if (c == '<' && n == '>' && (i == 0 || source[i - 1] != '<')) {
      put(i, '>');
    } else if (one_of(c, "!@*+?") && n == '(' && (i == 0 || !one_of(source[i - 1], "$<>\\"))) {
      std::size_t j = i + 2;
      while (j < source.size() && j < i + 258 && source[j] != ')' && source[j] != '(' &&
             !is_space(source[j]) && source[j] != ';' && source[j] != '&') {
        ++j;
      }
      if (j < source.size() && source[j] == ')' && j > i + 2) {
        put(i + 1, filler);
        put(j, filler);
        for (std::size_t k = i + 2; k < j; ++k) {
          if (source[k] == '|') {
            put(k, filler);
          }
        }
        i = j;
      }
    } else if (c == ';' && n == ';' && i + 2 < source.size() && source[i + 2] == '&' &&
               next_word_is_esac(i + 3)) {
      put(i + 2, ' ');
    } else if (c == ';' && n == '&' && (i == 0 || source[i - 1] != ';') &&
               next_word_is_esac(i + 2)) {
      put(i + 1, ';');
    }
  }
  return added;
}

std::size_t arithmetic_expansion_end(std::string_view source, std::size_t at) {
  if (!source.substr(std::min(at, source.size())).starts_with("$((")) {
    return 0;
  }
  Edits none;
  const std::size_t end = ExtendedEdits(source, none, false).arithmetic(at + 3, nullptr, 0);
  return end == kNone ? 0 : end;
}

bool is_arithmetic_command(std::string_view text) {
  Edits none;
  return text.size() > 4 && text.starts_with("((") && text.ends_with("))") &&
         ExtendedEdits(text, none, false).is_expression(2, text.size() - 2);
}

std::size_t expansion_end(std::string_view source, std::size_t at) {
  Steps steps;
  const std::size_t end =
      TextScanner(source, steps).piece(at, std::min(source.size(), at + kMaxExpansion), 0);
  return end == kNone ? 0 : end;
}

std::size_t word_end(std::string_view source, std::size_t at, bool regex) {
  Steps steps;
  const std::size_t limit = std::min(source.size(), at + kMaxExpansion);
  const std::size_t end = TextScanner(source, steps).word(at, limit, regex);
  return end == kNone ? 0 : end;
}

bool extended_edits(std::string_view source, Edits& edits, bool old_style) {
  const bool added = ExtendedEdits(source, edits, old_style).run();
  // '.' cannot become part of a variable name in front of it ("$a$)").
  return basic_edits(source, edits, '.') || added;
}

bool is_reserved_word(std::string_view word) noexcept {
  static constexpr std::array<std::string_view, 17> kWords = {
      "{",     "}",     "if",  "then", "elif", "else", "fi",       "do",    "done",
      "while", "until", "for", "case", "esac", "!",    "function", "select"};
  return contains(kWords, word);
}

bool reserved_word_allowed(std::string_view source, std::size_t offset,
                           const KnownEnds& ends) noexcept {
  // A chain "fi fi fi" is followed back word by word.
  std::size_t at = offset;
  for (unsigned words = 0; words < kMaxClosingChain; ++words) {
    if (at_command_position(source, at, &ends)) {
      return true;
    }
    const std::size_t end = text_before(source, at, &ends).end;
    if (ends.tests.count(static_cast<std::uint32_t>(end)) != 0) {
      return true;  // "[[ ... ]] then"
    }
    const std::size_t begin = word_begin(source, end);
    if (end == at || begin == end) {
      return false;
    }
    const std::string_view previous = source.substr(begin, end - begin);
    if (previous == "}" || previous == "fi" || previous == "done" || previous == "esac") {
      at = begin;
      continue;
    }
    if (at != offset) {
      return false;
    }
    // "case x in esac", "for x do"
    const std::string_view word = word_at(source, offset);
    if (word == "esac") {
      // "case x in esac", not "cmd in esac"
      const std::size_t subject_end = text_before(source, begin, &ends).end;
      const std::size_t subject = word_begin(source, subject_end);
      const std::size_t keyword_end = text_before(source, subject, &ends).end;
      return previous == "in" && keyword_end >= 4 && keyword_end < subject &&
             source.substr(keyword_end - 4, 4) == "case";
    }
    if (word == "do") {
      const std::size_t before = text_before(source, begin, &ends).end;
      return before >= 3 && before < begin && source.substr(before - 3, 3) == "for";
    }
    return false;
  }
  return false;
}

bool starts_compound_command(std::string_view word) noexcept {
  return contains(kCompound, word) || word.starts_with('(');
}

bool closing_word_follows(std::string_view text) noexcept {
  const std::size_t i = skip_blanks(text, 0);
  return i > 0 && contains(kClosing, word_at(text, i));
}

}  // namespace packguard::analyzers::bash
