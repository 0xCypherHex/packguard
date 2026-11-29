// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <array>
#include <string>
#include <utility>

#include <packguard/analyzers/perl_lexer.hpp>

namespace packguard::analyzers::perl {

namespace {

constexpr std::size_t npos = std::string_view::npos;

bool is_alpha(char c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
bool is_digit(char c) noexcept {
  return c >= '0' && c <= '9';
}
bool is_word_start(char c) noexcept {
  return is_alpha(c) || c == '_';
}
bool is_word(char c) noexcept {
  return is_word_start(c) || is_digit(c);
}
bool is_space(char c) noexcept {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
}
bool is_ascii_graphic(char c) noexcept {
  return c > 0x20 && c < 0x7f;
}
std::uint32_t u32(std::size_t v) noexcept {
  return static_cast<std::uint32_t>(v);
}

int hex_value(char c) noexcept {
  if (is_digit(c)) {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

void append_utf8(std::string& out, std::uint32_t cp) {
  if (cp < 0x80U) {
    out.push_back(static_cast<char>(cp));
  } else if (cp < 0x800U) {
    out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else if (cp < 0x10000U) {
    out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else {
    cp = std::min<std::uint32_t>(cp, 0x10FFFFU);
    out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  }
}

// Byte values below 256 stay single bytes (Perl strings without `use utf8`).
void append_code(std::string& out, std::uint32_t cp) {
  if (cp < 0x100U) {
    out.push_back(static_cast<char>(cp));
  } else {
    append_utf8(out, cp);
  }
}

// Closing brace of \x{...}, \o{...}, \N{...}: searched within 64 bytes so a
// string full of unterminated escapes stays linear.
std::size_t find_brace(std::string_view raw, std::size_t open) noexcept {
  const std::size_t limit = std::min(raw.size(), open + 64);
  for (std::size_t k = open + 1; k < limit; ++k) {
    if (raw[k] == '}') {
      return k;
    }
  }
  return npos;
}

// Decodes one escape starting at raw[i] == '\\'; returns the bytes consumed.
std::size_t decode_one_escape(std::string_view raw, std::size_t i, std::string& out, bool& unknown) {
  if (i + 1 >= raw.size()) {
    out.push_back('\\');
    return 1;
  }
  const char e = raw[i + 1];
  switch (e) {
    case 't':
      out.push_back('\t');
      return 2;
    case 'n':
      out.push_back('\n');
      return 2;
    case 'r':
      out.push_back('\r');
      return 2;
    case 'f':
      out.push_back('\f');
      return 2;
    case 'b':
      out.push_back('\b');
      return 2;
    case 'a':
      out.push_back('\a');
      return 2;
    case 'e':
      out.push_back('\x1b');
      return 2;
    case 'x': {
      std::size_t k = i + 2;
      std::uint32_t v = 0;
      if (k < raw.size() && raw[k] == '{') {
        const std::size_t close = find_brace(raw, k);
        if (close == npos) {
          unknown = true;
          return 2;
        }
        for (std::size_t m = k + 1; m < close; ++m) {
          const int h = hex_value(raw[m]);
          if (h >= 0 && v < 0x110000U) {
            v = v * 16U + static_cast<std::uint32_t>(h);
          }
        }
        append_code(out, v);
        return close + 1 - i;
      }
      std::size_t n = 0;
      while (n < 2 && k < raw.size() && hex_value(raw[k]) >= 0) {
        v = v * 16U + static_cast<std::uint32_t>(hex_value(raw[k]));
        ++k;
        ++n;
      }
      append_code(out, v);
      return k - i;
    }
    case 'o': {
      const std::size_t k = i + 2;
      if (k < raw.size() && raw[k] == '{') {
        const std::size_t close = find_brace(raw, k);
        if (close == npos) {
          unknown = true;
          return 2;
        }
        std::uint32_t v = 0;
        for (std::size_t m = k + 1; m < close; ++m) {
          if (raw[m] >= '0' && raw[m] <= '7' && v < 0x110000U) {
            v = v * 8U + static_cast<std::uint32_t>(raw[m] - '0');
          }
        }
        append_code(out, v);
        return close + 1 - i;
      }
      out.push_back('o');
      return 2;
    }
    case 'N': {
      const std::size_t k = i + 2;
      if (k < raw.size() && raw[k] == '{') {
        const std::size_t close = find_brace(raw, k);
        if (close == npos) {
          unknown = true;
          return 2;
        }
        const std::string_view name = raw.substr(k + 1, close - k - 1);
        if (name.size() > 2 && name.starts_with("U+")) {
          std::uint32_t v = 0;
          bool okay = true;
          for (std::size_t m = 2; m < name.size(); ++m) {
            const int h = hex_value(name[m]);
            if (h < 0) {
              okay = false;
              break;
            }
            if (v < 0x110000U) {
              v = v * 16U + static_cast<std::uint32_t>(h);
            }
          }
          if (okay) {
            append_utf8(out, v);
            return close + 1 - i;
          }
        }
        unknown = true;  // a named character: the value needs charnames
        out.push_back('?');
        return close + 1 - i;
      }
      unknown = true;
      return 2;
    }
    case 'c': {
      if (i + 2 < raw.size()) {
        const char ctl = raw[i + 2];
        const char upper = (ctl >= 'a' && ctl <= 'z') ? static_cast<char>(ctl - 32) : ctl;
        out.push_back(static_cast<char>(static_cast<unsigned char>(upper) ^ 64U));
        return 3;
      }
      unknown = true;
      return 2;
    }
    default:
      break;
  }
  if (e >= '0' && e <= '7') {
    std::size_t k = i + 1;
    std::uint32_t v = 0;
    std::size_t n = 0;
    while (n < 3 && k < raw.size() && raw[k] >= '0' && raw[k] <= '7') {
      v = v * 8U + static_cast<std::uint32_t>(raw[k] - '0');
      ++k;
      ++n;
    }
    append_code(out, v);
    return k - i;
  }
  // \\ \" \$ \@ and every other escaped character stand for themselves.
  out.push_back(e);
  return 2;
}

// Case-modification state for \U \L \Q \E \u \l \F.
struct CaseState {
  enum class Mode : std::uint8_t { None, Upper, Lower, Quote };
  std::vector<Mode> stack;
  char next{'\0'};  // 'u' or 'l' for the next character

  void apply(std::string& out, std::string_view text) {
    for (const char c0 : text) {
      char c = c0;
      for (const Mode m : stack) {
        if (m == Mode::Upper && c >= 'a' && c <= 'z') {
          c = static_cast<char>(c - 32);
        } else if (m == Mode::Lower && c >= 'A' && c <= 'Z') {
          c = static_cast<char>(c + 32);
        }
      }
      if (next == 'u' && c >= 'a' && c <= 'z') {
        c = static_cast<char>(c - 32);
      } else if (next == 'l' && c >= 'A' && c <= 'Z') {
        c = static_cast<char>(c + 32);
      }
      next = '\0';
      const bool quote = std::find(stack.begin(), stack.end(), Mode::Quote) != stack.end();
      if (quote && !is_word(c) && static_cast<unsigned char>(c) < 0x80U) {
        out.push_back('\\');
      }
      out.push_back(c);
    }
  }
};

enum class BodyMode : std::uint8_t { String, Pattern };

enum class Brace : std::uint8_t {
  Statement,   // block of a statement: after '}' a new statement starts
  Expression,  // map/grep/sort/print-handle block: after '}' a term follows
  Term,        // subscript, anonymous hash, deref block, do/eval/anonymous sub
};

enum class SubState : std::uint8_t { None, AfterSub, Named };

struct Open {
  std::uint32_t token{0};
  char ch{'('};
  Brace brace{Brace::Statement};
};

struct PendingHeredoc {
  std::uint32_t quote{0};
  std::string terminator;
  bool indented{false};
  bool interpolates{true};
};

constexpr std::array<std::string_view, 9> kQuoteOps = {"q",  "qq", "qw", "qx", "m",
                                                      "s",  "tr", "y",  "qr"};

// Barewords after which Perl expects a term (so '/' starts a pattern, '<'
// a readline, '%' a hash, ...): operators spelled as words, control words
// and the builtins that take arguments.
constexpr std::array<std::string_view, 155> kTermWords = {
    "and", "or", "not", "xor", "if", "elsif", "unless", "while", "until", "foreach", "for",
    "return", "lt", "gt", "le", "ge", "eq", "ne", "cmp", "split", "grep", "map", "join",
    "push", "unshift", "print", "printf", "say", "sort", "reverse", "unlink", "chmod", "chown",
    "die", "warn", "eval", "do", "require", "local", "my", "our", "state", "defined", "ref",
    "scalar", "keys", "values", "each", "exists", "delete", "undef", "lc", "uc", "lcfirst",
    "ucfirst", "length", "chr", "ord", "hex", "oct", "int", "abs", "sqrt", "exp", "log", "sin",
    "cos", "open", "close", "binmode", "system", "exec", "sprintf", "substr", "index",
    "rindex", "sleep", "exit", "kill", "pos", "quotemeta", "chomp", "chop", "chdir", "mkdir",
    "rmdir", "rename", "link", "symlink", "readlink", "utime", "pack", "unpack", "splice",
    "waitpid", "x", "when", "given", "last", "next", "redo", "goto", "dump", "use", "no",
    "package", "lock", "select", "seek", "read", "sysread", "syswrite", "sysopen", "opendir",
    "readdir", "closedir", "stat", "lstat", "glob", "fileno", "truncate", "chroot", "crypt",
    "formline", "study", "tie", "untie", "bless", "readpipe", "readline", "write", "send",
    "recv", "socket", "connect", "bind", "listen", "accept", "shutdown", "setsockopt",
    "getsockopt", "vec", "atan2", "ioctl", "fcntl", "flock", "umask", "syscall", "first",
    "any", "all", "none", "STDIN", "STDOUT", "STDERR",
};

// `before`: declarations at offsets below it are compiled (kNoIndex: all).
bool expects_term_after(std::string_view word, const SubDeclarations& subs,
                        std::uint32_t before) {
  if (std::find(kTermWords.begin(), kTermWords.end(), word) != kTermWords.end()) {
    return true;
  }
  const auto declared = [&](std::string_view name) {
    const auto it = subs.find(name);
    return it != subs.end() && (before == kNoIndex || it->second < before);
  };
  if (declared(word)) {
    return true;
  }
  const std::size_t sep = word.rfind("::");
  return sep != npos && declared(word.substr(sep + 2));
}

bool is_filetest_letter(char c) noexcept {
  constexpr std::string_view letters = "rwxoRWXOezsfdlpSbcugktTBAMC";
  return letters.find(c) != npos;
}

bool is_prototype_text(std::string_view inner) noexcept {
  return inner.find_first_not_of(" \t\n$@%&*\\;+_[]") == npos;
}

class LexerImpl {
 public:
  LexerImpl(Unit& unit, const SubDeclarations& subs, const Limits& limits, std::size_t& budget,
            std::vector<NestedRegion>& nested)
      : u_(unit), s_(unit.text), pos_(unit.begin), end_(unit.end), subs_(subs), limits_(limits),
        budget_(budget), nested_(nested), statement_start_(unit.statements) {}

  std::optional<Problem> run() {
    while (pos_ < end_ && !problem_.has_value() && !stopped_) {
      step();
    }
    if (problem_.has_value()) {
      return problem_;
    }
    if (!pending_.empty()) {
      return Problem{u_.quotes[pending_.front().quote].body,
                     "here-document body missing (the script ends on its opening line)"};
    }
    if (!stack_.empty()) {
      const Token& t = u_.tokens[stack_.back().token];
      return Problem{t.offset, "unbalanced '" + std::string(1, stack_.back().ch) + "'"};
    }
    return std::nullopt;
  }

 private:
  // --- helpers ----------------------------------------------------------------------

  void fail(std::size_t at, std::string message) {
    if (!problem_.has_value()) {
      problem_ = Problem{u32(std::min(at, end_)), std::move(message)};
    }
  }

  [[nodiscard]] char at(std::size_t i) const noexcept { return i < end_ ? s_[i] : '\0'; }

  [[nodiscard]] bool line_start(std::size_t i) const noexcept {
    return i == 0 || s_[i - 1] == '\n';
  }

  [[nodiscard]] const Token* prev() const noexcept {
    return u_.tokens.empty() ? nullptr : &u_.tokens.back();
  }

  [[nodiscard]] bool prev_is(std::string_view text) const noexcept {
    const Token* p = prev();
    return p != nullptr && (p->kind == TokenKind::Operator || p->kind == TokenKind::Identifier) &&
           p->text == text;
  }

  Token& push(TokenKind kind, std::size_t begin, std::size_t end) {
    if (budget_ == 0) {
      fail(begin, "the script has more than " + std::to_string(limits_.max_tokens) + " tokens");
      sink_ = Token{};
      return sink_;
    }
    --budget_;
    Token t;
    t.kind = kind;
    t.offset = u32(begin);
    t.end = u32(end);
    t.text = s_.substr(begin, end - begin);
    t.space_before = space_;
    space_ = false;
    u_.tokens.push_back(t);
    return u_.tokens.back();
  }

  [[nodiscard]] std::size_t skip_spaces(std::size_t i) const noexcept {
    while (i < end_ && is_space(s_[i])) {
      ++i;
    }
    return i;
  }

  // Index of the closing delimiter of a body starting at `i`, or npos.
  [[nodiscard]] std::size_t find_close(std::size_t i, char open, char close) const noexcept {
    std::size_t depth = 1;
    for (; i < end_; ++i) {
      const char c = s_[i];
      if (c == '\\') {
        ++i;
        continue;
      }
      if (open != close && c == open) {
        ++depth;
      } else if (c == close) {
        if (open == close || --depth == 0) {
          return i;
        }
      }
    }
    return npos;
  }

  static char closing_of(char open) noexcept {
    switch (open) {
      case '(':
        return ')';
      case '[':
        return ']';
      case '{':
        return '}';
      case '<':
        return '>';
      default:
        return open;
    }
  }

  // Multi-line constructs and here-documents opened on the same line are
  // ambiguous for a line-oriented reader: refuse them.
  void check_heredoc_overlap(std::size_t begin, std::size_t end) {
    if (pending_.empty()) {
      return;
    }
    if (s_.substr(begin, end - begin).find('\n') != npos) {
      fail(begin, "a multi-line quote shares its line with a here-document");
    }
  }

  // --- the main loop ---------------------------------------------------------------

  void step() {
    const char c = s_[pos_];
    if (c == '\n') {
      if (!pending_.empty()) {
        read_heredoc_bodies();
        space_ = true;
        return;
      }
      ++pos_;
      space_ = true;
      return;
    }
    if (is_space(c)) {
      ++pos_;
      space_ = true;
      return;
    }
    if (c == '#') {
      while (pos_ < end_ && s_[pos_] != '\n') {
        ++pos_;
      }
      space_ = true;
      return;
    }
    if (c == '=' && line_start(pos_) && is_alpha(at(pos_ + 1))) {
      if (statement_start_) {
        skip_pod();
        space_ = true;
        return;
      }
      if (expect_term_) {
        fail(pos_, "POD marker in the middle of a statement");
        return;
      }
    }
    if (static_cast<unsigned char>(c) >= 0x80U) {
      fail(pos_, "non-ASCII byte in code (only strings, comments and POD may contain them)");
      return;
    }
    if (!is_ascii_graphic(c)) {
      fail(pos_, "control character in code");
      return;
    }
    if (is_word_start(c)) {
      lex_word();
      return;
    }
    if (is_digit(c) || (c == '.' && is_digit(at(pos_ + 1)) && expect_term_)) {
      lex_number();
      return;
    }
    switch (c) {
      case '$':
      case '@':
        lex_sigil();
        return;
      case '%':
      case '&':
      case '*':
        if (expect_term_) {
          lex_sigil();
          return;
        }
        break;
      case '\'':
        lex_simple_quote(QuoteKind::Single, pos_, pos_ + 1, '\'');
        return;
      case '"':
        lex_simple_quote(QuoteKind::Double, pos_, pos_ + 1, '"');
        return;
      case '`':
        lex_simple_quote(QuoteKind::Command, pos_, pos_ + 1, '`');
        return;
      case '/':
        if (expect_term_) {
          lex_pattern(QuoteKind::Match, pos_, pos_ + 1, '/');
          return;
        }
        break;
      case '?':
        if (expect_term_) {
          fail(pos_, "'?PATTERN?' match without 'm' is not supported");
          return;
        }
        break;
      case '<':
        if (expect_term_ || print_handle_heredoc()) {
          lex_angle();
          return;
        }
        break;
      case '-':
        if (expect_term_ && is_filetest_letter(at(pos_ + 1)) && !is_word(at(pos_ + 2))) {
          const std::size_t b = pos_;
          pos_ += 2;
          push(TokenKind::FileTest, b, pos_);
          after_term_like(true);
          return;
        }
        break;
      default:
        break;
    }
    lex_operator();
  }

  // print $fh <<EOF / say {$fh} <<EOF: the variable is a filehandle and the
  // here-document is the list.
  [[nodiscard]] bool print_handle_heredoc() const noexcept {
    if (at(pos_ + 1) != '<') {
      return false;
    }
    // perl treats `print $fh <<X` as a here-document only for <<IDENT,
    // <<"X" and <<'X' (toke.c); <<~ and <<\ there are a shift.
    const char n = at(pos_ + 2);
    if (!(is_word_start(n) || n == '"' || n == '\'')) {
      return false;
    }
    const std::size_t count = u_.tokens.size();
    if (count < 2 || u_.tokens[count - 1].kind != TokenKind::Variable) {
      return false;
    }
    std::size_t k = count - 2;
    if (u_.tokens[k].kind == TokenKind::Operator && u_.tokens[k].text == "(" && k > 0) {
      --k;
    }
    const Token& w = u_.tokens[k];
    return w.kind == TokenKind::Identifier &&
           (w.text == "print" || w.text == "printf" || w.text == "say");
  }

  void after_term_like(bool expect_term) {
    expect_term_ = expect_term;
    statement_start_ = false;
  }

  void skip_pod() {
    // From this line to the line after "=cut" (or the end of the text).
    std::size_t i = pos_;
    while (i < end_) {
      const std::size_t nl = s_.find('\n', i);
      const std::size_t line_end = nl == npos || nl > end_ ? end_ : nl;
      const std::string_view line = s_.substr(i, line_end - i);
      const bool cut = line.starts_with("=cut") && (line.size() == 4 || !is_alpha(line[4]));
      i = line_end == end_ ? end_ : line_end + 1;
      if (cut) {
        break;
      }
    }
    pos_ = i;
  }

  // --- words ---------------------------------------------------------------------------

  [[nodiscard]] std::size_t scan_identifier(std::size_t i, bool allow_apostrophe) const noexcept {
    const std::size_t start = i;
    while (i < end_) {
      if (is_word(s_[i])) {
        ++i;
      } else if (s_[i] == ':' && at(i + 1) == ':' && i > start) {
        i += 2;  // Foo::Bar, Foo:: (a trailing package separator names the package)
      } else if (allow_apostrophe && s_[i] == '\'' && i > start && is_word_start(at(i + 1))) {
        // Old package separator (Foo'bar == Foo::bar), still accepted by Perl 5.36-5.40.
        const std::string_view so_far = s_.substr(start, i - start);
        if (std::find(kQuoteOps.begin(), kQuoteOps.end(), so_far) != kQuoteOps.end()) {
          break;
        }
        ++i;
      } else {
        break;
      }
    }
    return i;
  }

  void lex_word() {
    const std::size_t b = pos_;
    const std::size_t e = scan_identifier(pos_, true);
    const std::string_view word = s_.substr(b, e - b);

    // Repetition operator in operator position: "x", "x3", "x=".
    if (!expect_term_ && (word == "x" || (word.size() > 1 && word[0] == 'x' &&
                                          std::all_of(word.begin() + 1, word.end(), is_digit)))) {
      if (word == "x" && at(e) == '=' && at(e + 1) != '=' && at(e + 1) != '>' &&
          at(e + 1) != '~') {
        pos_ = e + 1;
        push(TokenKind::Operator, b, pos_);
      } else {
        pos_ = b + 1;
        push(TokenKind::Operator, b, pos_);
      }
      after_term_like(true);
      return;
    }

    // Version strings: v5, v5.36.0
    if (word.size() > 1 && word[0] == 'v' && std::all_of(word.begin() + 1, word.end(), is_digit)) {
      std::size_t k = e;
      while (at(k) == '.' && is_digit(at(k + 1))) {
        k += 2;
        while (is_digit(at(k))) {
          ++k;
        }
      }
      pos_ = k;
      push(TokenKind::Number, b, pos_);
      after_term_like(false);
      return;
    }

    const bool after_arrow = prev_is("->");
    const std::size_t next = skip_spaces(e);
    const bool fat_comma = at(next) == '=' && at(next + 1) == '>';
    const bool hash_key = prev_is("{") && at(next) == '}';
    const bool sub_name = sub_state_ == SubState::AfterSub;

    if (!after_arrow && !fat_comma && !hash_key && !sub_name &&
        std::find(kQuoteOps.begin(), kQuoteOps.end(), word) != kQuoteOps.end()) {
      lex_quote_op(word, b, e);
      return;
    }

    if (word == "__END__" || word == "__DATA__") {
      if (!after_arrow && !fat_comma && !hash_key) {
        u_.data_section = u32(b);
        stopped_ = true;
        return;
      }
    }

    if (word == "format" && statement_start_ && !fat_comma) {
      std::size_t k = next;
      if (is_word_start(at(k))) {
        k = skip_spaces(scan_identifier(k, false));
      }
      if (at(k) == '=' && at(k + 1) != '>' && at(k + 1) != '=' && at(k + 1) != '~') {
        fail(b, "format declarations are not supported");
        return;
      }
    }

    pos_ = e;
    push(TokenKind::Identifier, b, e);
    const bool was_statement_start = statement_start_;

    if (sub_state_ == SubState::AfterSub) {
      sub_state_ = SubState::Named;
      after_term_like(false);
      return;
    }
    if (word == "sub" && !after_arrow && !fat_comma && !hash_key) {
      sub_state_ = SubState::AfterSub;
      after_term_like(true);
      return;
    }
    // LABEL: at the start of a statement.
    if (was_statement_start && at(e) == ':' && at(e + 1) != ':' && !fat_comma) {
      label_pending_ = true;
    }
    if (after_arrow) {
      after_term_like(false);  // method name
      return;
    }
    if (fat_comma || hash_key) {
      after_term_like(false);
      return;
    }
    // print FH LIST / printf STDERR ...: a bareword filehandle precedes the list.
    const std::size_t count = u_.tokens.size();
    if (count >= 2 && u_.tokens[count - 2].kind == TokenKind::Identifier &&
        (u_.tokens[count - 2].text == "print" || u_.tokens[count - 2].text == "printf" ||
         u_.tokens[count - 2].text == "say")) {
      after_term_like(true);
      return;
    }
    after_term_like(
        expects_term_after(word, subs_, u_.anchor.has_value() ? kNoIndex : u32(b)));
  }

  void lex_number() {
    const std::size_t b = pos_;
    std::size_t i = pos_;
    if (s_[i] == '0' && (at(i + 1) == 'x' || at(i + 1) == 'X')) {
      i += 2;
      while (hex_value(at(i)) >= 0 || at(i) == '_') {
        ++i;
      }
    } else if (s_[i] == '0' && (at(i + 1) == 'o' || at(i + 1) == 'O') && is_digit(at(i + 2))) {
      i += 2;
      while ((at(i) >= '0' && at(i) <= '7') || at(i) == '_') {
        ++i;
      }
    } else if (s_[i] == '0' && (at(i + 1) == 'b' || at(i + 1) == 'B')) {
      i += 2;
      while (at(i) == '0' || at(i) == '1' || at(i) == '_') {
        ++i;
      }
    } else {
      while (is_digit(at(i)) || at(i) == '_') {
        ++i;
      }
      if (at(i) == '.' && at(i + 1) != '.') {
        ++i;
        while (is_digit(at(i)) || at(i) == '_') {
          ++i;
        }
        // Dotted decimal version string: 5.36.0
        while (at(i) == '.' && is_digit(at(i + 1))) {
          i += 2;
          while (is_digit(at(i))) {
            ++i;
          }
        }
      }
      if ((at(i) == 'e' || at(i) == 'E') &&
          (is_digit(at(i + 1)) || ((at(i + 1) == '+' || at(i + 1) == '-') && is_digit(at(i + 2))))) {
        i += 2;
        while (is_digit(at(i))) {
          ++i;
        }
      }
    }
    pos_ = i;
    push(TokenKind::Number, b, i);
    after_term_like(false);
  }

  // --- variables -----------------------------------------------------------------------

  static bool is_punct_var(char c) noexcept {
    constexpr std::string_view punct = "&`'+!@/\\,;.<>()[]|?\"-=~^:%*0";
    return punct.find(c) != npos;
  }

  void lex_sigil() {
    const std::size_t b = pos_;
    const char sigil = s_[pos_];
    std::size_t i = pos_ + 1;
    // $# : last index of an array, or a cast of an expression
    if (sigil == '$' && at(i) == '#') {
      if (at(i + 1) == '{' || at(i + 1) == '$') {
        pos_ = i + 1;
        push(TokenKind::Cast, b, pos_);
        after_term_like(true);
        return;
      }
      if (is_word_start(at(i + 1)) || (at(i + 1) == ':' && at(i + 2) == ':')) {
        const std::size_t e = scan_identifier(at(i + 1) == ':' ? i + 3 : i + 1, true);
        pos_ = e;
        push(TokenKind::Variable, b, e);
        after_term_like(false);
        return;
      }
      pos_ = i + 1;  // the (removed) $# variable
      push(TokenKind::Variable, b, pos_);
      after_term_like(false);
      return;
    }
    const char c = at(i);
    if (is_space(c) && sigil != '$' && sigil != '@') {
      // "% 2" etc. in term position is not a hash; let the operator lexer handle it.
      lex_operator();
      return;
    }
    if (c == '{') {
      // ${name} in code is $name; anything else is a dereference block.
      std::size_t k = skip_spaces(i + 1);
      std::size_t name_begin = k;
      if (at(k) == '^') {
        ++k;
      }
      const std::size_t name_end = scan_identifier(k, false);
      const std::size_t close = skip_spaces(name_end);
      if (name_end > name_begin && at(close) == '}' &&
          (is_word_start(at(name_begin)) || at(name_begin) == '^' || is_digit(at(name_begin)))) {
        pos_ = close + 1;
        Token& t = push(TokenKind::Variable, b, pos_);
        // Normalise to "<sigil><name>" by pointing at a stable spelling: keep the
        // raw text, analyzers use variable_name().
        t.text = s_.substr(b, pos_ - b);
        after_term_like(false);
        return;
      }
      pos_ = i;
      push(TokenKind::Cast, b, pos_);
      after_term_like(true);
      return;
    }
    if (c == '$') {
      // $$x, @$x, %$x, &$x, *$x: a cast; a lone $$ is the process id.
      const char d = at(i + 1);
      if (is_word_start(d) || d == '{' || d == '$' || d == ':' || d == '_') {
        pos_ = i;
        push(TokenKind::Cast, b, pos_);
        after_term_like(true);
        return;
      }
      if (sigil == '$') {
        pos_ = i + 1;
        push(TokenKind::Variable, b, pos_);
        after_term_like(false);
        return;
      }
      pos_ = i;
      push(TokenKind::Cast, b, pos_);
      after_term_like(true);
      return;
    }
    if (is_word_start(c) || (c == ':' && at(i + 1) == ':' && (is_word_start(at(i + 2)) ||
                                                             sigil == '%' || sigil == '*'))) {
      const std::size_t e = c == ':' ? scan_identifier_after_colons(i) : scan_identifier(i, true);
      pos_ = e;
      push(TokenKind::Variable, b, e);
      after_term_like(false);
      return;
    }
    if (is_digit(c)) {
      std::size_t e = i;
      while (is_digit(at(e))) {
        ++e;
      }
      pos_ = e;
      push(TokenKind::Variable, b, e);
      after_term_like(false);
      return;
    }
    if (sigil == '$' && c == '^' && (is_alpha(at(i + 1)) || at(i + 1) == '[' ||
                                     at(i + 1) == ']' || at(i + 1) == '_' || at(i + 1) == '?' ||
                                     at(i + 1) == '\\' || at(i + 1) == '^')) {
      pos_ = i + 2;
      push(TokenKind::Variable, b, pos_);
      after_term_like(false);
      return;
    }
    if (sigil == '$' && is_punct_var(c)) {
      pos_ = i + 1;
      push(TokenKind::Variable, b, pos_);
      after_term_like(false);
      return;
    }
    if ((sigil == '@' || sigil == '%') && (c == '-' || c == '+' || c == '_')) {
      pos_ = i + 1;
      push(TokenKind::Variable, b, pos_);
      after_term_like(false);
      return;
    }
    if (sigil == '%' && c == '^' && at(i + 1) == 'H') {
      pos_ = i + 2;
      push(TokenKind::Variable, b, pos_);
      after_term_like(false);
      return;
    }
    if (sigil == '$' || sigil == '@') {
      fail(b, std::string("unsupported use of '") + sigil + "'");
      return;
    }
    // '%', '&', '*' in term position without a name: let the operator lexer decide
    // (e.g. '&&' at the start of a continued line).
    lex_operator();
  }

  [[nodiscard]] std::size_t scan_identifier_after_colons(std::size_t i) const noexcept {
    // $::x, %::, *::foo
    std::size_t e = i + 2;
    return is_word_start(at(e)) ? scan_identifier(e, true) : e;
  }

  // --- operators -----------------------------------------------------------------------

  void lex_operator() {
    static constexpr std::array<std::string_view, 53> kOps = {
        "<=>", "**=", "||=", "&&=", "//=", "<<=", ">>=", "...", "&.=", "|.=",
        "^.=",  "->",  "++",  "--",  "**",  "=~",  "!~",  "==",  "!=",  "<=",  ">=",
        "&&",   "||",  "//",  "..",  "::",  "<<",  ">>",  "+=",  "-=",  "*=",  "/=",
        ".=",   "%=",  "&=",  "|=",  "^=",  "=>",  "~~",  "&.",  "|.",  "^.",  "~.",
        "+",    "-",   "*",   "/",   "%",   ".",   "<",   ">",   "=",   "!",
    };
    static constexpr std::string_view kSingles = "~\\?:,;()[]{}&|^";
    const std::size_t b = pos_;
    std::size_t len = 0;
    for (const std::string_view op : kOps) {
      if (pos_ + op.size() <= end_ && s_.substr(pos_, op.size()) == op) {
        len = op.size();
        break;
      }
    }
    if (len == 0) {
      if (kSingles.find(s_[pos_]) == npos) {
        fail(pos_, std::string("unexpected character '") + s_[pos_] + "'");
        return;
      }
      len = 1;
    }
    const std::string_view op = s_.substr(pos_, len);
    pos_ += len;
    Token& t = push(TokenKind::Operator, b, pos_);
    if (problem_.has_value()) {
      return;
    }
    const std::uint32_t index = u32(u_.tokens.size() - 1);
    const char c = op[0];
    if (len == 1 && (c == '(' || c == '[' || c == '{')) {
      if (stack_.size() >= limits_.max_depth) {
        fail(b, "brackets nested deeper than " + std::to_string(limits_.max_depth));
        return;
      }
      Open o;
      o.token = index;
      o.ch = c;
      if (c == '{') {
        o.brace = classify_brace(index);
      } else if (c == '(' && (sub_state_ == SubState::AfterSub || sub_state_ == SubState::Named)) {
        // sub NAME (PROTOTYPE) or a signature.
        const std::size_t window = std::min(end_, pos_ + 256);
        const std::size_t found = s_.substr(pos_, window - pos_).find(')');
        const std::size_t close = found == npos ? npos : pos_ + found;
        if (close != npos && is_prototype_text(s_.substr(pos_, close - pos_))) {
          const bool spaced = t.space_before;
          u_.tokens.pop_back();
          ++budget_;
          space_ = spaced;
          pos_ = close + 1;
          push(TokenKind::Prototype, b, pos_);
          after_term_like(true);
          return;
        }
      }
      stack_.push_back(o);
      statement_start_ = c == '{' && o.brace == Brace::Statement;
      expect_term_ = true;
      if (c == '{') {
        sub_state_ = SubState::None;
        label_pending_ = false;
      }
      return;
    }
    if (len == 1 && (c == ')' || c == ']' || c == '}')) {
      const char want = c == ')' ? '(' : (c == ']' ? '[' : '{');
      if (stack_.empty() || stack_.back().ch != want) {
        fail(b, std::string("unbalanced '") + c + "'");
        return;
      }
      const Open o = stack_.back();
      stack_.pop_back();
      u_.tokens[o.token].match = index;
      u_.tokens[index].match = o.token;
      if (c == '}') {
        expect_term_ = o.brace != Brace::Term;
        statement_start_ = o.brace == Brace::Statement;
      } else {
        expect_term_ = false;
        statement_start_ = false;
      }
      return;
    }
    if (op == ";") {
      sub_state_ = SubState::None;
      label_pending_ = false;
      expect_term_ = true;
      // for (;;) separators are not statement boundaries.
      statement_start_ = stack_.empty() ? u_.statements : stack_.back().ch == '{';
      return;
    }
    if (op == ":" && label_pending_) {
      label_pending_ = false;
      expect_term_ = true;
      statement_start_ = true;
      return;
    }
    if (op == "++" || op == "--") {
      // Prefix keeps expecting a term; postfix is followed by an operator.
      statement_start_ = false;
      return;
    }
    if (op == "->") {
      // ->[ ->{ ->( ->@* ->%* ->$* ->&* ->** ->$#* ->@[ ->@{
      const char n = at(pos_);
      if ((n == '@' || n == '%' || n == '$' || n == '&' || n == '*') &&
          (at(pos_ + 1) == '*' || at(pos_ + 1) == '[' || at(pos_ + 1) == '{' ||
           (n == '$' && at(pos_ + 1) == '#' && at(pos_ + 2) == '*'))) {
        const std::size_t pb = pos_;
        pos_ += (n == '$' && at(pos_ + 1) == '#') ? std::size_t{3}
                : (at(pos_ + 1) == '*' ? std::size_t{2} : std::size_t{1});
        push(TokenKind::Operator, pb, pos_);
        expect_term_ = false;
        statement_start_ = false;
        return;
      }
      expect_term_ = false;  // a method name or a subscript follows
      statement_start_ = false;
      return;
    }
    expect_term_ = true;
    statement_start_ = false;
  }

  Brace classify_brace(std::uint32_t index) {
    if (index == 0) {
      return Brace::Statement;
    }
    const Token& p = u_.tokens[index - 1];
    if (sub_state_ == SubState::AfterSub) {
      return Brace::Term;  // anonymous sub
    }
    if (sub_state_ == SubState::Named) {
      return Brace::Statement;
    }
    switch (p.kind) {
      case TokenKind::Cast:
      case TokenKind::Variable:
      case TokenKind::Number:
      case TokenKind::Quote:
        return Brace::Term;
      case TokenKind::FileTest:
        return Brace::Term;
      case TokenKind::Prototype:
        return Brace::Statement;
      case TokenKind::Identifier: {
        const std::string_view w = p.text;
        if (w == "do" || w == "eval" || w == "sub" || w == "return") {
          return Brace::Term;
        }
        if (w == "map" || w == "grep" || w == "sort" || w == "print" || w == "printf" ||
            w == "say" || w == "exec" || w == "system") {
          return Brace::Expression;
        }
        if (w == "BEGIN" || w == "END" || w == "INIT" || w == "CHECK" || w == "UNITCHECK" ||
            w == "else" || w == "continue" || w == "default") {
          return Brace::Statement;
        }
        if (index >= 2 && u_.tokens[index - 2].kind == TokenKind::Identifier &&
            u_.tokens[index - 2].text == "package") {
          return Brace::Statement;
        }
        return Brace::Expression;
      }
      case TokenKind::Operator:
        break;
    }
    const std::string_view o = p.text;
    if (o == "->" || o == "]") {
      return Brace::Term;
    }
    if (o == "}") {
      // A chained subscript after a subscript; a block after a block.
      if (p.match != kNoIndex) {
        // Find the brace kind recorded when it was opened: subscripts follow a
        // variable, '->', ']' or '}'.
        const std::uint32_t opener = p.match;
        if (opener > 0) {
          const Token& before = u_.tokens[opener - 1];
          if (before.kind == TokenKind::Variable || before.kind == TokenKind::Cast ||
              (before.kind == TokenKind::Operator &&
               (before.text == "->" || before.text == "]"))) {
            return Brace::Term;
          }
        }
      }
      return Brace::Statement;
    }
    if (o == ")" || o == ";" || o == "{") {
      return Brace::Statement;
    }
    if (o == ":" && statement_start_) {
      return Brace::Statement;
    }
    return Brace::Term;  // anonymous hash after an operator
  }

  // --- quotes ----------------------------------------------------------------------------

  Quote& new_quote(QuoteKind kind, char open, char close) {
    Quote q;
    q.kind = kind;
    q.open = open;
    q.close = close;
    u_.quotes.push_back(std::move(q));
    return u_.quotes.back();
  }

  void finish_quote_token(std::size_t b, std::size_t e) {
    const std::uint32_t qi = u32(u_.quotes.size() - 1);
    pos_ = e;
    Token& t = push(TokenKind::Quote, b, e);
    t.quote = qi;
    after_term_like(false);
  }

  void lex_simple_quote(QuoteKind kind, std::size_t b, std::size_t body, char delim) {
    const char close = closing_of(delim);
    const std::size_t end = find_close(body, delim, close);
    if (end == npos) {
      fail(b, "unterminated string");
      return;
    }
    check_heredoc_overlap(b, end);
    Quote& q = new_quote(kind, delim, close);
    q.body = u32(body);
    q.body_end = u32(end);
    fill_body(q, kind, delim, close);
    if (problem_.has_value()) {
      return;
    }
    finish_quote_token(b, end + 1);
  }

  void fill_body(Quote& q0, QuoteKind kind, char open, char close) {
    const std::size_t qi = u_.quotes.size() - 1;
    const std::string_view raw = s_.substr(q0.body, q0.body_end - q0.body);
    switch (kind) {
      case QuoteKind::Single: {
        Part p;
        p.text = decode_single_escapes(raw, open, close);
        u_.quotes[qi].parts.push_back(std::move(p));
        return;
      }
      case QuoteKind::Words: {
        const std::string text = decode_single_escapes(raw, open, close);
        std::size_t i = 0;
        while (i < text.size()) {
          while (i < text.size() && is_space(text[i])) {
            ++i;
          }
          std::size_t k = i;
          while (k < text.size() && !is_space(text[k])) {
            ++k;
          }
          if (k > i) {
            u_.quotes[qi].words.push_back(text.substr(i, k - i));
          }
          i = k;
        }
        return;
      }
      case QuoteKind::Double:
      case QuoteKind::Command:
        if (kind == QuoteKind::Command && open == '\'') {
          Part p;
          p.text = decode_single_escapes(raw, open, close);
          u_.quotes[qi].parts.push_back(std::move(p));
          return;
        }
        u_.quotes[qi].interpolates = true;
        scan_interpolating(qi, q0.body, q0.body_end, BodyMode::String, {});
        return;
      default:
        return;
    }
  }

  void lex_quote_op(std::string_view word, std::size_t b, std::size_t word_end) {
    std::size_t i = word_end;
    const std::size_t spaced = skip_spaces(i);
    const bool had_space = spaced != i;
    i = spaced;
    const char d = at(i);
    if (i >= end_) {
      fail(b, "unterminated quote-like operator '" + std::string(word) + "'");
      return;
    }
    if (had_space && (d == '#' || d == ',' || d == ';' || d == ')' || d == '=')) {
      fail(b, "ambiguous delimiter after quote-like operator '" + std::string(word) + "'");
      return;
    }
    if (is_word(d) || !is_ascii_graphic(d)) {
      fail(b, "unsupported delimiter after quote-like operator '" + std::string(word) + "'");
      return;
    }
    const char close = closing_of(d);
    const std::size_t body = i + 1;
    if (word == "q" || word == "qq" || word == "qw" || word == "qx") {
      const std::size_t end = find_close(body, d, close);
      if (end == npos) {
        fail(b, "unterminated quote-like operator '" + std::string(word) + "'");
        return;
      }
      check_heredoc_overlap(b, end);
      const QuoteKind kind = word == "q"    ? QuoteKind::Single
                             : word == "qq" ? QuoteKind::Double
                             : word == "qw" ? QuoteKind::Words
                                            : QuoteKind::Command;
      Quote& q = new_quote(kind, d, close);
      q.body = u32(body);
      q.body_end = u32(end);
      fill_body(q, kind, d, close);
      if (problem_.has_value()) {
        return;
      }
      finish_quote_token(b, end + 1);
      return;
    }
    if (word == "m" || word == "qr") {
      lex_pattern(word == "m" ? QuoteKind::Match : QuoteKind::Regex, b, body, d);
      return;
    }
    // s, tr, y: two parts.
    const std::size_t end1 = find_close(body, d, close);
    if (end1 == npos) {
      fail(b, "unterminated quote-like operator '" + std::string(word) + "'");
      return;
    }
    std::size_t body2 = 0;
    std::size_t end2 = 0;
    char d2 = d;
    char close2 = close;
    if (d != close) {
      std::size_t k = skip_spaces(end1 + 1);
      if (at(k) == '#' && k != end1 + 1) {
        fail(b, "comment between the parts of '" + std::string(word) + "'");
        return;
      }
      d2 = at(k);
      if (k >= end_ || is_word(d2) || !is_ascii_graphic(d2)) {
        fail(b, "unsupported second delimiter of '" + std::string(word) + "'");
        return;
      }
      close2 = closing_of(d2);
      body2 = k + 1;
      end2 = find_close(body2, d2, close2);
    } else {
      body2 = end1 + 1;
      end2 = find_close(body2, d, close);
    }
    if (end2 == npos) {
      fail(b, "unterminated quote-like operator '" + std::string(word) + "'");
      return;
    }
    std::size_t f = end2 + 1;
    while (is_alpha(at(f))) {
      ++f;
    }
    check_heredoc_overlap(b, f);
    const bool subst = word == "s";
    Quote& q = new_quote(subst ? QuoteKind::Substitute : QuoteKind::Transliterate, d, close);
    q.body = u32(body);
    q.body_end = u32(end1);
    q.body2 = u32(body2);
    q.body2_end = u32(end2);
    q.flags = std::string(s_.substr(end2 + 1, f - end2 - 1));
    const std::size_t qi = u_.quotes.size() - 1;
    if (subst) {
      u_.quotes[qi].eval_count = u32(static_cast<std::size_t>(
          std::count(u_.quotes[qi].flags.begin(), u_.quotes[qi].flags.end(), 'e')));
      check_pattern(body, end1);
      if (d != '\'') {
        u_.quotes[qi].interpolates = true;
        scan_interpolating(qi, body, end1, BodyMode::Pattern, {});
      }
      if (u_.quotes[qi].eval_count > 0) {
        nested_.push_back(NestedRegion{u32(body2), u32(end2), false,
                                       u_.quotes[qi].eval_count >= 2 ? "s///ee replacement"
                                                                     : "s///e replacement"});
      } else if (d2 != '\'') {
        // The replacement is an interpolating string; record its code parts.
        scan_interpolating_into_scratch(body2, end2);
      }
    }
    if (problem_.has_value()) {
      return;
    }
    finish_quote_token(b, f);
  }

  void lex_pattern(QuoteKind kind, std::size_t b, std::size_t body, char d) {
    const char close = closing_of(d);
    const std::size_t end = find_close(body, d, close);
    if (end == npos) {
      fail(b, "unterminated regular expression");
      return;
    }
    std::size_t f = end + 1;
    while (is_alpha(at(f))) {
      ++f;
    }
    check_heredoc_overlap(b, f);
    Quote& q = new_quote(kind, d, close);
    q.body = u32(body);
    q.body_end = u32(end);
    q.flags = std::string(s_.substr(end + 1, f - end - 1));
    const std::size_t qi = u_.quotes.size() - 1;
    check_pattern(body, end);
    if (d != '\'') {
      u_.quotes[qi].interpolates = true;
      scan_interpolating(qi, body, end, BodyMode::Pattern, {});
    }
    if (problem_.has_value()) {
      return;
    }
    finish_quote_token(b, f);
  }

  // Embedded code in a regular expression runs at match time.
  void check_pattern(std::size_t b, std::size_t e) {
    for (std::size_t i = b; i < e; ++i) {
      if (s_[i] == '\\') {
        ++i;
        continue;
      }
      if (s_[i] != '(') {
        continue;
      }
      const std::string_view rest = s_.substr(i, std::min<std::size_t>(4, e - i));
      if (rest.starts_with("(?{") || rest.starts_with("(??{") || rest.starts_with("(*{")) {
        fail(i, "regular-expression code block (?{ ... }) is not supported");
        return;
      }
    }
  }

  void lex_angle() {
    const std::size_t b = pos_;
    if (s_.substr(pos_, 4) == "<<>>") {
      Quote& q = new_quote(QuoteKind::Readline, '<', '>');
      q.body = u32(pos_ + 2);
      q.body_end = u32(pos_ + 2);
      finish_quote_token(b, pos_ + 4);
      return;
    }
    if (at(pos_ + 1) == '<') {
      lex_heredoc();
      return;
    }
    // <FH> <$fh> <> <*.c>: up to '>' on the same line.
    std::size_t k = pos_ + 1;
    while (k < end_ && s_[k] != '>' && s_[k] != '\n') {
      ++k;
    }
    if (k >= end_ || s_[k] != '>') {
      fail(b, "unterminated <...> operator");
      return;
    }
    Quote& q = new_quote(QuoteKind::Readline, '<', '>');
    q.body = u32(pos_ + 1);
    q.body_end = u32(k);
    const std::string_view inner = s_.substr(pos_ + 1, k - pos_ - 1);
    const bool handle =
        inner.empty() || (inner.front() == '$' && inner.size() > 1 &&
                          std::all_of(inner.begin() + 1, inner.end(),
                                      [](char ch) { return is_word(ch) || ch == ':'; })) ||
        std::all_of(inner.begin(), inner.end(), [](char ch) { return is_word(ch) || ch == ':'; });
    const std::size_t qi = u_.quotes.size() - 1;
    if (!handle) {
      u_.quotes[qi].interpolates = true;  // a glob pattern
      scan_interpolating(qi, pos_ + 1, k, BodyMode::String, {});
      if (problem_.has_value()) {
        return;
      }
    }
    finish_quote_token(b, k + 1);
  }

  void lex_heredoc() {
    const std::size_t b = pos_;
    std::size_t i = pos_ + 2;
    bool indented = false;
    if (at(i) == '~') {
      indented = true;
      ++i;
    }
    std::size_t k = i;
    while (at(k) == ' ' || at(k) == '\t') {
      ++k;
    }
    std::string terminator;
    bool interpolates = true;
    bool command = false;
    std::size_t e = 0;
    const char c = at(k);
    if (c == '"' || c == '\'' || c == '`') {
      const std::size_t close = s_.find(c, k + 1);
      const std::size_t nl = s_.find('\n', k + 1);
      if (close == npos || close >= end_ || (nl != npos && nl < close)) {
        fail(b, "unterminated here-document terminator");
        return;
      }
      terminator = std::string(s_.substr(k + 1, close - k - 1));
      interpolates = c != '\'';
      command = c == '`';
      e = close + 1;
    } else if (k == i && c == '\\' && is_word_start(at(k + 1))) {
      const std::size_t w = scan_identifier(k + 1, false);
      terminator = std::string(s_.substr(k + 1, w - k - 1));
      interpolates = false;
      e = w;
    } else if (k == i && is_word_start(c)) {
      std::size_t w = k;
      while (is_word(at(w))) {
        ++w;
      }
      terminator = std::string(s_.substr(k, w - k));
      e = w;
    } else {
      fail(b, "unsupported here-document syntax");
      return;
    }
    Quote& q = new_quote(command ? QuoteKind::HeredocCommand : QuoteKind::Heredoc, '<', '<');
    q.indented = indented;
    q.interpolates = interpolates;
    PendingHeredoc p;
    p.quote = u32(u_.quotes.size() - 1);
    p.terminator = std::move(terminator);
    p.indented = indented;
    p.interpolates = interpolates;
    pending_.push_back(std::move(p));
    finish_quote_token(b, e);
  }

  void read_heredoc_bodies() {
    // pos_ is at the newline that ends the line holding the operators.
    std::size_t line = pos_ + 1;
    std::vector<PendingHeredoc> pending = std::move(pending_);
    pending_.clear();
    for (const PendingHeredoc& p : pending) {
      const std::size_t body = line;
      std::size_t cursor = line;
      bool found = false;
      std::string indent;
      std::size_t body_end = body;
      while (cursor <= end_) {
        const std::size_t nl = s_.find('\n', cursor);
        const std::size_t line_end = (nl == npos || nl >= end_) ? end_ : nl;
        std::string_view text = s_.substr(cursor, line_end - cursor);
        std::string_view stripped = text;
        if (p.indented) {
          std::size_t w = 0;
          while (w < stripped.size() && (stripped[w] == ' ' || stripped[w] == '\t')) {
            ++w;
          }
          indent = std::string(text.substr(0, w));
          stripped.remove_prefix(w);
        }
        if (stripped == p.terminator) {
          found = true;
          body_end = cursor;
          line = line_end == end_ ? end_ : line_end + 1;
          break;
        }
        if (line_end == end_) {
          break;
        }
        cursor = line_end + 1;
      }
      if (!found) {
        fail(body, "unterminated here-document (terminator '" + p.terminator.substr(0, 64) +
                       "' not found)");
        return;
      }
      Quote& q = u_.quotes[p.quote];
      q.body = u32(body);
      q.body_end = u32(body_end);
      if (p.indented && !check_indentation(body, body_end, indent)) {
        return;
      }
      if (p.interpolates) {
        scan_interpolating(p.quote, body, body_end, BodyMode::String,
                           p.indented ? std::string_view(indent) : std::string_view{});
      } else {
        Part part;
        if (p.indented) {
          part.text = dedent(s_.substr(body, body_end - body), indent);
        } else {
          part.text = std::string(s_.substr(body, body_end - body));
        }
        u_.quotes[p.quote].parts.push_back(std::move(part));
      }
      if (problem_.has_value()) {
        return;
      }
    }
    pos_ = line;
  }

  bool check_indentation(std::size_t b, std::size_t e, std::string_view indent) {
    std::size_t i = b;
    while (i < e) {
      const std::size_t nl = s_.find('\n', i);
      const std::size_t line_end = (nl == npos || nl >= e) ? e : nl;
      const std::string_view text = s_.substr(i, line_end - i);
      const bool blank = text.find_first_not_of(" \t") == npos;
      if (!blank && !text.starts_with(indent)) {
        fail(i, "here-document line is not indented like its terminator");
        return false;
      }
      i = line_end + 1;
    }
    return true;
  }

  static std::string dedent(std::string_view text, std::string_view indent) {
    std::string out;
    std::size_t i = 0;
    while (i < text.size()) {
      const std::size_t nl = text.find('\n', i);
      const std::size_t line_end = nl == npos ? text.size() : nl;
      std::string_view line = text.substr(i, line_end - i);
      if (line.starts_with(indent)) {
        line.remove_prefix(indent.size());
      } else if (line.find_first_not_of(" \t") == npos) {
        line = {};
      }
      out += line;
      if (nl != npos) {
        out.push_back('\n');
      }
      i = line_end + 1;
    }
    return out;
  }

  // --- interpolation ---------------------------------------------------------------------

  // Index of the bracket closing `open` at s_[i], within [i, e), or npos.
  [[nodiscard]] std::size_t match_in(std::size_t i, std::size_t e, char open,
                                     char close) const noexcept {
    std::size_t depth = 0;
    for (std::size_t k = i; k < e; ++k) {
      const char c = s_[k];
      if (c == '\\') {
        ++k;
        continue;
      }
      if (c == open) {
        ++depth;
      } else if (c == close) {
        if (depth == 0) {
          return npos;
        }
        if (--depth == 0) {
          return k;
        }
      }
    }
    return npos;
  }

  // Parses the interpolated expression at s_[i] ('$' or '@'). Returns the end
  // of the expression, or npos when the character is literal.
  std::size_t parse_interpolation(std::size_t i, std::size_t e, BodyMode mode,
                                  Interpolation& out) {
    const char sigil = s_[i];
    std::size_t j = i + 1;
    if (j >= e) {
      return npos;
    }
    const char c = s_[j];
    if (sigil == '$') {
      if (mode == BodyMode::Pattern && (c == ')' || c == '|')) {
        return npos;
      }
      if (is_space(c)) {
        return npos;
      }
    } else {
      const bool starts = is_word_start(c) || c == '{' || c == '$' ||
                          (c == ':' && j + 2 < e && s_[j + 1] == ':' && is_word_start(s_[j + 2]));
      if (!starts) {
        return npos;
      }
    }
    out.sigil = sigil;
    bool deref = false;
    while (j < e && s_[j] == '$' && j + 1 < e &&
           (is_word_start(s_[j + 1]) || s_[j + 1] == '{' || s_[j + 1] == '$' ||
            s_[j + 1] == ':')) {
      deref = true;
      ++j;
    }
    bool named = false;
    if (s_[j] == '{') {
      const std::size_t close = match_in(j, e, '{', '}');
      if (close == npos) {
        fail(j, "unterminated ${...} in an interpolated string");
        return npos;
      }
      std::string_view inner = s_.substr(j + 1, close - j - 1);
      while (!inner.empty() && is_space(inner.front())) {
        inner.remove_prefix(1);
      }
      while (!inner.empty() && is_space(inner.back())) {
        inner.remove_suffix(1);
      }
      std::string_view name = inner;
      if (name.starts_with("^")) {
        name.remove_prefix(1);
      }
      const bool identifier =
          !name.empty() && (is_word_start(name.front()) || is_digit(name.front())) &&
          std::all_of(name.begin(), name.end(), [](char ch) { return is_word(ch) || ch == ':'; });
      if (identifier) {
        out.name = std::string(inner);
        named = true;
      } else {
        nested_.push_back(
            NestedRegion{u32(j + 1), u32(close), false, "interpolated expression"});
        deref = true;
      }
      j = close + 1;
    } else if (is_word_start(s_[j]) || (s_[j] == ':' && j + 2 < e && s_[j + 1] == ':')) {
      std::size_t k = s_[j] == ':' ? j + 2 : j;
      while (k < e) {
        if (is_word(s_[k])) {
          ++k;
        } else if (s_[k] == ':' && k + 2 < e && s_[k + 1] == ':' && is_word_start(s_[k + 2])) {
          k += 2;
        } else if (s_[k] == '\'' && k + 1 < e && is_word_start(s_[k + 1]) && k > j) {
          ++k;  // "$pkg's" is $pkg::s for Perl 5.36-5.40
        } else {
          break;
        }
      }
      out.name = std::string(s_.substr(j, k - j));
      named = true;
      j = k;
    } else if (is_digit(s_[j])) {
      std::size_t k = j;
      while (k < e && is_digit(s_[k])) {
        ++k;
      }
      out.name = std::string(s_.substr(j, k - j));
      named = true;
      j = k;
    } else if (sigil == '$' && s_[j] == '^' && j + 1 < e && (is_alpha(s_[j + 1]) ||
                                                              s_[j + 1] == '_')) {
      out.name = std::string(s_.substr(j, 2));
      named = true;
      j += 2;
    } else if (sigil == '$' && (is_punct_var(s_[j]) || s_[j] == '$')) {
      out.name = std::string(1, s_[j]);  // $& $1 ... and $$ (the process id)
      named = true;
      j += 1;
    } else if (sigil == '@' && (s_[j] == '-' || s_[j] == '+')) {
      out.name = std::string(1, s_[j]);
      named = true;
      j += 1;
    } else {
      return npos;
    }
    // Subscripts.
    bool subscript = false;
    bool first = true;
    while (j < e) {
      bool arrow = false;
      std::size_t k = j;
      if (s_[k] == '-' && k + 2 < e && s_[k + 1] == '>' && (s_[k + 2] == '[' || s_[k + 2] == '{')) {
        arrow = true;
        k += 2;
      }
      if (s_[k] != '[' && s_[k] != '{') {
        break;
      }
      if (s_[k] == '{' && !named && !deref && !subscript) {
        break;
      }
      const char open = s_[k];
      const char close_ch = open == '[' ? ']' : '}';
      const std::size_t close = match_in(k, e, open, close_ch);
      if (close == npos) {
        break;
      }
      const std::string_view inner = s_.substr(k + 1, close - k - 1);
      if (first && !arrow && open == '{' && out.name == "ENV" && sigil == '$') {
        std::string_view key = inner;
        while (!key.empty() && is_space(key.front())) {
          key.remove_prefix(1);
        }
        while (!key.empty() && is_space(key.back())) {
          key.remove_suffix(1);
        }
        if (key.size() >= 2 && (key.front() == '\'' || key.front() == '"') &&
            key.back() == key.front()) {
          key = key.substr(1, key.size() - 2);
        }
        if (!key.empty() && std::all_of(key.begin(), key.end(), is_word)) {
          out.env_key = std::string(key);
        }
      }
      if (first && !arrow) {
        out.element = true;
      }
      nested_.push_back(NestedRegion{u32(k + 1), u32(close), mode == BodyMode::Pattern,
                                     "interpolated subscript"});
      subscript = true;
      first = false;
      j = close + 1;
    }
    out.simple = named && !deref && !subscript;
    return j;
  }

  void scan_interpolating(std::size_t qi, std::size_t b, std::size_t e, BodyMode mode,
                          std::string_view indent) {
    std::string literal;
    CaseState cases;
    bool unknown = false;
    const auto flush = [&]() {
      if (!literal.empty()) {
        Part p;
        p.text = std::move(literal);
        literal.clear();
        u_.quotes[qi].parts.push_back(std::move(p));
      }
    };
    bool at_line_start = true;
    std::size_t i = b;
    while (i < e && !problem_.has_value()) {
      if (!indent.empty() && at_line_start) {
        at_line_start = false;
        if (s_.substr(i, indent.size()) == indent) {
          i += indent.size();
          continue;
        }
      }
      at_line_start = false;
      const char c = s_[i];
      if (c == '\\') {
        if (mode == BodyMode::Pattern) {
          i += 2;
          continue;
        }
        const char n = i + 1 < e ? s_[i + 1] : '\0';
        if (n == 'U' || n == 'L' || n == 'Q' || n == 'F') {
          cases.stack.push_back(n == 'U'   ? CaseState::Mode::Upper
                                : n == 'Q' ? CaseState::Mode::Quote
                                           : CaseState::Mode::Lower);
          i += 2;
          continue;
        }
        if (n == 'E') {
          if (!cases.stack.empty()) {
            cases.stack.pop_back();
          }
          i += 2;
          continue;
        }
        if (n == 'u' || n == 'l') {
          cases.next = n;
          i += 2;
          continue;
        }
        std::string decoded;
        const std::size_t used = decode_one_escape(s_.substr(i, e - i), 0, decoded, unknown);
        cases.apply(literal, decoded);
        i += used;
        continue;
      }
      if (c == '$' || c == '@') {
        Interpolation in;
        const std::size_t after = parse_interpolation(i, e, mode, in);
        if (problem_.has_value()) {
          return;
        }
        if (after != npos) {
          in.offset = u32(i);
          in.end = u32(after);
          flush();
          Part p;
          p.literal = false;
          p.interpolation = u32(u_.quotes[qi].interpolations.size());
          u_.quotes[qi].interpolations.push_back(std::move(in));
          u_.quotes[qi].parts.push_back(std::move(p));
          i = after;
          continue;
        }
      }
      if (c == '\n') {
        at_line_start = true;
      }
      if (mode == BodyMode::String) {
        cases.apply(literal, std::string_view(&s_[i], 1));
      }
      ++i;
    }
    flush();
    if (unknown) {
      // A named character makes the value unknowable: record it as an
      // anonymous interpolation so the string is not treated as constant.
      Interpolation in;
      in.offset = u32(b);
      in.end = u32(b);
      in.simple = false;
      Part p;
      p.literal = false;
      p.interpolation = u32(u_.quotes[qi].interpolations.size());
      u_.quotes[qi].interpolations.push_back(std::move(in));
      u_.quotes[qi].parts.push_back(std::move(p));
    }
  }

  // The replacement of a plain s/// is an interpolating string; only its code
  // regions matter (they run on every match).
  void scan_interpolating_into_scratch(std::size_t b, std::size_t e) {
    Quote scratch;
    u_.quotes.push_back(std::move(scratch));
    const std::size_t qi = u_.quotes.size() - 1;
    scan_interpolating(qi, b, e, BodyMode::String, {});
    // Keep the substitution quote last: move the scratch interpolations onto it.
    Quote done = std::move(u_.quotes[qi]);
    u_.quotes.pop_back();
    Quote& subst = u_.quotes.back();
    for (Interpolation& in : done.interpolations) {
      subst.interpolations.push_back(std::move(in));
    }
  }

  Unit& u_;
  std::string_view s_;
  std::size_t pos_;
  std::size_t end_;
  const SubDeclarations& subs_;
  const Limits& limits_;
  std::size_t& budget_;
  std::vector<NestedRegion>& nested_;

  bool expect_term_{true};
  bool statement_start_;
  bool space_{false};
  bool stopped_{false};
  bool label_pending_{false};
  SubState sub_state_{SubState::None};
  std::vector<Open> stack_;
  std::vector<PendingHeredoc> pending_;
  std::optional<Problem> problem_;
  Token sink_;
};

}  // namespace

std::string decode_double_escapes(std::string_view raw, bool& unknown) {
  std::string out;
  std::size_t i = 0;
  while (i < raw.size()) {
    if (raw[i] == '\\') {
      i += decode_one_escape(raw, i, out, unknown);
    } else {
      out.push_back(raw[i]);
      ++i;
    }
  }
  return out;
}

std::string decode_single_escapes(std::string_view raw, char open, char close) {
  std::string out;
  out.reserve(raw.size());
  for (std::size_t i = 0; i < raw.size(); ++i) {
    if (raw[i] == '\\' && i + 1 < raw.size() &&
        (raw[i + 1] == '\\' || raw[i + 1] == open || raw[i + 1] == close)) {
      out.push_back(raw[i + 1]);
      ++i;
    } else {
      out.push_back(raw[i]);
    }
  }
  return out;
}

SubDeclarations declared_subs(std::string_view text) {
  SubDeclarations out;
  std::size_t i = 0;
  while (out.size() < 4096) {
    i = text.find("sub", i);
    if (i == npos) {
      break;
    }
    const bool boundary_before = i == 0 || !is_word(text[i - 1]);
    std::size_t k = i + 3;
    if (!boundary_before || k >= text.size() || !is_space(text[k])) {
      i += 3;
      continue;
    }
    while (k < text.size() && is_space(text[k])) {
      ++k;
    }
    std::size_t e = k;
    while (e < text.size() && (is_word(text[e]) || text[e] == ':')) {
      ++e;
    }
    if (e > k && is_word_start(text[k])) {
      std::string_view name = text.substr(k, e - k);
      const std::size_t sep = name.rfind("::");
      if (sep != npos) {
        name = name.substr(sep + 2);
      }
      if (!name.empty()) {
        out.emplace(std::string(name), u32(i));  // the first declaration wins
      }
    }
    i = e;
  }
  return out;
}

std::optional<Problem> lex(Unit& unit, const SubDeclarations& subs, const Limits& limits,
                           std::size_t& token_budget, std::vector<NestedRegion>& nested) {
  unit.tokens.clear();
  unit.quotes.clear();
  unit.data_section.reset();
  if (unit.begin > unit.end || unit.end > unit.text.size()) {
    return Problem{unit.begin, "invalid code region"};
  }
  LexerImpl impl(unit, subs, limits, token_budget, nested);
  return impl.run();
}

}  // namespace packguard::analyzers::perl
