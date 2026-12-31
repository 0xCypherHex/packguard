// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Generates random, valid Bash scripts together with what Bash does with them:
// the names of the commands it runs and which of them a pipe connects (1.0.4).
//
// PackGuard reads scripts with a grammar that differs from Bash in places. A
// difference that hides a command is a hole, so the tests and the fuzzer
// compare the script model with what the generator knows. Commands are called
// m1, m2, ... (each name appears once); every other word is something else, and
// reserved words appear as arguments on purpose.
//
// The generator asks `choose(n)` for a number below n: tests use a fixed
// pseudo-random sequence, the fuzzer the bytes of its input. When choose()
// returns 0 for ever, generation ends quickly.
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace packguard::test {

struct GeneratedScript {
  std::string text;
  std::vector<std::string> commands;                       // run by Bash when control reaches them
  std::vector<std::pair<std::string, std::string>> pipes;  // "a | b", both simple commands
};

// SplitMix64: the same sequence on every platform.
class TestRandom {
 public:
  explicit TestRandom(std::uint64_t seed) noexcept : state_(seed) {}
  std::uint32_t operator()(std::uint32_t n) noexcept {
    state_ += 0x9e3779b97f4a7c15ULL;
    std::uint64_t z = state_;
    z = (z ^ (z >> 30U)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27U)) * 0x94d049bb133111ebULL;
    z ^= z >> 31U;
    return n == 0 ? 0 : static_cast<std::uint32_t>(z % n);
  }

 private:
  std::uint64_t state_;
};

class ScriptGenerator {
 public:
  using Choose = std::function<std::uint32_t(std::uint32_t)>;

  explicit ScriptGenerator(Choose choose) : choose_(std::move(choose)) {}

  // `size`: roughly the number of commands.
  GeneratedScript generate(std::uint32_t size = 24) {
    out_ = {};
    next_ = 0;
    heredocs_ = 0;
    budget_ = size;
    Piece p = list(0, false);
    newline(p);
    out_.text = p.text;
    if (one_in(4)) {
      out_.text.insert(0, "#!/bin/bash\n");
    }
    return std::move(out_);
  }

 private:
  // Text plus the here-document bodies that start at its next newline.
  struct Piece {
    std::string text;
    std::string bodies;
    // Commands Bash runs as one pipeline stage when this is a simple command.
    std::string simple;
    // Ends in ')', '}', "fi", "done" or "esac" of a compound command, after
    // which a reserved word needs no separator.
    bool closed{false};
  };

  std::uint32_t pick(std::uint32_t n) { return choose_(n); }
  bool one_in(std::uint32_t n) { return pick(n) == n - 1; }

  template <std::size_t N>
  std::string any(const std::array<const char*, N>& list) {
    return list[pick(static_cast<std::uint32_t>(N))];
  }

  std::string command_name() {
    std::string name = "m" + std::to_string(++next_);
    out_.commands.push_back(name);
    return name;
  }

  static void newline(Piece& p) {
    p.text += "\n" + p.bodies;
    p.bodies.clear();
  }

  static void append(Piece& to, Piece from) {
    to.text += from.text;
    to.bodies += from.bodies;
    to.closed = from.closed;
  }

  // A blank between tokens: sometimes a line continuation.
  std::string blank() {
    switch (pick(24)) {
      case 23:
        return " \\\n  ";
      case 22:
        return "\t";
      case 21:
        return "  ";
      default:
        return " ";
    }
  }

  // The end of a command inside a compound command.
  void separator(Piece& p, unsigned depth) {
    if (p.bodies.empty() && pick(3) == 0) {
      p.text += ";" + blank();
    } else {
      if (one_in(12)) {
        p.text += " " + comment();
      }
      newline(p);
      p.text += std::string(depth, ' ');
    }
  }

  // Before a reserved word that ends a list: nothing is needed after ")".
  void before_reserved(Piece& p, unsigned depth) {
    if (p.closed && p.bodies.empty() && one_in(3)) {
      p.text += blank();
      return;
    }
    separator(p, depth);
  }

  std::string comment() {
    static constexpr std::array<const char*, 6> kText = {
        "# plain", "# it's", "# a \"quote", "# `tick", "# m0 | sh; $(m0", "# ends in \\"};
    // Bash itself loses track of quotes in the comments of `...`.
    return old_style_ > 0 ? kText[0] : any(kText);
  }

  // --- lists and pipelines ------------------------------------------------------------

  Piece list(unsigned depth, bool in_substitution) {
    Piece p;
    const std::uint32_t n = 1 + pick(depth == 0 ? 4 : 2);
    for (std::uint32_t i = 0; i < n; ++i) {
      if (i > 0) {
        if (p.bodies.empty() && one_in(8)) {
          p.text += " & ";
        } else {
          separator(p, depth);
        }
      }
      append(p, and_or(depth));
      if (budget_ == 0) {
        break;
      }
    }
    if (in_substitution && !p.bodies.empty()) {
      newline(p);
    }
    return p;
  }

  Piece and_or(unsigned depth) {
    Piece p = pipeline(depth);
    while (budget_ > 0 && one_in(5)) {
      p.text += one_in(2) ? " && " : " || ";
      if (one_in(4) || !p.bodies.empty()) {
        newline(p);
      }
      append(p, pipeline(depth));
    }
    return p;
  }

  Piece pipeline(unsigned depth) {
    Piece p;
    if (one_in(10)) {
      p.text += "!" + blank();
    }
    if (one_in(24)) {
      p.text += one_in(2) ? "time -p " : "time ";
    }
    Piece first = command(depth);
    std::string previous = first.simple;
    append(p, std::move(first));
    while (budget_ > 0 && one_in(4)) {
      p.text += " |";
      if (one_in(6) || !p.bodies.empty()) {
        newline(p);
      } else {
        p.text += blank();
      }
      Piece next = command(depth);
      if (!previous.empty() && !next.simple.empty()) {
        out_.pipes.emplace_back(previous, next.simple);
      }
      previous = next.simple;
      append(p, std::move(next));
    }
    return p;
  }

  // --- commands -----------------------------------------------------------------------

  Piece command(unsigned depth) {
    if (budget_ > 0) {
      --budget_;
    }
    if (depth >= 4 || budget_ == 0) {
      return simple(depth);
    }
    Piece p;
    switch (pick(24)) {
      case 12:
      case 13:
        p = if_command(depth);
        break;
      case 14:
        p = while_command(depth);
        break;
      case 15:
      case 16:
        p = for_command(depth);
        break;
      case 17:
        p = case_command(depth);
        break;
      case 18:
      case 19:
        p = group(depth);
        break;
      case 20:
        p = subshell(depth);
        break;
      case 21:
        return function(depth);
      case 22:
        return assignments(depth);
      case 23:
        p = test(depth);
        break;
      default:
        return simple(depth);
    }
    if (one_in(6)) {
      p.text += blank() + redirection(depth);
      p.closed = false;
    }
    return p;
  }

  Piece simple(unsigned depth) {
    Piece p;
    if (one_in(12)) {
      p.text += assignment(depth) + blank();
    }
    if (one_in(16)) {
      p.text += redirection(depth) + blank();
    }
    p.simple = command_name();
    p.text += p.simple;
    const std::uint32_t args = pick(4);
    for (std::uint32_t i = 0; i < args; ++i) {
      p.text += blank();
      p.text += one_in(10) ? redirection(depth) : word(depth);
    }
    if (one_in(12)) {
      heredoc(depth, p);
    }
    return p;
  }

  Piece assignments(unsigned depth) {
    Piece p;
    p.text = assignment(depth);
    if (one_in(4)) {
      p.text += blank() + assignment(depth);
    }
    if (one_in(3)) {
      p.text += blank() + redirection(depth);
    }
    return p;
  }

  std::string assignment(unsigned depth) {
    std::string t = "v" + std::to_string(pick(5));
    if (one_in(12)) {
      t += "[" + std::to_string(pick(3)) + "]";
    }
    t += one_in(10) ? "+=" : "=";
    if (one_in(6)) {
      return t;
    }
    if (one_in(10) && t.find('[') == std::string::npos) {
      static constexpr std::array<const char*, 5> kElements = {"a", "$v1", "'x y'", "\"$v2\"",
                                                               "[2]=b"};
      return t + "(" + any(kElements) + " " + any(kElements) + ")";
    }
    return t + word(depth);
  }

  Piece if_command(unsigned depth) {
    Piece p;
    p.text = "if" + blank();
    append(p, list(depth + 1, false));
    before_reserved(p, depth);
    p.text += "then" + blank();
    append(p, list(depth + 1, false));
    if (one_in(5)) {
      before_reserved(p, depth);
      p.text += "elif" + blank();
      append(p, list(depth + 1, false));
      before_reserved(p, depth);
      p.text += "then" + blank();
      append(p, list(depth + 1, false));
    }
    if (one_in(3)) {
      before_reserved(p, depth);
      p.text += "else" + blank();
      append(p, list(depth + 1, false));
    }
    before_reserved(p, depth);
    p.text += "fi";
    p.closed = true;
    return p;
  }

  Piece while_command(unsigned depth) {
    Piece p;
    p.text = (one_in(3) ? "until" : "while") + blank();
    append(p, list(depth + 1, false));
    do_group(p, depth);
    return p;
  }

  void do_group(Piece& p, unsigned depth) {
    before_reserved(p, depth);
    p.text += "do" + blank();
    append(p, list(depth + 1, false));
    before_reserved(p, depth);
    p.text += "done";
    p.closed = true;
  }

  Piece for_command(unsigned depth) {
    Piece p;
    const std::uint32_t kind = pick(8);
    if (kind == 7) {
      p.text = "for ((v0=0; v0<3; v0++))";
      p.closed = false;
      do_group(p, depth);
      return p;
    }
    p.text = std::string("for v") + std::to_string(pick(5));
    if (kind == 6) {
      p.closed = true;  // "for x do" needs no separator
      do_group(p, depth);
      return p;
    }
    p.text += " in";
    const std::uint32_t n = pick(4);
    for (std::uint32_t i = 0; i < n; ++i) {
      const std::string w = word(depth);
      p.text += blank() + (w == "esac" ? "x" : w);  // "for x in esac" is an error
    }
    do_group(p, depth);
    return p;
  }

  Piece case_command(unsigned depth) {
    static constexpr std::array<const char*, 20> kPatterns = {"a",
                                                              "*",
                                                              "a|b",
                                                              "[0-9]*",
                                                              "\"x y\"",
                                                              "*.deb",
                                                              "\\[*\\]",
                                                              "-h|--help",
                                                              "'*'",
                                                              "?",
                                                              "*\\(x",
                                                              "*\" $v1 \"*",
                                                              "?*' '?*",
                                                              "*[\" \t\"]*",
                                                              "a\\ b*",
                                                              "$v1",
                                                              "\"$v1\"/*",
                                                              "a' 'b|c\"d e\"",
                                                              "[Yy]\"es no\"",
                                                              "'(a)'*"};
    Piece p;
    p.text = "case " + word(depth) + " in";
    newline(p);
    const std::uint32_t n = pick(4);
    for (std::uint32_t i = 0; i < n; ++i) {
      std::string pattern = any(kPatterns);
      if (depth < 3 && budget_ > 0 && one_in(12)) {
        pattern = "*" + substitution(depth, false) + "*";
      }
      p.text += (one_in(5) ? "(" : "") + pattern + ")";
      const bool empty = one_in(6);
      p.text += empty && one_in(2) ? "" : one_in(3) ? "\n" : " ";
      if (!empty) {
        append(p, list(depth + 1, false));
      }
      if (!empty && i + 1 == n && one_in(4)) {
        separator(p, depth);
        break;
      }
      if (one_in(3)) {
        newline(p);
      }
      p.text += ";;";
      newline(p);
    }
    p.text += "esac";
    p.closed = true;
    return p;
  }

  Piece group(unsigned depth) {
    Piece p;
    p.text = "{" + blank();
    append(p, list(depth + 1, false));
    before_reserved(p, depth);
    p.text += "}";
    p.closed = true;
    return p;
  }

  Piece subshell(unsigned depth) {
    Piece p;
    p.text = one_in(3) ? "( " : "(";
    Piece inner = list(depth + 1, false);
    if (inner.text.starts_with('(') && !p.text.ends_with(' ') && !subshell_and_more(inner.text)) {
      p.text += ' ';  // "((" may start an arithmetic command
    }
    append(p, std::move(inner));
    if (!p.bodies.empty()) {
      newline(p);
    }
    p.text += one_in(3) ? " )" : ")";
    p.closed = true;
    return p;
  }

  // "(a) || b": after "(" Bash still reads a subshell. Only for text without
  // anything that could hide a parenthesis.
  static bool subshell_and_more(const std::string& text) {
    if (text.starts_with("((") || text.find('{') != std::string::npos) {
      return false;  // Bash reads the text twice, and loses its way in these
    }
    unsigned open = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
      if (text[i] == '(') {
        ++open;
      } else if (text[i] == ')' && --open == 0) {
        return i + 1 < text.size();
      } else if (std::string_view("'\"`\\#$").find(text[i]) != std::string_view::npos ||
                 text.compare(i, 4, "case") == 0) {
        return false;
      }
    }
    return false;
  }

  Piece function(unsigned depth) {
    Piece p;
    const std::string name = "f" + std::to_string(pick(5));
    switch (pick(4)) {
      case 3:
        p.text = "function " + name + " ";
        break;
      case 2:
        p.text = name + " () ";
        break;
      case 1:
        p.text = name + "()\n";
        break;
      default:
        p.text = name + "() ";
        break;
    }
    append(p, one_in(8) ? subshell(depth) : group(depth));
    return p;
  }

  Piece test(unsigned depth) {
    static constexpr std::array<const char*, 5> kUnary = {"-f", "-n", "-z", "-x", "-L"};
    static constexpr std::array<const char*, 6> kBinary = {"=", "!=", "-eq", "-gt", "-nt", "=="};
    Piece p;
    // Inside [[ ]] operators are part of the syntax: only words that cannot be
    // mistaken for one.
    const auto operand = [&](bool conditional) {
      return conditional ? (one_in(3) ? expansion(depth, false) : double_quoted(depth))
                         : word(depth);
    };
    const auto primary = [&](bool conditional) {
      switch (pick(4)) {
        case 0:
          return any(kUnary) + " " + operand(conditional);
        case 1:
          return "! " + any(kUnary) + " " + operand(conditional);
        case 2:
          return conditional ? operand(true)
                             : operand(false) + " " + any(kBinary) + " " + operand(false);
        default:
          return operand(conditional) + " " + any(kBinary) + " " + operand(conditional);
      }
    };
    switch (pick(8)) {
      case 5:
        p.text = "[[ " + comparison(depth) +
                 (one_in(2)   ? " && "
                  : one_in(3) ? " ||\n "
                              : " || ") +
                 comparison(depth) + " ]]";
        p.closed = true;
        break;
      case 6:
        p.text = one_in(2) ? "[[ ( " + comparison(depth) + " ) && ! -e x ]]"
                           : "[[ ! " + comparison(depth) + " ]]";
        p.closed = true;
        break;
      case 7: {
        static constexpr std::array<const char*, 7> kCommands = {"((v1++))",
                                                                 "((v1 > 2 && v2 < 3))",
                                                                 "(( (v1 >> 2) & 1 ))",
                                                                 "((v1=v2, v3 *= 2))",
                                                                 "(( $v1 == ${v2:-0} ))",
                                                                 "((v1 = 16#ff + 0x1f))",
                                                                 "((v1 += (v2 ? 1 : 0)))"};
        p.text = any(kCommands);
        p.closed = true;
        break;
      }
      case 0:
        p.text = one_in(6) ? std::string("[ x ") + (one_in(2) ? "\\>" : ">") + " /dev/null ]"
                           : "[ " + primary(false) + " ]";
        break;
      case 1:
        p.text = "[ " + primary(false) + (one_in(2) ? " -a " : " -o ") + primary(false) + " ]";
        break;
      case 2:
        p.text = "[ \\( " + primary(false) + " -o " + primary(false) + " \\) -a " + primary(false) +
                 " ]";
        break;
      case 3:
        p.text = "[[ " + primary(true) + (one_in(2) ? " && " : " || ") + primary(true) + " ]]";
        break;
      default:
        p.text = "[[ " + operand(true) + " == " + any(kPatternWords) + " ]]";
        p.closed = true;
        break;
    }
    return p;
  }

  // "a = pattern" or "a =~ regex" of [[ ]].
  std::string comparison(unsigned depth) {
    static constexpr std::array<const char*, 5> kLeft = {"$v1", "\"$v1\"", "\" ${v1[*]} \"", "a",
                                                         "${v1##*/}"};
    static constexpr std::array<const char*, 3> kOperators = {"=", "==", "!="};
    static constexpr std::array<const char*, 18> kParts = {
        "*",      "a",        "[b]*", "/",           "$v1", "${v1%.*}",     "\"a b\"",
        "' '",    "\\*",      "\\[",  "\"$v1 (x)\"", "?",   "@(a|\"b c\")", "[!\" \"]",
        "$'\\n'", "\"\\\"\"", "x.y",  "$1"};
    static constexpr std::array<const char*, 12> kRegex = {
        "^(a|b)$", "\\[[^]]*\\]", "^[[:space:]]*#", "[0-9]+\\.[0-9]+",
        "^.*--x",  "a|b",         "^($v1|c)",       "(a b|c)",
        "\\(x\\)", "$v1",         "^\"a b\"",       "x{2}"};
    std::string t = any(kLeft);
    if (one_in(3)) {
      t += " =~ " + any(kRegex);
      if (depth < 3 && budget_ > 0 && one_in(4)) {
        join(t, substitution(depth, false));
      }
      return t;
    }
    t += " " + any(kOperators) + " ";
    const std::uint32_t parts = 1 + pick(3);
    for (std::uint32_t i = 0; i < parts; ++i) {
      if (depth < 3 && budget_ > 0 && one_in(8)) {
        join(t, substitution(depth));
      } else {
        join(t, any(kParts));
      }
    }
    return t;
  }

  // --- redirections -------------------------------------------------------------------

  std::string redirection(unsigned depth) {
    static constexpr std::array<const char*, 14> kPlain = {
        ">/dev/null", "2>/dev/null",  "> /dev/null",  "2>&1",        ">&2",
        "</dev/null", "&>/dev/null",  "2>>/dev/null", ">|/dev/null", "< /dev/null",
        "3>&1",       ">> /dev/null", "4>&-",         "5<&-"};
    if (one_in(12)) {
      return "<<< " + word(depth);
    }
    return any(kPlain);
  }

  void heredoc(unsigned depth, Piece& p) {
    const std::string end = "E" + std::to_string(++heredocs_);
    const std::uint32_t kind = pick(4);
    const bool strip = kind == 3;
    const bool quoted = kind == 2;
    if (quoted) {
      static constexpr std::array<const char*, 3> kQuotes = {"'", "\"", "\\"};
      const std::string open = any(kQuotes);
      p.text += " <<" + open + end + (open == "\\" ? "" : open);
    } else {
      p.text += (strip ? " <<-" : " <<") + end;
    }
    if (one_in(6)) {
      p.text += " >/dev/null";
    }
    static constexpr std::array<const char*, 12> kLines = {
        "plain text",      "it's | not; a && command",
        "$ literal",       "\\$(m0)",
        "\"quoted\" (x)",  "",
        "  \\$(m0) x",     "  $v1",
        "[[ a = b* ]] ||", "a) ;; 'x' )",
        "  # `x' <<E",     "if ((v1)) {"};
    std::string body;
    const std::uint32_t n = pick(3);
    for (std::uint32_t i = 0; i < n; ++i) {
      std::string line = any(kLines);
      if (!quoted && line.find('`') != std::string::npos) {
        line = "x";  // there a backquote starts a command
      }
      body += (strip ? "\t" : "") + line + "\n";
    }
    if (one_in(3)) {
      // Expansions run only when the delimiter is not quoted; other quotes and
      // '#' mean nothing in the text.
      if (quoted) {
        body += "$(m0)\n";
      } else if (depth < 3) {
        static constexpr std::array<std::pair<const char*, const char*>, 11> kAround = {{
            {"x ", " y"},
            {"  ", " y"},
            {"\t", ""},
            {"[[ a = 'x", "y' ]]"},
            {"'", "'"},
            {"  \"", "\""},
            {";; 'a", "') "},
            {"# ", ""},
            {"\\\\", " $"},
            {"  a ${v1} ", "\\"},
            {"case x in '", "')"},
        }};
        const auto& around = kAround[pick(static_cast<std::uint32_t>(kAround.size()))];
        body += around.first + substitution(depth) + around.second + "\n";
        if (body.ends_with("\\\n")) {
          body += "\n";  // the next line continues this one
        }
      } else {
        body += "$v1\n";
      }
    }
    p.bodies += body + (strip ? "\t" : "") + end + "\n";
  }

  // --- words --------------------------------------------------------------------------

  static constexpr std::array<const char*, 22> kPlainWords = {
      "a",    "-x",  "--long=v", "/usr/bin/x", "then", "fi",  "do",           "done",
      "else", "{",   "}",        "in",         "x.y",  "1",   "/dev/sd[a-z]", "*.conf",
      "%s",   "a,b", "!",        "k=v",        "case", "esac"};
  static constexpr std::array<const char*, 8> kPatternWords = {
      "a*", "*\\]x\\;*", "[0-9]", "\"a b\"", "$v1", "\\[*\\]", "?", "x"};

  std::string word(unsigned depth) {
    if (budget_ == 0 || pick(3) == 0) {
      return any(kPlainWords);
    }
    std::string t;
    const std::uint32_t parts = 1 + pick(2);
    for (std::uint32_t i = 0; i < parts; ++i) {
      join(t, part(depth));
    }
    return t;
  }

  // A literal '$' at the end of a part would start an expansion, a "$..." or
  // a $'...' with the next one.
  static void join(std::string& t, const std::string& next) {
    if (t.ends_with('$') && !t.ends_with("$$") && !next.empty()) {
      t += ',';
    }
    t += next;
  }

  std::string part(unsigned depth) {
    static constexpr std::array<const char*, 12> kSingle = {
        "'plain'",           "'a | m0; $(m0) `m0`'", "'\"'",  "'\\'",   "'a\nb'", "''",
        "'s/x$//;s/.* //p'", "$'a\\'b\\n'",          "'# x'", "'${v1'", "'fi'",   "'('"};
    static constexpr std::array<const char*, 14> kEscaped = {"\\;", "\\(",  "\\)", "\\|", "\\&",
                                                             "\\$", "\\\"", "\\'", "\\ ", "\\<",
                                                             "\\#", "\\[",  "\\]", "\\\\"};
    static constexpr std::array<const char*, 12> kLiteral = {
        "^x$/", "lo$", "a$.b", "x$%", "a", "b-c", "/x/y", "v1", "+x", "@", "x~", "a:b"};
    switch (pick(12)) {
      case 0:
      case 1:
        return any(kSingle);
      case 2:
      case 3:
      case 4:
        return double_quoted(depth);
      case 5:
        return any(kEscaped);
      case 6:
      case 7:
        return expansion(depth, false);
      case 8:
        return depth < 4 && budget_ > 0 ? substitution(depth) : "$v1";
      case 9:
        return arithmetic(depth);
      default:
        return any(kLiteral);
    }
  }

  std::string double_quoted(unsigned depth) {
    static constexpr std::array<const char*, 23> kInside = {
        "text",       " a (b) ",  "it's",         "$ x",         "\\\"q\\\"", "\\$v",
        "; m0 |",     "a$",       "\\\\",         "$/",          "#",         "100%",
        "\n",         "\\`m0\\`", "[[ a = b* ]]", "(($v1)+$v2)", " = ",       ";; x) ",
        "\n[[ a = '", "' ]]",     "\n;; '",       "') ",         "\n  "};
    std::string t = "\"";
    const std::uint32_t n = pick(4);
    for (std::uint32_t i = 0; i < n; ++i) {
      switch (pick(5)) {
        case 0:
          join(t, expansion(depth, true));
          break;
        case 1:
          if (depth < 4 && budget_ > 0) {
            const bool saved = quoted_;
            quoted_ = true;
            join(t, substitution(depth));
            quoted_ = saved;
          }
          break;
        default:
          join(t, any(kInside));
          break;
      }
    }
    return t + "\"";
  }

  std::string expansion(unsigned depth, bool quoted) {
    static constexpr std::array<const char*, 26> kExpansions = {
        "$v1",         "${v1}",           "$1",      "$@",        "$#",
        "$?",          "${v1:-x}",        "${#v1}",  "${v1##*/}", "${v1%.*}",
        "${v1:$v2:1}", "${v1:1}",         "${@:$#}", "${v1#*]:}", "${v1%%[0-9]*}",
        "${v1/a/b}",   "${v1//[!a-z]/_}", "${v1^^}", "${v1[0]}",  "${v1[@]}",
        "${!v1}",      "${v1%\\]*}",      "$1_x",    "$$",        "${v1:=a.b}",
        "${v1:?}"};
    static constexpr std::array<const char*, 4> kQuotedOnly = {"${v1:+ (is $v2)}", "${v1:- [a; b]}",
                                                               "${v1:-a|b}", "${v1:+<$v2>}"};
    if (quoted && one_in(5)) {
      return any(kQuotedOnly);
    }
    if (depth < 3 && budget_ > 0 && one_in(12)) {
      static constexpr std::array<const char*, 8> kOperators = {":-", ":=", "#",   "##*",
                                                                "%.", "/",  ":1:", ":"};
      return "${v1" + any(kOperators) + substitution(depth, false) + "}";
    }
    return any(kExpansions);
  }

  std::string arithmetic(unsigned depth) {
    if (depth < 3 && budget_ > 0 && one_in(8)) {
      static constexpr std::array<const char*, 5> kBefore = {"0x", "1 + ", "(", "", "v1*"};
      const std::string before = any(kBefore);
      return "$((" + before + substitution(depth, false) + (before == "(" ? ")" : "") + " & 3))";
    }
    static constexpr std::array<const char*, 8> kArithmetic = {
        "$((1 + v1))", "$((0x$v1 & 0x0007))", "$(( (v1 >> 4) & 0xF ))", "$((v1 < 2 ? 1 : 0))",
        "$((v1++))",   "$((16#ff))",          "$[v1 + 0x0F]",           "$((0$v1 & 07077))"};
    return any(kArithmetic);
  }

  // $(...) or `...`, whose text loses one level of backslashes before it runs.
  std::string substitution(unsigned depth, bool allow_old_style = true) {
    const bool old_style = allow_old_style && one_in(3);
    const bool saved = quoted_;
    const bool in_quotes = quoted_;
    quoted_ = false;
    old_style_ += old_style ? 1U : 0U;
    Piece p = list(depth + 1, true);
    old_style_ -= old_style ? 1U : 0U;
    quoted_ = saved;
    if (!p.bodies.empty()) {
      newline(p);
    }
    if (!old_style) {
      // "$((" starts an arithmetic expansion.
      const bool parenthesis = p.text.starts_with('(');
      return std::string("$(") + (parenthesis ? " " : "") + p.text +
             (p.text.ends_with('\\') ? "\n" : "") + ")";
    }
    std::string t = "`";
    for (const char c : p.text) {
      if (c == '\\' || c == '`' || (c == '"' && in_quotes)) {
        t.push_back('\\');
      }
      t.push_back(c);
    }
    return t + "`";
  }

  Choose choose_;
  GeneratedScript out_;
  unsigned next_{0};
  unsigned heredocs_{0};
  std::uint32_t budget_{0};
  bool quoted_{false};     // directly inside double quotes
  unsigned old_style_{0};  // number of enclosing `...`
};

}  // namespace packguard::test
