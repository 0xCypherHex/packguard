// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <iterator>
#include <map>
#include <optional>
#include <string_view>
#include <utility>

#include <packguard/analyzers/shell_kept.hpp>

namespace packguard::analyzers::shell {

namespace {

// The arguments that a loop with "shift" may skip.
constexpr std::size_t kMaxSkipped = 8;

// Values can be combined in very many ways. A script that goes over one of
// these limits is reported as too complex to follow. Of 12 856 packages of
// four Ubuntu releases, rkhunter does; the next one stays below a third of
// kMaxKept and a fortieth of kMaxWords.
//
// Words of one list, lines of one here-document, and bytes of one value.
constexpr std::size_t kMaxListed = 4096;
constexpr std::size_t kMaxText = std::size_t{64} * 1024U;
// Commands that are added to one model, and how often they lead to others.
constexpr std::size_t kMaxKept = 2048;
constexpr std::size_t kMaxRounds = 64;
// Words that are looked at, and that are added, for one model: cost_of().
constexpr std::size_t kMaxWords = 500'000;

// Values of a variable times commands that use it: with more, the values that
// do not look like a command are left out.
constexpr std::size_t kMaxCombinations = 256;
// Assignments to one variable: with more, see assignments_to().
constexpr std::size_t kMaxAssignments = 32;
// Values that are put together at once: a="$b x"; b="$c y"; c="curl $url".
constexpr std::size_t kMaxLinks = 3;

// A word with much text counts for more than one.
std::size_t cost_of(const Word& w) noexcept {
  return 1 + w.text.size() / 64;
}

std::size_t cost_of(const std::vector<Word>& words) noexcept {
  std::size_t cost = 1;
  for (const Word& w : words) {
    cost += cost_of(w);
  }
  return cost;
}

constexpr std::string_view kBlanks = " \t\n";

bool is_name_char(char c) noexcept {
  return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

std::string_view basename_of(std::string_view path) noexcept {
  return path.substr(path.rfind('/') + 1);
}

bool is_number(std::string_view s) noexcept {
  return !s.empty() && std::all_of(s.begin(), s.end(), [](char c) {
    return std::isdigit(static_cast<unsigned char>(c)) != 0;
  });
}

std::optional<std::size_t> number(std::string_view s) noexcept {
  std::size_t value = 0;
  const auto [end, error] = std::from_chars(s.data(), s.data() + s.size(), value);
  return error == std::errc{} && end == s.data() + s.size() ? std::optional(value) : std::nullopt;
}

bool has_placeholder(std::string_view text) noexcept {
  return text.find("${") != std::string_view::npos || text.find("(...)") != std::string_view::npos;
}

// "@:2" is all arguments from the second one on: how many it leaves out.
// Nullopt when `text` does not mean all arguments.
std::optional<std::size_t> left_out(std::string_view text) noexcept {
  if (!text.starts_with('@') && !text.starts_with('*')) {
    return std::nullopt;
  }
  text.remove_prefix(1);
  if (text.empty()) {
    return 0;
  }
  const std::size_t from = text.find_first_not_of(": ");
  const std::string_view digits =
      from == std::string_view::npos ? std::string_view{} : text.substr(from);
  const std::optional<std::size_t> first =
      text[0] == ':' ? number(digits.substr(0, digits.find(':'))) : std::nullopt;
  return first.has_value() && *first < kMaxListed
             ? std::optional(std::max<std::size_t>(*first, 1) - 1)
             : std::nullopt;
}

// A word that is one variable or parameter whose value the model does not
// know: "${x}", "${x[@]}", "${!x}", "${1}", "${@}".
struct Reference {
  std::string name;       // "x", "1", "@"
  std::string subscript;  // "@", "*", "0", ...
  bool indirect{false};   // "${!x}"
  std::size_t skip{0};    // "${@:3}": 2

  [[nodiscard]] bool all() const noexcept { return name == "@"; }
  [[nodiscard]] bool parameter() const noexcept { return all() || is_number(name); }
};

std::optional<Reference> reference(const Word& w) {
  const std::string_view text = w.text;
  if (w.is_static || !text.starts_with("${") || text.find('}') != text.size() - 1) {
    return std::nullopt;
  }
  std::string_view inner = text.substr(2, text.size() - 3);
  Reference r;
  if (const auto skip = left_out(inner); skip.has_value()) {
    r.name = "@";
    r.skip = *skip;
    return r;
  }
  if (inner.starts_with('!')) {
    r.indirect = true;
    inner.remove_prefix(1);
  }
  std::size_t n = 0;
  while (n < inner.size() && is_name_char(inner[n])) {
    ++n;
  }
  r.name = std::string(inner.substr(0, n));
  inner.remove_prefix(n);
  if (inner.starts_with('[') && inner.ends_with(']')) {
    r.subscript = std::string(inner.substr(1, inner.size() - 2));
    inner = {};
  }
  if (n == 0 || !inner.empty() || r.name == "0") {
    return std::nullopt;
  }
  return r;
}

Word word_like(const Word& w, std::string text) {
  Word out;
  out.text = std::move(text);
  out.is_static = !has_placeholder(out.text);
  out.obfuscated = w.obfuscated;
  out.decoded = w.decoded;
  out.offset = w.offset;
  out.end = w.end;
  return out;
}

// The words that field splitting makes of a text; kMaxListed: there are more.
std::vector<Word> fields(const Word& w, std::string_view separators) {
  std::vector<Word> out;
  const std::string_view text = w.text;
  for (std::size_t at = 0; out.size() < kMaxListed;) {
    const std::size_t from = text.find_first_not_of(separators, at);
    if (from == std::string_view::npos) {
      break;
    }
    at = std::min(text.find_first_of(separators, from), text.size());
    out.push_back(word_like(w, std::string(text.substr(from, at - from))));
  }
  return out;
}

std::string text_of(const Command& c) {
  std::string out = c.name.text;
  for (const Word& w : c.args) {
    out += '\x1f' + w.text;
  }
  for (const Redirect& r : c.redirects) {
    out += '\x1e' + r.target.text;
  }
  return out;
}

// The name that a program is called by: "x" for "/usr/local/bin/x" and "./x".
std::string_view called(std::string_view path) noexcept {
  static constexpr std::array<std::string_view, 7> kDirectories = {
      "/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "./"};
  for (const std::string_view directory : kDirectories) {
    if (path.starts_with(directory)) {
      return path.substr(directory.size());
    }
  }
  return path;
}

// The name of a program, so that "$x NAME ..." may be a command when x is
// empty.
bool names_program(const Word& w) noexcept {
  const std::string_view name = called(w.text);
  return w.is_static && !name.empty() && std::isalpha(static_cast<unsigned char>(name[0])) != 0 &&
         std::all_of(name.begin(), name.end(),
                     [](char c) { return is_name_char(c) || c == '-' || c == '.' || c == '+'; });
}

// Words that some command, or the text of the script, gives.
struct Source {
  std::vector<Word> words;
  std::uint32_t runner{kNone};  // the call; kNone: the command that uses them
  std::string how;              // Origin::how
  std::string id;               // what they come from
};

// One look at a model: which commands take their words from where.
class Search {
 public:
  // `spent` is the cost of the searches before this one.
  Search(const ScriptModel& model, const std::map<std::uint32_t, KeptWords::Link>& chains,
         std::size_t spent)
      : m_(model), chains_(chains), spent_(spent) {}

  // `seen` says what the model had the time before.
  std::vector<KeptCommand> run(KeptWords::Seen& seen) {
    index_commands();
    std::vector<std::uint32_t> users;
    for (std::uint32_t c = 0; c < m_.commands.size(); ++c) {
      if (takes_words(m_.commands[c])) {
        users.push_back(c);
      }
    }
    if (users.empty()) {
      return {};
    }
    index_values();
    std::size_t sources = m_.assignments.size() + m_.loops.size() + m_.bodies.size() +
                          sets_.size() + inputs_ + programs_.size();
    for (const auto& [name, calls] : calls_) {
      sources += calls.size();
    }
    if (sources == seen.sources) {
      std::erase_if(users, [&](std::uint32_t c) { return c < seen.commands; });
    }
    seen = {m_.commands.size(), sources};
    for (const std::uint32_t c : users) {
      if (const auto name = reference(m_.commands[c].name); name.has_value()) {
        ++uses_[name->name];
      }
    }
    for (const std::uint32_t c : users) {
      if (!complete_) {
        break;
      }
      const Command& command = m_.commands[c];
      if (command.base == "find") {
        from_find(c);
        continue;
      }
      if (is_runner(command.base)) {
        from_runner(c);
      }
      from_copy(c);
      if (reads_words(command)) {
        from_input(c);
      }
      const std::optional<Reference> name = reference(command.name);
      if (name.has_value() && !name->parameter()) {
        from_variable(c, *name);
        may_be_empty(c, *name);
      }
      if (is_output(command.name)) {
        from_output(c);
      }
      from_arguments(c, name);
      from_arrays(c);
    }
    return std::move(out_);
  }

  [[nodiscard]] bool complete() const noexcept { return complete_; }
  [[nodiscard]] std::size_t spent() const noexcept { return spent_; }

 private:
  // --- limits -----------------------------------------------------------------------------

  // Counts what the search looks at. False: it is too much, and the search
  // ends with what it has found.
  bool spend(std::size_t cost) noexcept {
    spent_ += cost;
    complete_ = complete_ && spent_ < kMaxWords;
    return complete_;
  }

  // The same for one list or text.
  bool fits(std::size_t size, std::size_t most) noexcept {
    complete_ = complete_ && size < most;
    return complete_;
  }

  // --- which commands ---------------------------------------------------------------------

  // Commands that run code among their arguments: sh "$@", eval "$1".
  static bool runs_arguments(const Command& c) {
    return is_shell(c.base) || c.base == "eval" || c.base == "." || c.base == "source" ||
           c.base == "su" || c.base == "runuser";
  }

  static bool uses_parameter(const Word& w) {
    if (w.is_static) {
      return false;
    }
    for (std::size_t at = w.text.find("${"); at != std::string::npos;
         at = w.text.find("${", at + 2)) {
      const char c = at + 2 < w.text.size() ? w.text[at + 2] : '\0';
      if (c == '@' || c == '*' || (c >= '1' && c <= '9')) {
        return true;
      }
    }
    return false;
  }

  static bool reads_words(const Command& c) {
    return std::find(c.wrappers.begin(), c.wrappers.end(), "xargs") != c.wrappers.end();
  }

  // chmod "${words[@]}", or chmod "$@" after set --.
  static bool is_list(const Word& w) {
    const auto r = reference(w);
    return r.has_value() && (r->all() || r->subscript == "@" || r->subscript == "*");
  }

  // The output of a command as the name of a program: $(command -v curl).
  static bool is_output(const Word& w) {
    return !w.is_static && w.text == "$(...)" && w.substitutions.size() == 1;
  }

  // Programs that run the command among their arguments, and that the model
  // does not treat like sudo or env.
  static bool is_runner(std::string_view base) noexcept {
    static constexpr std::array<std::string_view, 24> kRunners = {
        "choom",        "daemon",      "dbus-run-session", "faketime",
        "i386",         "linux32",     "linux64",          "ltrace",
        "nsenter",      "pkexec",      "prlimit",          "proxychains",
        "proxychains4", "setarch",     "setpriv",          "start-stop-daemon",
        "strace",       "systemd-run", "torify",           "torsocks",
        "tsocks",       "unshare",     "x86_64",           "xvfb-run"};
    return base.starts_with("ld-linux") || base.starts_with("ld-musl") ||
           std::find(kRunners.begin(), kRunners.end(), base) != kRunners.end();
  }

  bool takes_words(const Command& c) const {
    if (c.base == "set") {
      return false;  // it gives them: find_arguments()
    }
    return c.base == "find" || is_runner(c.base) || reads_words(c) ||
           programs_.find(called(c.name.text)) != programs_.end() ||
           reference(c.name).has_value() || is_output(c.name) ||
           std::any_of(c.args.begin(), c.args.end(), is_list) ||
           (runs_arguments(c) && std::any_of(c.args.begin(), c.args.end(), uses_parameter));
  }

  // --- where things are ---------------------------------------------------------------------

  // read NAME...: the variable gets one field of the line, or the rest of it.
  struct Read {
    std::uint32_t command{kNone};
    std::size_t field{0};
    bool last{false};
  };

  void index_commands() {
    const std::set<std::string_view> functions(m_.functions.begin(), m_.functions.end());
    for (std::uint32_t c = 0; c < m_.commands.size(); ++c) {
      const Command& command = m_.commands[c];
      if (functions.count(command.name.text) != 0) {
        calls_[command.name.text].push_back(c);
      } else if (command.base == "set") {
        sets_.push_back(c);
      } else if (command.base == "read") {
        index_read(c);
      } else if (command.base == "printf" && command.args.size() > 2 &&
                 command.args[0].text == "-v") {
        prints_[command.args[1].text].push_back(c);
        ++inputs_;
      }
    }
    for (const Command& command : m_.commands) {
      index_copy(command);
    }
  }

  void index_values() {
    body_of_.assign(m_.commands.size(), kNone);
    for (std::uint32_t b = 0; b < m_.bodies.size(); ++b) {  // inner ones come after outer ones
      for (std::uint32_t c = m_.bodies[b].first; c < m_.bodies[b].last && c < body_of_.size();
           ++c) {
        body_of_[c] = b;
      }
    }
    for (const std::uint32_t c : sets_) {
      sets_in_[scope_of(c)].push_back(c);
    }
    for (const Shift& s : m_.shifts) {
      shifts_in_[scope_of(s.command)].push_back(&s);
    }
    for (const LoopVariable& l : m_.loops) {
      loops_[l.name].push_back(&l);
    }
    for (const Assignment& a : m_.assignments) {
      assignments_[a.name].push_back(&a);
      if (a.name == "IFS" && a.value.is_static && separators_.size() < 4 &&
          a.value.text.find_first_not_of(kBlanks) != std::string::npos &&
          std::find(separators_.begin(), separators_.end(), a.value.text) == separators_.end()) {
        separators_.push_back(a.value.text);
      }
    }
  }

  // ln -s /usr/bin/curl /tmp/x, cat /usr/bin/curl > /tmp/x: a program that the
  // rules look for gets another name.
  void index_copy(const Command& c) {
    const Word* from = nullptr;
    const Word* to = nullptr;
    if (c.base == "cat" && c.args.size() == 1) {
      from = &c.args.front();
      for (const Redirect& r : c.redirects) {
        to = r.kind == RedirectKind::Write ? &r.target : to;
      }
    } else if (c.args.size() > 1 && (c.base == "cp" || c.base == "mv" || c.base == "ln" ||
                                     c.base == "install" || c.base == "hash")) {
      from = &c.args[c.args.size() - 2];
      to = &c.args.back();
    }
    if (from == nullptr || to == nullptr) {
      return;
    }
    std::vector<Word> programs = printed_by(*from);  // "$(command -v curl)"
    programs.push_back(*from);
    for (Word& program : programs) {
      if (is_known_program(program.text) && basename_of(program.text) != basename_of(to->text)) {
        programs_[std::string(called(to->text))].push_back(std::move(program));
      }
    }
  }

  // read [-r] [-p PROMPT] NAME..., read -a ARRAY
  void index_read(std::uint32_t c) {
    const std::vector<Word>& args = m_.commands[c].args;
    std::size_t i = 0;
    for (; i < args.size() && args[i].text.size() > 1 && args[i].text[0] == '-'; ++i) {
      const std::string& option = args[i].text;
      const std::size_t letter = option.find_first_of("adinNptu", 1);
      if (letter == std::string::npos) {
        continue;
      }
      const bool separate = letter + 1 == option.size();  // -p PROMPT, not -pPROMPT
      i += separate ? 1U : 0U;
      if (option[letter] == 'a' && i < args.size()) {
        reads_[separate ? args[i].text : option.substr(letter + 1)].push_back(Read{c, 0, true});
      }
    }
    for (const std::size_t first = i; i < args.size(); ++i) {
      reads_[args[i].text].push_back(Read{c, i - first, i + 1 == args.size()});
    }
    ++inputs_;
  }

  // Code with arguments of its own: that of "sh -c".
  [[nodiscard]] bool own_arguments(std::uint32_t origin) const {
    return origin != kNone && m_.origins[origin].how.ends_with(" -c");
  }

  // Whose "$1" a command means: a function, or "#n" for code of "sh -c".
  [[nodiscard]] std::string scope_of(std::uint32_t c) const {
    for (std::size_t steps = 0; c < m_.commands.size() && steps <= m_.origins.size(); ++steps) {
      if (body_of_[c] != kNone) {
        return m_.bodies[body_of_[c]].name;
      }
      const std::uint32_t origin = m_.commands[c].origin;
      if (origin == kNone) {
        break;
      }
      if (own_arguments(origin)) {
        return "#" + std::to_string(origin);
      }
      c = m_.origins[origin].command;
    }
    return {};
  }

  // The command of the body, or of the script, that a command descends from.
  [[nodiscard]] std::uint32_t place_of(std::uint32_t c) const {
    for (std::size_t steps = 0; steps <= m_.origins.size(); ++steps) {
      const std::uint32_t origin = m_.commands[c].origin;
      if (body_of_[c] != kNone || origin == kNone || own_arguments(origin) ||
          m_.origins[origin].command >= m_.commands.size()) {
        break;
      }
      c = m_.origins[origin].command;
    }
    return c;
  }

  // --- arguments ----------------------------------------------------------------------------

  // set -- WORD..., set WORD...
  static std::vector<Word> set_operands(const Command& c) {
    std::size_t i = 0;
    while (i < c.args.size() && c.args[i].text != "--" && c.args[i].text.size() > 1 &&
           (c.args[i].text[0] == '-' || c.args[i].text[0] == '+')) {
      i += c.args[i].text.ends_with('o') ? 2U : 1U;  // set -o pipefail
    }
    if (i < c.args.size() && c.args[i].text == "--") {
      ++i;
    }
    i = std::min(i, c.args.size());
    return {c.args.begin() + static_cast<std::ptrdiff_t>(i), c.args.end()};
  }

  const std::vector<Source>& arguments_of(const std::string& scope) {
    const auto [entry, first] = arguments_.try_emplace(scope);
    if (first) {
      entry->second = find_arguments(scope);
    }
    return entry->second;
  }

  std::vector<Source> find_arguments(const std::string& scope) {
    std::vector<Source> out;
    if (const auto calls = calls_.find(scope); calls != calls_.end()) {
      for (const std::uint32_t c : calls->second) {
        out.push_back(Source{m_.commands[c].args, c, "function " + scope, std::to_string(c)});
      }
    }
    if (scope.starts_with('#')) {
      const std::uint32_t runner =
          m_.origins[number(std::string_view(scope).substr(1)).value_or(0)].command;
      if (runner < m_.commands.size()) {
        const Command& c = m_.commands[runner];
        const Word* code = shell_command_string(c);
        const auto at =
            std::find_if(c.args.begin(), c.args.end(), [&](const Word& w) { return &w == code; });
        if (c.args.end() - at > 2) {  // the word after the code is "$0"
          out.push_back(Source{
              {at + 2, c.args.end()}, kNone, "arguments of " + c.base, "arguments " + scope});
        }
      }
    }
    // set -- a; set -- "$@" b: each one starts from the arguments before it.
    std::vector<std::vector<Word>> before;
    for (const Source& call : out) {
      before.push_back(call.words);
    }
    const auto sets = sets_in_.find(scope);
    for (const std::uint32_t c :
         sets == sets_in_.end() ? std::vector<std::uint32_t>{} : sets->second) {
      const std::vector<Word> words = set_operands(m_.commands[c]);
      const bool adds = std::any_of(words.begin(), words.end(), [](const Word& w) {
        const auto r = reference(w);
        return r.has_value() && r->all();
      });
      if (!adds) {
        before.assign(1, words);
      } else if (before.empty()) {
        before.emplace_back();
      }
      for (std::vector<Word>& arguments : before) {
        if (adds) {
          arguments = with_arguments(words, arguments, 0);
        }
        if (!spend(cost_of(arguments))) {
          return out;
        }
        out.push_back(Source{arguments, kNone, "set --", "set " + scope});
      }
    }
    return out;
  }

  // How many arguments "shift" has taken away when command `place` runs: at
  // least, and at most.
  [[nodiscard]] std::pair<std::size_t, std::size_t> skipped(const std::string& scope,
                                                            std::uint32_t place) const {
    std::size_t least = 0;
    std::size_t most = 0;
    const auto shifts = shifts_in_.find(scope);
    for (const Shift* s :
         shifts == shifts_in_.end() ? std::vector<const Shift*>{} : shifts->second) {
      if (s->command >= place) {
        continue;
      }
      const std::vector<Word>& args = m_.commands[s->command].args;
      const std::optional<std::size_t> count = args.empty() ? 1 : number(args.front().text);
      if (!s->optional && !s->repeated) {
        least = std::min(least + count.value_or(0), kMaxListed);
      }
      most = std::min(most + (s->repeated ? kMaxSkipped : count.value_or(kMaxSkipped)), kMaxListed);
    }
    return {least, std::min(std::max(most, least), least + kMaxSkipped)};
  }

  // The words of `words` with the arguments in place of "$1", "$@", ...;
  // the first `skip` arguments are gone.
  std::vector<Word> with_arguments(const std::vector<Word>& words,
                                   const std::vector<Word>& arguments, std::size_t skip) {
    const auto rest =
        arguments.begin() + static_cast<std::ptrdiff_t>(std::min(skip, arguments.size()));
    std::vector<Word> out;
    for (const Word& w : words) {
      if (!uses_parameter(w)) {
        out.push_back(w);
        continue;
      }
      if (const auto r = reference(w); r.has_value() && r->all()) {
        const auto left = static_cast<std::size_t>(arguments.end() - rest);
        if (!spend(left)) {
          break;
        }
        out.insert(out.end(), rest + static_cast<std::ptrdiff_t>(std::min(r->skip, left)),
                   arguments.end());
        continue;
      }
      out.push_back(with_arguments(w, arguments, skip));
      if (!spend(cost_of(out.back()))) {
        break;
      }
    }
    return out;
  }

  Word with_arguments(const Word& w, const std::vector<Word>& arguments, std::size_t skip) {
    std::string text;
    std::size_t at = 0;
    for (std::size_t open = w.text.find("${"); open != std::string::npos;
         open = w.text.find("${", at)) {
      const std::size_t close = w.text.find('}', open);
      if (close == std::string::npos) {
        break;
      }
      text.append(w.text, at, open - at);
      at = close + 1;
      const std::string_view name = std::string_view(w.text).substr(open + 2, close - open - 2);
      if (const auto out = left_out(name); out.has_value()) {
        for (std::size_t i = skip + *out; i < arguments.size() && fits(text.size(), kMaxText);
             ++i) {
          text += (i == skip + *out ? "" : " ") + arguments[i].text;
        }
      } else if (const auto n = is_number(name) ? number(name) : std::nullopt;
                 n.has_value() && *n > 0) {
        text += skip + *n <= arguments.size() ? arguments[skip + *n - 1].text : std::string{};
      } else {
        text.append(w.text, open, at - open);
      }
    }
    text.append(w.text, at, std::string::npos);
    return word_like(w, std::move(text));
  }

  // run() { "$@"; }, set -- a b; "$@", run() { sh "$@"; }
  void from_arguments(std::uint32_t c, const std::optional<Reference>& name) {
    const Command& user = m_.commands[c];
    const bool by_name = name.has_value() && name->parameter();
    if (!by_name &&
        (name.has_value() || std::none_of(user.args.begin(), user.args.end(), uses_parameter))) {
      return;
    }
    // What a function does with a path or a mode that it is given is not
    // looked at: maintainer scripts have functions for ordinary files.
    const bool any = by_name || runs_arguments(user);
    const bool own = any || takes_arguments(user);
    const std::string scope = scope_of(c);
    const std::uint32_t place = place_of(c);
    const auto [least, most] = skipped(scope, place);
    const bool fixed = std::none_of(user.args.begin(), user.args.end(), uses_parameter);
    for (const Source& from : arguments_of(scope)) {
      if (!(from.runner == kNone ? own : any)) {
        continue;
      }
      const std::uint32_t runner = from.runner == kNone ? c : from.runner;
      for (std::size_t skip = least; skip <= most && skip <= from.words.size() && complete_;
           ++skip) {
        const std::vector<Word> args = with_arguments(user.args, from.words, skip);
        if (!by_name) {
          std::vector<Word> words{user.name};
          words.insert(words.end(), args.begin(), args.end());
          add(c, from, std::move(words), skip);
          continue;
        }
        if (name->all()) {
          const std::size_t first = std::min(skip + name->skip, from.words.size());
          std::vector<Word> words(from.words.begin() + static_cast<std::ptrdiff_t>(first),
                                  from.words.end());
          if (fixed && says_nothing(words, runner)) {
            continue;
          }
          words.insert(words.end(), args.begin(), args.end());
          add(c, from, std::move(words), skip);
          continue;
        }
        // c=$1; shift; $c "$@": the variable got its value before the shift.
        const std::size_t index = number(name->name).value_or(1) - 1;
        for (std::size_t early = place == c ? skip : 0; early <= skip; ++early) {
          if (early + index >= from.words.size()) {
            break;
          }
          for (std::vector<Word>& words : split(from.words[early + index])) {
            if (fixed && says_nothing(words, runner)) {
              continue;
            }
            words.insert(words.end(), args.begin(), args.end());
            add(c, from, std::move(words), skip);
          }
        }
      }
    }
  }

  // Only another variable or argument, of which nothing is known either: a
  // command with it, as nested code of `c`, says no more than the one before.
  bool says_nothing(const std::vector<Word>& words, std::uint32_t c) {
    const std::optional<Reference> r = words.size() == 1 ? reference(words.front()) : std::nullopt;
    if (!r.has_value() || r->indirect) {
      return false;
    }
    return r->parameter()
               ? arguments_of(scope_of(c)).empty()
               : values_of(*r, Place(m_.commands[place_of(c)]), loop_around(c, r->name)).empty();
  }

  // --- variables ------------------------------------------------------------------------------

  // What field splitting makes of a value. With the values that IFS has
  // somewhere, only when that makes a command: "curl,-s,URL" does, a list of
  // directories does not.
  std::vector<std::vector<Word>> split(const Word& w) {
    std::vector<std::vector<Word>> out{fields(w, kBlanks)};
    fits(out.front().size(), kMaxListed);
    for (const std::string& separators : separators_) {
      std::vector<Word> words = fields(w, separators);
      if (out.front().size() == 1 && words.size() > 1 && is_known_program(words.front().text)) {
        out.push_back(std::move(words));
      }
    }
    return out;
  }

  // The innermost loop over `name` around a command of its script.
  [[nodiscard]] const LoopVariable* loop_around(std::uint32_t c, const std::string& name) const {
    const Command& command = m_.commands[place_of(c)];
    const LoopVariable* found = nullptr;
    const auto loops = loops_.find(name);
    for (const LoopVariable* l :
         loops == loops_.end() ? std::vector<const LoopVariable*>{} : loops->second) {
      if (l->origin == command.origin && l->first <= command.offset && command.offset < l->last &&
          (found == nullptr || found->first <= l->first)) {
        found = l;
      }
    }
    return found;
  }

  // A value is worth a look when it is a command with arguments, the name of a
  // program that matters, or again a word that is kept elsewhere.
  static bool may_be_command(const std::vector<Word>& words) {
    return words.size() > 1 || (words.size() == 1 && (reference(words.front()).has_value() ||
                                                      is_known_program(words.front().text)));
  }

  // Where the script uses or sets a variable; Place() is nowhere in it.
  struct Place {
    std::string_view function;
    std::uint32_t origin{kNone - 1};

    Place() = default;
    explicit Place(const Command& c) : function(c.function), origin(c.origin) {}
    explicit Place(const Assignment& a) : function(a.function), origin(a.origin) {}
    explicit Place(const LoopVariable& l) : function(l.function), origin(l.origin) {}
    friend bool operator==(const Place&, const Place&) = default;
  };

  struct Value {
    std::vector<Word> words;
    Place place;
  };

  // Every value once: the same one often comes from several assignments, and
  // values are combined with each other.
  class Values {
   public:
    void add(Value value) {
      std::string key = std::to_string(value.place.origin) + '\x1d';
      key += value.place.function;
      for (const Word& w : value.words) {
        key += '\x1f' + w.text;
      }
      if (seen_.insert(std::move(key)).second) {
        all_.push_back(std::move(value));
      }
    }
    [[nodiscard]] std::vector<Value> take() { return std::move(all_); }

   private:
    std::vector<Value> all_;
    std::set<std::string> seen_;
  };

  // Where a variable can get the value it has at one place: anywhere in the
  // script. A variable that has very many assignments is used for anything, and
  // gets its value in the same function; `Far`: it does not get one there.
  enum class Reach : std::uint8_t { All, Near, Far };

  // The assignments to a variable that count at `place`.
  [[nodiscard]] std::vector<const Assignment*> assignments_to(const std::string& name,
                                                              const Place& place,
                                                              const LoopVariable* loop,
                                                              Reach& reach) const {
    std::vector<const Assignment*> out;
    reach = Reach::All;
    const auto found = assignments_.find(name);
    if (found == assignments_.end()) {
      return out;
    }
    std::copy_if(found->second.begin(), found->second.end(), std::back_inserter(out),
                 [&](const Assignment* a) {
                   return loop == nullptr || (a->origin == loop->origin &&
                                              a->offset >= loop->first && a->offset < loop->last);
                 });
    if (out.size() > kMaxAssignments) {
      std::vector<const Assignment*> near;
      std::copy_if(out.begin(), out.end(), std::back_inserter(near),
                   [&](const Assignment* a) { return Place(*a) == place; });
      reach = near.empty() ? Reach::Far : Reach::Near;
      return near.empty() ? out : near;
    }
    return out;
  }

  // The values of a variable at `place`, as lists of words; inside a loop over
  // it, those of that loop.
  const std::vector<Value>& values_of(const Reference& of, const Place& place,
                                      const LoopVariable* loop) {
    const Place from = seen_from(of.name, place);
    const auto [entry, first] = values_.try_emplace(key_of(of, from, loop));
    if (first) {
      entry->second = find_values(of, from, loop);
    }
    return entry->second;
  }

  // `place` when the values of a variable depend on where it is used, and one
  // place for all otherwise, so that each variable is looked at once.
  [[nodiscard]] Place seen_from(const std::string& name, const Place& place) const {
    const auto assignments = assignments_.find(name);
    const auto loops = loops_.find(name);
    const bool matters =
        (assignments != assignments_.end() &&
         (assignments->second.size() > kMaxAssignments ||
          std::any_of(assignments->second.begin(), assignments->second.end(),
                      [&](const Assignment* a) {
                        return Place(*a) == place && uses_parameter(a->value);
                      }))) ||
        (loops != loops_.end() &&
         std::any_of(loops->second.begin(), loops->second.end(), [&](const LoopVariable* l) {
           return Place(*l) == place &&
                  std::any_of(l->words.begin(), l->words.end(), uses_parameter);
         }));
    return matters ? place : Place();
  }

  std::string key_of(const Reference& of, const Place& place, const LoopVariable* loop) const {
    return of.name + '[' + of.subscript + (of.indirect ? "!" : "]") + std::string(place.function) +
           '\x1f' + std::to_string(place.origin) + '\x1f' +
           (loop != nullptr ? std::to_string(loop - m_.loops.data()) : "");
  }

  std::vector<Value> find_values(const Reference& of, const Place& place,
                                 const LoopVariable* loop) {
    Values out;
    const bool list = of.subscript == "@" || of.subscript == "*";
    const std::optional<std::size_t> element =
        of.subscript.empty() ? std::optional<std::size_t>(0) : number(of.subscript);
    Reach reach = Reach::All;
    const std::vector<const Assignment*> assignments = assignments_to(of.name, place, loop, reach);
    const auto counts = [&](const Place& at) { return reach != Reach::Near || at == place; };
    const auto keep = [&](std::vector<Word> words, const Place& at) {
      if (spend(cost_of(words)) && fits(words.size(), kMaxListed) &&
          (of.indirect ? words.size() == 1 : may_be_command(words)) &&
          (reach != Reach::Far || is_known_program(words.front().text))) {
        out.add(Value{std::move(words), at});
      }
    };
    const auto keep_text = [&](const Word& w, const Place& at) {
      for (std::vector<Word>& words : split(w)) {
        keep(std::move(words), at);
      }
    };
    // "$1" in a value is an argument of the function that sets the variable.
    const auto keep_value = [&](const Word& w, const Place& at) {
      if (!uses_parameter(w) || at == place) {
        keep_text(w, at);
        return;
      }
      for (const Word& known : without_arguments(w, at)) {
        keep_text(known, at);
      }
    };
    std::vector<Word> array;   // a=(x y); a+=(z)
    std::vector<Word> single;  // a[0]=x; a[1]=y
    std::string before;        // x="$x y" starts from the value before it
    const std::string itself = "${" + of.name + "}";
    for (const Assignment* a : assignments) {
      if (!complete_) {
        return out.take();
      }
      const Place at(*a);
      if (a->array) {
        array = array_after(*a, of.name, std::move(array));
        if (!spend(array.size())) {
          return out.take();
        }
        if (list) {
          keep(array, at);
          continue;
        }
        for (std::size_t i = element.value_or(0); i < array.size(); ++i) {
          keep_text(array[i], at);
          if (element.has_value()) {
            break;
          }
        }
        continue;
      }
      for (const Word& printed : printed_by(a->value)) {
        keep_text(printed, at);
      }
      Word value = a->value;
      if (a->append && !value.is_static) {
        value.text.insert(0, before);
      }
      for (std::size_t from = value.text.find(itself);
           from != std::string::npos && fits(value.text.size(), kMaxText);
           from = value.text.find(itself, from + before.size())) {
        value.text.replace(from, itself.size(), before);
      }
      if (!fits(value.text.size(), kMaxText)) {
        return out.take();
      }
      before = value.text;
      if (list) {
        single.push_back(value);
      }
      keep_value(value, at);
    }
    if (list && single.size() > 1) {
      keep(std::move(single), Place(*assignments.back()));
    }
    const auto loops = loops_.find(of.name);
    for (const LoopVariable* l :
         loops == loops_.end() ? std::vector<const LoopVariable*>{} : loops->second) {
      if ((loop != nullptr && l != loop) || !counts(Place(*l))) {
        continue;
      }
      fits(l->words.size(), kMaxLoopWords);
      for (const Word& w : l->words) {
        const auto of_list = w.unquoted.empty() ? std::nullopt : reference(w);
        if (!of_list.has_value()) {
          keep_value(w, Place(*l));
          continue;
        }
        // for c in $list: one word of its value at a time.
        for (const Value& value : list_values(*of_list, Place(*l))) {
          for (const Word& word : value.words) {
            keep({word}, value.place);
          }
        }
      }
    }
    const auto reads = reads_.find(of.name);
    for (const Read& r : reads == reads_.end() ? std::vector<Read>{} : reads->second) {
      const Place at(m_.commands[r.command]);
      if (counts(at)) {
        for (std::vector<Word>& words : lines_read(r)) {
          keep(std::move(words), at);
        }
      }
    }
    const auto prints = prints_.find(of.name);
    for (const std::uint32_t p :  // printf -v NAME FORMAT ...
         prints == prints_.end() ? std::vector<std::uint32_t>{} : prints->second) {
      const Place at(m_.commands[p]);
      Command printer = m_.commands[p];
      printer.args.erase(printer.args.begin(), printer.args.begin() + 2);
      if (const auto text = guessed_output(std::move(printer)); text.has_value() && counts(at)) {
        keep_text(word_like(m_.commands[p].name, *text), at);
      }
    }
    return out.take();
  }

  // The values of the list of a loop; those of a loop over itself have none.
  std::vector<Value> list_values(const Reference& of, const Place& place) {
    if (std::find(lists_.begin(), lists_.end(), of.name) != lists_.end()) {
      return {};
    }
    lists_.push_back(of.name);
    std::vector<Value> out = values_of(of, place, nullptr);
    lists_.pop_back();
    return out;
  }

  // The elements of an array after an assignment, `before` it having those.
  static std::vector<Word> array_after(const Assignment& a, const std::string& name,
                                       std::vector<Word> before) {
    std::vector<Word> out;
    if (a.append) {
      out = before;
    }
    for (const Word& w : a.elements) {
      const auto r = reference(w);
      if (r.has_value() && r->name == name && (r->subscript == "@" || r->subscript == "*")) {
        out.insert(out.end(), before.begin(), before.end());
      } else {
        out.push_back(w);
        if (const std::size_t key = w.text.find("]=");
            w.text.starts_with('[') && key != std::string::npos) {
          out.back().text.erase(0, key + 2);  // ([key]=value)
        }
      }
    }
    out.resize(std::min(out.size(), kMaxListed));
    return out;
  }

  // "$1" in a value means an argument of the function that assigns it, which
  // is not the one that uses the variable.
  std::vector<Word> without_arguments(const Word& value, const Place& at) {
    std::vector<Word> out;
    if (at.origin != kNone) {
      return out;
    }
    for (const Source& from : arguments_of(std::string(at.function))) {
      for (std::size_t skip = 0; skip <= kMaxSkipped && skip < from.words.size(); ++skip) {
        out.push_back(with_arguments(value, from.words, skip));
        if (!spend(cost_of(out.back()))) {
          return out;
        }
      }
    }
    return out;
  }

  // The same, where a value that is another variable, a="$b", stands for the
  // values of that one, and one that starts with a variable, a="$b x", is put
  // together from them, up to `links` times.
  const std::vector<Value>& resolved_values_of(const Reference& of, const Place& place,
                                               const LoopVariable* loop, std::size_t links) {
    const std::string key = key_of(of, seen_from(of.name, place), loop);
    const auto [entry, first] = resolved_.try_emplace(key + '\x1f' + std::to_string(links));
    if (!first) {
      return entry->second;
    }
    struct Step {
      Reference of;
      Place place;
      const LoopVariable* loop{nullptr};
    };
    Values out;
    std::vector<Step> steps{{of, place, loop}};
    std::set<std::string> seen{key};
    for (std::size_t i = 0; i < steps.size(); ++i) {
      const Step step = steps[i];
      for (const Value& value : values_of(step.of, step.place, step.loop)) {
        if (!spend(1)) {
          break;
        }
        const std::optional<Reference> next =
            step.of.indirect ? std::nullopt : reference(value.words.front());
        if (!next.has_value() || next->parameter() || next->indirect) {
          out.add(value);
        } else if (value.words.size() == 1) {
          if (seen.insert(key_of(*next, seen_from(next->name, value.place), nullptr)).second) {
            steps.push_back(Step{*next, value.place, nullptr});
          }
        } else if (links == 0) {
          out.add(value);
        } else {
          for (Value start : resolved_values_of(*next, value.place, nullptr, links - 1)) {
            if (!spend(cost_of(start.words) + cost_of(value.words))) {
              break;
            }
            start.words.insert(start.words.end(), value.words.begin() + 1, value.words.end());
            out.add(std::move(start));
          }
        }
      }
    }
    entry->second = out.take();
    return entry->second;
  }

  // The text of the script that a command reads; empty when there is none.
  [[nodiscard]] Word input_of(std::uint32_t c) const {
    const Command& command = m_.commands[c];
    Word input;
    if (command.stdin_text.has_value()) {
      input.text = *command.stdin_text;
      return input;
    }
    for (const Block& b : m_.blocks) {
      for (const Redirect& redirect : b.redirects) {
        if (b.first <= c && c < b.last && redirect.kind == RedirectKind::Heredoc) {
          input.text = redirect.content.text;
        }
      }
    }
    if (const auto before = previous_stage(m_, command); input.text.empty() && before.size() == 1) {
      input.text = known_output(m_, m_.commands[before.front()], kMaxText).value_or("");
    }
    return input;
  }

  // read c <<E, while read c; do ...; done <<E, echo ... | while read c
  std::vector<std::vector<Word>> lines_read(const Read& read) {
    const Word input = input_of(read.command);
    std::vector<std::vector<Word>> out;
    for (std::string_view rest = input.text; !rest.empty();) {
      const std::string_view line = rest.substr(0, rest.find('\n'));
      rest.remove_prefix(std::min(line.size() + 1, rest.size()));
      std::vector<Word> words = fields(word_like(input, std::string(line)), kBlanks);
      if (!spend(cost_of(words)) || !fits(out.size(), kMaxListed)) {
        break;
      }
      if (words.size() <= read.field) {
        continue;
      }
      if (read.last) {
        words.erase(words.begin(), words.begin() + static_cast<std::ptrdiff_t>(read.field));
      } else {
        words = {words[read.field]};
      }
      out.push_back(std::move(words));
    }
    return out;
  }

  // chmod "${words[@]}": the command with the elements. One array at a time,
  // from the left: the next search finds the others in the new command.
  void from_arrays(std::uint32_t c) {
    const Command& user = m_.commands[c];
    if (!takes_arguments(user)) {
      return;
    }
    for (const Word& w : user.args) {
      const auto list = is_list(w) ? reference(w) : std::nullopt;
      if (!list.has_value() || list->all() || used_before(c, "$" + list->name)) {
        continue;
      }
      const std::vector<std::vector<Word>> arrays =
          arrays_of(*list, Place(m_.commands[place_of(c)]));
      for (const std::vector<Word>& elements : arrays) {
        std::vector<Word> words{user.name};
        for (const Word& other : user.args) {
          if (other.text == w.text) {
            words.insert(words.end(), elements.begin(), elements.end());
          } else {
            words.push_back(other);
          }
        }
        add(c, Source{{}, kNone, "$" + list->name, "$" + list->name}, std::move(words), 0);
      }
      if (!arrays.empty()) {
        return;
      }
    }
  }

  // Commands whose arguments matter: those that the rules look for, and the
  // functions of the script.
  [[nodiscard]] bool takes_arguments(const Command& c) const {
    return is_known_program(c.name.text) || calls_.find(c.name.text) != calls_.end();
  }

  // The array after each assignment, with what is appended to it later.
  std::vector<std::vector<Word>> arrays_of(const Reference& of, const Place& place) {
    std::vector<std::vector<Word>> out;
    Reach reach = Reach::All;
    std::vector<Word> array;
    for (const Assignment* a : assignments_to(of.name, place, nullptr, reach)) {
      if (a->array) {
        array = array_after(*a, of.name, std::move(array));
        if (!spend(cost_of(array)) || !fits(array.size(), kMaxListed)) {
          break;
        }
        if (a->append && !out.empty()) {
          out.pop_back();
        }
        out.push_back(array);
      }
    }
    return out;
  }

  // $(command -v curl || command -v wget) -o x $url
  void from_output(std::uint32_t c) {
    const Command& user = m_.commands[c];
    for (const Word& program : printed_by(user.name)) {
      std::vector<Word> words = fields(program, kBlanks);
      words.insert(words.end(), user.args.begin(), user.args.end());
      add(c, Source{{}, kNone, "$(...)", "$(...)"}, std::move(words), 0);
    }
  }

  // What a substitution gives, as far as the script says it: the programs that
  // it looks for, or the text of echo and printf with values that are not known.
  [[nodiscard]] std::vector<Word> printed_by(const Word& w) const {
    std::vector<Word> out;
    if (!is_output(w)) {
      return out;
    }
    const Substitution& s = m_.substitutions[w.substitutions.front()];
    for (const std::uint32_t c : s.commands) {
      const Command& command = m_.commands[c];
      if (command.base == "command" || command.base == "which" || command.base == "type") {
        std::copy_if(command.args.begin(), command.args.end(), std::back_inserter(out),
                     [](const Word& a) { return !a.text.starts_with('-'); });
      }
    }
    if (s.stages.size() == 1 && s.stages.front().size() == 1) {
      const Command& printer = m_.commands[s.stages.front().front()];
      if (const auto text = guessed_output(printer); text.has_value()) {
        out.push_back(word_like(w, *text));
      }
    }
    return out;
  }

  // The text of echo and printf, with placeholders.
  [[nodiscard]] std::optional<std::string> guessed_output(Command printer) const {
    if ((printer.base != "echo" && printer.base != "printf") ||
        calls_.find(printer.base) != calls_.end()) {
      return std::nullopt;
    }
    for (Word& a : printer.args) {
      a.is_static = true;
    }
    return static_stdout(printer, std::nullopt, kMaxText);
  }

  void from_variable(std::uint32_t c, const Reference& name) {
    const Command& user = m_.commands[c];
    const Source place{{}, kNone, "$" + name.name, "$" + name.name};
    const std::vector<Value>& values = resolved_values_of(name, Place(m_.commands[place_of(c)]),
                                                          loop_around(c, name.name), kMaxLinks);
    // A variable for anything: only what can matter.
    const bool many = values.size() * uses_[name.name] > kMaxCombinations;
    for (const Value& value : values) {
      if (!complete_) {
        return;
      }
      const Word& first = value.words.front();
      if ((many && !may_matter(first)) || (name.indirect && !first.is_static) ||
          says_nothing(value.words, c)) {
        continue;
      }
      std::vector<Word> words = value.words;
      if (name.indirect) {  // ${!x}: the value is the name of a variable
        words.front().text = "${" + words.front().text + "}";
        words.front().is_static = false;
      }
      words.insert(words.end(), user.args.begin(), user.args.end());
      add(c, place, std::move(words), 0);
    }
  }

  [[nodiscard]] bool may_matter(const Word& first) const {
    const std::string& text = first.text;
    return is_known_program(text) || text.starts_with('/') || text.starts_with("./") ||
           uses_parameter(first) || calls_.find(text) != calls_.end();
  }

  // $sudo curl ...
  void may_be_empty(std::uint32_t c, const Reference& name) {
    const Command& user = m_.commands[c];
    if (!user.args.empty() && names_program(user.args.front())) {
      add(c, Source{{}, kNone, "$" + name.name, "no $" + name.name}, user.args, 0);
    }
  }

  // echo curl -o x URL | xargs env
  void from_input(std::uint32_t c) {
    const Command& user = m_.commands[c];
    Word input = input_of(c);
    std::erase_if(input.text, [](char ch) { return ch == '\'' || ch == '"' || ch == '\\'; });
    std::vector<Word> read = fields(input, kBlanks);
    if (read.empty() || !fits(read.size(), kMaxListed)) {
      return;
    }
    std::vector<Word> words{user.name};
    words.insert(words.end(), user.args.begin(), user.args.end());
    words.insert(words.end(), std::make_move_iterator(read.begin()),
                 std::make_move_iterator(read.end()));
    add(c, Source{{}, kNone, "xargs", "xargs"}, std::move(words), 0, false);
  }

  // --- find -exec -------------------------------------------------------------------------------

  void from_find(std::uint32_t c) {
    const Command& find = m_.commands[c];
    for (std::size_t i = 0; i < find.args.size(); ++i) {
      const std::string& option = find.args[i].text;
      if (option != "-exec" && option != "-execdir" && option != "-ok" && option != "-okdir") {
        continue;
      }
      std::vector<Word> words;
      for (++i; i < find.args.size() && find.args[i].text != ";" && find.args[i].text != "+"; ++i) {
        words.push_back(find.args[i]);
      }
      // The model has the code of "sh -c" already.
      if (!words.empty() && !is_shell(basename_of(words.front().text))) {
        add(c, Source{{}, kNone, "find " + option, "find"}, std::move(words), 0);
      }
    }
  }

  // systemd-run curl URL, start-stop-daemon --start --exec /usr/bin/curl -- URL:
  // the command starts with the name of a program that the rules look for.
  void from_runner(std::uint32_t c) {
    const Command& runner = m_.commands[c];
    for (auto program = runner.args.begin(); program != runner.args.end(); ++program) {
      if (!is_known_program(program->text)) {
        continue;
      }
      auto rest = program + 1;
      if (runner.base == "start-stop-daemon") {
        rest = std::find_if(rest, runner.args.end(), [](const Word& w) { return w.text == "--"; });
        rest += rest == runner.args.end() ? 0 : 1;
      }
      std::vector<Word> words{*program};
      words.insert(words.end(), rest, runner.args.end());
      // The model has the code of "sh -c" already.
      if (!is_shell(basename_of(program->text)) ||
          std::none_of(rest, runner.args.end(), [](const Word& w) {
            return w.text.starts_with('-') && w.text.ends_with('c');
          })) {
        add(c, Source{{}, kNone, runner.base, "run " + program->text}, std::move(words), 0);
      }
    }
  }

  // The program that a command is a copy of.
  void from_copy(std::uint32_t c) {
    const Command& user = m_.commands[c];
    const auto programs = programs_.find(called(user.name.text));
    for (const Word& program :
         programs == programs_.end() ? std::vector<Word>{} : programs->second) {
      std::vector<Word> words{program};
      words.insert(words.end(), user.args.begin(), user.args.end());
      add(c, Source{{}, kNone, "copy " + user.name.text, "copy"}, std::move(words), 0);
    }
  }

  // --- results
  // ------------------------------------------------------------------------------------

  void add(std::uint32_t c, const Source& from, std::vector<Word> words, std::size_t skip,
           bool with_wrappers = true) {
    const auto first =
        std::find_if(words.begin(), words.end(), [](const Word& w) { return !w.text.empty(); });
    if (first == words.end() || used_before(c, from.id)) {
      return;
    }
    if (!spend(cost_of(words)) || !fits(out_.size(), kMaxKept)) {
      return;
    }
    const Command& user = m_.commands[c];
    const std::uint32_t runner = from.runner == kNone ? c : from.runner;
    const Command& place = m_.commands[runner];
    KeptCommand kept;
    kept.runner = runner;
    kept.place = place_of(runner);
    kept.how = from.how;
    kept.link = {c, from.id};
    Command& command = kept.command;
    command.name = *first;
    command.base = std::string(basename_of(command.name.text));
    command.args.assign(first + 1, words.end());
    if (with_wrappers) {
      command.wrappers = user.wrappers;
    }
    command.context = place.context;
    command.function = place.function;
    command.offset = place.offset;
    command.end = place.end;
    command.stdin_text = user.stdin_text;
    command.stdin_dynamic = user.stdin_dynamic;
    if (runner != c) {
      // run() { "$@" > "$log"; }: the call has other redirections.
      for (Redirect r : user.redirects) {
        if (r.kind != RedirectKind::Duplicate && r.target.text != "/dev/null") {
          r.target =
              uses_parameter(r.target) ? with_arguments(r.target, from.words, skip) : r.target;
          command.redirects.push_back(std::move(r));
        }
      }
      if (!command.stdin_text.has_value() && !command.stdin_dynamic) {
        command.stdin_text = place.stdin_text;
        command.stdin_dynamic = place.stdin_dynamic;
      }
    }
    // Code that is still not known is reported where it is: eval "$1".
    if ((user.base == "eval" || shell_command_string(user) != nullptr) &&
        !std::all_of(command.args.begin(), command.args.end(),
                     [](const Word& w) { return w.is_static; })) {
      return;
    }
    out_.push_back(std::move(kept));
  }

  // A source gives its words once in a chain: run() { "$@"; run "$@"; } and
  // x="$y"; y="$x" have no end.
  [[nodiscard]] bool used_before(std::uint32_t c, const std::string& source) const {
    for (auto link = chains_.find(c); link != chains_.end();
         link = chains_.find(link->second.user)) {
      if (link->second.source == source) {
        return true;
      }
    }
    return false;
  }

  const ScriptModel& m_;
  const std::map<std::uint32_t, KeptWords::Link>& chains_;
  std::map<std::string, std::vector<std::uint32_t>, std::less<>> calls_;
  std::vector<std::uint32_t> sets_;
  std::map<std::string, std::vector<Read>, std::less<>> reads_;            // per variable
  std::map<std::string, std::vector<std::uint32_t>, std::less<>> prints_;  // printf -v
  std::size_t inputs_{0};                                                  // commands of both
  std::map<std::string, std::vector<Word>, std::less<>> programs_;         // per name: index_copy()
  std::vector<std::uint32_t> body_of_;
  std::map<std::string, std::vector<std::uint32_t>, std::less<>> sets_in_;  // per scope
  std::map<std::string, std::vector<const Shift*>, std::less<>> shifts_in_;
  std::map<std::string, std::vector<Source>> arguments_;
  std::map<std::string, std::vector<const LoopVariable*>, std::less<>> loops_;
  std::map<std::string, std::vector<const Assignment*>, std::less<>> assignments_;
  std::map<std::string, std::size_t, std::less<>> uses_;  // commands per variable
  std::map<std::string, std::vector<Value>> values_;      // per variable and place
  std::map<std::string, std::vector<Value>> resolved_;    // the same, with the links
  std::vector<std::string> separators_;                   // values of IFS that are no blanks
  std::vector<KeptCommand> out_;
  std::vector<std::string> lists_;  // list_values() is reading
  std::size_t spent_;               // see spend()
  bool complete_{true};
};

}  // namespace

std::vector<KeptCommand> KeptWords::next(const ScriptModel& model) {
  if (!complete_) {
    return {};
  }
  Search search(model, chains_, spent_);
  std::vector<KeptCommand> found = search.run(seen_);
  complete_ = search.complete();
  spent_ = search.spent();
  std::erase_if(found, [&](const KeptCommand& kept) {
    return !known_
                .insert(std::to_string(kept.place) + '\x1d' + text_of(kept.command) + '\x1d' +
                        kept.command.stdin_text.value_or(""))
                .second;
  });
  for (const KeptCommand& kept : found) {
    words_ += cost_of(kept.command.args) + cost_of(kept.command.name);
  }
  rounds_ += found.empty() ? 0U : 1U;
  complete_ =
      complete_ && known_.size() <= kMaxKept && words_ <= kMaxWords && rounds_ <= kMaxRounds;
  if (!complete_) {
    found.clear();
  }
  return found;
}

void KeptWords::placed(const KeptCommand& kept, std::uint32_t command) {
  chains_.emplace(command, kept.link);
}

}  // namespace packguard::analyzers::shell
