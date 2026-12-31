// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Commands whose words are not where the command is (1.0.4): in variables,
// arrays, arguments, loops, here-documents, or in text that only the shell
// turns into words. Until then "c='curl -s URL'; $c | sh" had no finding.

#include <algorithm>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/analyzers/shell_flow.hpp>
#include <packguard/analyzers/shell_model.hpp>

#include "download_forms.hpp"
#include "script_test_support.hpp"
#include "test_support.hpp"

using namespace packguard;
using namespace packguard::analyzers;

namespace {

constexpr std::string_view kNetwork = "AST-NET-001";

shell::ScriptModel model_of(std::string_view script, shell::Alternative alternative = {}) {
  auto parsed = test::bash_parser().parse(script);
  REQUIRE(parsed.has_value());
  auto model = shell::build_complete_model(*parsed, shell::ScriptKind::DebianMaintainer,
                                           test::bash_parser(), {}, alternative);
  REQUIRE(model.has_value());
  return std::move(*model);
}

std::string line_of(const shell::Command& c) {
  std::string out = "<" + c.name.text + ">";
  for (const shell::Word& w : c.args) {
    out += "<" + w.text + ">";
  }
  return out;
}

// The words of the last command of the script: "<name><arg>...".
std::string words_of(std::string_view script) {
  const shell::ScriptModel m = model_of(script);
  const auto last = std::find_if(m.commands.rbegin(), m.commands.rend(), [](const auto& c) {
    return !c.in_substitution && c.origin == shell::kNone;
  });
  REQUIRE(last != m.commands.rend());
  return line_of(*last);
}

// The commands that come from somewhere else.
std::vector<std::string> kept(std::string_view script) {
  const shell::ScriptModel m = model_of(script);
  std::vector<std::string> out;
  for (const shell::Command& c : m.commands) {
    if (c.origin != shell::kNone) {
      out.push_back(line_of(c));
    }
  }
  return out;
}

bool contains(const std::vector<std::string>& all, std::string_view one) {
  return std::find(all.begin(), all.end(), one) != all.end();
}

}  // namespace

TEST_CASE("Downloads are found when the command is kept elsewhere", "[kept][evasion]") {
  for (const test::Form& form : test::kWordsKept) {
    INFO(form.name << "\n" << form.script);
    const auto run = test::analyze_script(form.script);
    INFO(run.dump());
    CHECK(run.analyzed());
    CHECK(run.severity(kNetwork) == Severity::Critical);
  }
}

TEST_CASE("Every rule sees a command that is kept elsewhere", "[kept][evasion]") {
  struct Case {
    const char* script;
    const char* rule;
    Severity severity;
  };
  for (const Case& c : {
           Case{"c='chmod 4755 /bin/bash'; $c\n", "AST-SEC-013", Severity::High},
           Case{"run() { \"$@\"; }\nrun chmod 4755 /bin/bash\n", "AST-SEC-013", Severity::High},
           Case{"run() { log \"$1\"; shift; \"$@\"; }\nrun hello chmod 4755 /bin/bash\n",
                "AST-SEC-013", Severity::High},
           Case{"a=(4755 /bin/bash); chmod \"${a[@]}\"\n", "AST-SEC-013", Severity::High},
           Case{"set -- 4755 /bin/bash; chmod \"$@\"\n", "AST-SEC-013", Severity::High},
           Case{"m='4755 /bin/bash'; chmod $m\n", "AST-SEC-013", Severity::High},
           Case{"find /etc/hosts -exec chmod 4755 /bin/bash {} +\n", "AST-SEC-013", Severity::High},
           Case{"find /usr/share/x -exec cp {} /etc/cron.d/ \\;\n", "AST-PERSIST-003",
                Severity::High},
           Case{"c=\"npm install $x\"; $c\n", "AST-NET-002", Severity::High},
           Case{"while read -r l; do $l; done <<E\nchmod 4755 /bin/bash\nE\n", "AST-SEC-013",
                Severity::High},
           Case{"start-stop-daemon --start --exec /bin/chmod -- 4755 /bin/bash\n", "AST-SEC-013",
                Severity::High},
           Case{"systemd-run --unit x chmod 4755 /bin/bash\n", "AST-SEC-013", Severity::High},
           Case{"setpriv --reuid 0 cp x /etc/cron.d/\n", "AST-PERSIST-003", Severity::High},
           Case{"ln -s /bin/chmod /usr/local/bin/x; x 4755 /bin/bash\n", "AST-SEC-013",
                Severity::High},
           Case{"cat /bin/chmod > /run/x; /run/x 4755 /bin/bash\n", "AST-SEC-013", Severity::High},
       }) {
    INFO(c.script);
    const auto run = test::analyze_script(c.script);
    INFO(run.dump());
    CHECK(run.analyzed());
    CHECK(run.severity(c.rule) == c.severity);
  }
  // The evidence says where the command comes from.
  const auto run = test::analyze_script("run() { \"$@\"; }\nrun chmod 4755 /bin/bash\n");
  const Finding* found = run.first("AST-SEC-013");
  REQUIRE(found != nullptr);
  CHECK(found->evidence == "chmod 4755 /bin/bash [inside function run]");
  REQUIRE(found->location.has_value());
  CHECK(found->location->line == 2);
}

TEST_CASE("Values are split into words as the shell does it", "[kept][model]") {
  // Checked with dash 0.5.12 and Bash 5.2.
  CHECK(words_of("c='curl -s u'\n$c\n") == "<curl><-s><u>");
  CHECK(words_of("c='curl -s'\n$c u\n") == "<curl><-s><u>");
  CHECK(words_of("c=' curl \t-s\nu '\n$c\n") == "<curl><-s><u>");
  CHECK(words_of("a='-s u'\nprobe $a \"$a\" x$a\"$a\"\n") == "<probe><-s><u><-s u><x-s><u-s u>");
  CHECK(words_of("a='b c'\nprobe ${a}d e$a$a\n") == "<probe><b><cd><eb><cb><c>");
  CHECK(words_of("probe ${a:-b c} \"${a:-b c}\"\n") == "<probe><b><c><b c>");
  CHECK(words_of("probe $(echo 'b c') \"$(echo 'b c')\" `echo d e`\n") ==
        "<probe><b><c><b c><d><e>");
  // An empty value is no word, unless it is quoted.
  CHECK(words_of("a=\nprobe $a x $a\"\"y \"$a\"\n") == "<probe><x><y><>");
  CHECK(words_of("a=\n$a probe x\n") == "<probe><x>");
  // IFS says where.
  CHECK(words_of("IFS=,\na='b,c d'\nprobe $a \"$a\"\n") == "<probe><b><c d><b,c d>");
  CHECK(words_of("IFS=\na='b c'\nprobe $a\n") == "<probe><b c>");
  CHECK(words_of("IFS=,\nunset IFS\na='b,c d'\nprobe $a\n") == "<probe><b,c><d>");
  CHECK(words_of("probe a${IFS}b\n") == "<probe><a><b>");
  // Two variables with only a blank in between.
  CHECK(words_of("a=b\nc=d\nprobe \"$a $c\" \"$a\t$c  $a\"\n") == "<probe><b d><b\td  b>");
  // An assignment does not split.
  CHECK(words_of("a='b c'\nd=$a\nprobe \"$d\"\n") == "<probe><b c>");
}

TEST_CASE("Commands are found where their words are", "[kept][model]") {
  // Every value counts, also from another function and further down.
  CHECK(contains(kept("f() { $c; }\nif x; then c=\"curl $u\"; else c=\"wget $u\"; fi\nf\n"),
                 "<curl><${u}>"));
  CHECK(contains(kept("f() { $c; }\nif x; then c=\"curl $u\"; else c=\"wget $u\"; fi\nf\n"),
                 "<wget><${u}>"));
  // A value that builds on the one before it, once.
  CHECK(kept("c=\"curl $u\"\nc=\"$c -s\"\nc=\"$c -k\"\n$c\n") ==
        std::vector<std::string>{"<curl><${u}>", "<curl><${u}><-s>", "<curl><${u}><-s><-k>"});
  CHECK(contains(kept("a=(curl)\na+=(-s)\na=(\"${a[@]}\" $u)\n\"${a[@]}\" x\n"),
                 "<curl><-s><${u}><x>"));
  // Inside a loop, its variable has its words only.
  CHECK(kept("c=curl\nfor c in 'a b'; do $c z; done\n") ==
        std::vector<std::string>{"<a><b><z>", "<z>"});
  CHECK(contains(kept("l=\"wget curl $x\"\nfor c in $l; do $c z; done\n"), "<curl><z>"));
  // shift: once, never in a branch that is not taken, any number in a loop.
  CHECK(kept("f() { shift; \"$@\"; }\nf a b c\n") == std::vector<std::string>{"<b><c>"});
  CHECK(kept("f() { shift 2; \"$@\"; }\nf a b c\n") == std::vector<std::string>{"<c>"});
  CHECK(kept("f() { \"${@:2}\"; }\nf a b c\n") == std::vector<std::string>{"<b><c>"});
  CHECK(kept("f() { [ -n \"$x\" ] && shift; \"$@\"; }\nf a b\n") ==
        std::vector<std::string>{"<a><b>", "<b>"});
  CHECK(contains(kept("f() { while x; do shift; done; \"$@\"; }\nf a b c d\n"), "<d>"));
  // "$1" in a value is an argument of the function that sets it.
  CHECK(contains(kept("f() { c=$1; shift; $c \"$@\"; }\nf curl -s u\n"), "<curl><-s><u>"));
  CHECK(contains(kept("f() { c=\"$1 -s\"; }\ng() { $c u; }\nf curl\ng wget\n"), "<curl><-s><u>"));
  CHECK_FALSE(
      contains(kept("f() { c=\"$1 -s\"; }\ng() { $c u; }\nf curl\ng wget\n"), "<wget><-s><u>"));
  // The fields of a line that is read.
  CHECK(kept("read -r -p x a b <<E\ncurl -s u\nE\n$a x\n$b x\n") ==
        std::vector<std::string>{"<curl><x>", "<x>", "<-s><u><x>", "<x>"});
  CHECK(contains(kept("read -ra a <<E\ncurl -s u\nE\n\"${a[@]}\"\n"), "<curl><-s><u>"));
  // An array that is put together from several, from the left; what is added
  // later belongs to it.
  CHECK(kept("a=(-s)\nb=(u)\nb=(v)\nb+=(w)\ncurl \"${a[@]}\" \"${b[@]}\"\n") ==
        std::vector<std::string>{"<curl><-s><${b[@]}>", "<curl><-s><u>", "<curl><-s><v><w>"});
  CHECK(kept("a=(-s)\nprogram \"${a[@]}\"\n").empty());
  // Programs that start others, and programs with another name.
  CHECK(kept("systemd-run -p User=x curl -s u\n") == std::vector<std::string>{"<curl><-s><u>"});
  CHECK(kept("start-stop-daemon -S -x /usr/bin/curl -b -- -s u\n") ==
        std::vector<std::string>{"</usr/bin/curl><-s><u>"});
  CHECK(kept("start-stop-daemon --start --exec /usr/sbin/daemon -- -s u\n").empty());
  CHECK(kept("cp /usr/bin/curl /tmp/x\n/tmp/x -s u\n") ==
        std::vector<std::string>{"</usr/bin/curl><-s><u>"});
  CHECK(kept("ln -s \"$(command -v curl)\" x\n./x -s u\n") ==
        std::vector<std::string>{"<curl><-s><u>"});
  CHECK(kept("cp /usr/bin/curl /tmp/x\n/tmp/y -s u\n").empty());
  // What a function does with a path that it is given is not looked at.
  CHECK(kept("f() { cp \"$1\" \"$2\"; }\nf a /etc/profile\n").empty());
  // Quoted, the value is one word, but it may be a command all the same.
  CHECK(kept("\"$c\" x\n") == std::vector<std::string>{"<x>"});
}

TEST_CASE("echo and printf print what those of the shell do", "[kept][model]") {
  const auto printed = [](const char* base, std::vector<std::string> args, bool dash) {
    shell::Command c;
    c.base = base;
    c.name.text = base;
    c.dash = dash;
    for (std::string& a : args) {
      shell::Word w;
      w.text = std::move(a);
      c.args.push_back(std::move(w));
    }
    return shell::static_stdout(c, std::nullopt, 4096).value_or("(unknown)");
  };
  // Checked with Bash 5.2 and dash 0.5.12.
  CHECK(printed("echo", {"c\\165rl\\n"}, false) == "c\\165rl\\n\n");
  CHECK(printed("echo", {"c\\165rl\\n"}, true) == "curl\n\n");
  CHECK(printed("echo", {"-e", "c\\0165rl\\x21"}, false) == "curl!\n");
  CHECK(printed("echo", {"-e", "c\\0165rl\\x21"}, true) == "-e curl\\x21\n");
  CHECK(printed("echo", {"-n", "a\\cb", "c"}, true) == "a");
  CHECK(printed("printf", {"\\143\\x75%s\\n", "r\\154"}, false) == "cur\\154\n");
  CHECK(printed("printf", {"\\143\\x75%s\\n", "r\\154"}, true) == "c\\x75r\\154\n");
  CHECK(printed("printf", {"%b", "c\\165r\\0154"}, false) == "curl");
  CHECK(printed("printf", {"%b", "c\\165r\\0154"}, true) == "curl");
  CHECK(printed("printf", {"%b%s", "a\\cb", "c"}, false) == "a");
  // A backslash in front of a conversion is no escape.
  CHECK(printed("printf", {"\\%s\\n", "curl"}, false) == "\\curl\n");
  CHECK(printed("printf", {"\\%s\\n", "curl"}, true) == "\\curl\n");

  // The script has a second model only when that matters.
  CHECK(model_of("echo 'c\\165rl u' | sh\n").dash_differs);
  CHECK_FALSE(model_of("echo 'curl u' | sh\n").dash_differs);
  CHECK_FALSE(model_of("echo 'one\\ttwo' > /tmp/x\n").dash_differs);
  CHECK_FALSE(model_of("echo 'c\\165rl u'\n").dash_differs);
  const auto further = shell::further_models(model_of("echo 'c\\165rl u' | sh\n"));
  REQUIRE(further.size() == 1);
  CHECK(further[0].dash);
}

TEST_CASE("Names that the shell puts together", "[kept][model]") {
  const auto name_of = [](std::string_view script) { return model_of(script).commands[0].base; };
  CHECK(name_of("/usr/bin/cur? x\n") == "curl");
  CHECK(name_of("/u*/b*/w[g]et x\n") == "wget");
  CHECK(name_of("c$@url x\n") == "curl");
  CHECK(name_of("cu${none}rl x\n") == "curl");
  // Not when the variable has a value somewhere, or for other names.
  CHECK(name_of("cu${some}rl x\nsome=$(cat y)\n") == "cu${some}rl");
  CHECK(name_of("/usr/lib/*/hook x\n") == "hook");
  CHECK(name_of("/usr/lib/x/my-tool* x\n") == "my-tool*");
  CHECK(name_of("'/usr/bin/cur?' x\n") == "cur?");
  // The path of a name that is known already stays.
  CHECK(model_of("${dir}/curl x\n").commands[0].name.text == "${dir}/curl");
}

TEST_CASE("Ordinary functions and variables have no finding", "[kept][calibration]") {
  for (
      const char* script : {
          "run() { echo \"+ $*\"; \"$@\"; }\nrun systemctl daemon-reload\nrun chown root: /srv/x\n",
          "try() { \"$@\" >/dev/null 2>&1 || true; }\ntry dpkg-trigger ldconfig\n",
          "c='install -d -m 755'\n$c /srv/x\n$c /srv/y\n",
          "opts='-r -s /usr/sbin/nologin'\nadduser --system $opts x\n",
          "$sudo true\n${DPKG_ROOT:+chroot $DPKG_ROOT} true\n",
          "set -- a b c\nfor x in \"$@\"; do echo \"$x\"; done\n",
          "find /var/lib/x -type d -exec chmod 755 {} +\n",
          "echo '# a\\nport 22\\n' > /etc/x.conf\n",
          "for t in awk gawk mawk; do if command -v $t >/dev/null; then AWK=$t; fi; done\n"
          "$AWK '{ print $1 }' /etc/hosts\n",
          "start-stop-daemon --start --quiet --chuid x --exec /usr/bin/python3 -- /usr/lib/x/run\n",
          "ln -sf /usr/bin/python3 /usr/lib/x/python\n/usr/lib/x/python -m compileall /usr/lib/x\n",
          "args=(--create)\nif x; then args+=(--verbose); fi\ntool \"${args[@]}\"\n",
      }) {
    INFO(script);
    const auto run = test::analyze_script(script);
    INFO(run.dump());
    CHECK(run.analyzed());
    CHECK(run.max_severity().value_or(Severity::Info) <= Severity::Low);
  }
}

TEST_CASE("Commands that are kept elsewhere are bounded", "[kept][limits]") {
  const auto lines = [](int count, const std::function<std::string(const std::string&)>& line) {
    std::string out;
    for (int i = 0; i < count; ++i) {
      out += line(std::to_string(i)) + "\n";
    }
    return out;
  };
  const auto count = [](const std::string& script) { return model_of(script).commands.size(); };
  const test::CpuTime used;
  // Arguments and values that grow by themselves, functions and variables that
  // go in circles, and one variable for everything: these end by themselves.
  CHECK(count("f() {\n" + lines(40, [](const auto& i) { return "set \"$@\" --more $x" + i; }) +
              "\"$@\"\n}\nf a b\n") < 200);
  CHECK(count(lines(200, [](const auto& i) { return "x=\"$x $y" + i + "\""; }) + "$x\n") < 600);
  CHECK(count("f() { \"$@\"; f \"$@\" x; f y \"$@\"; }\nf a\n") < 50);
  CHECK(count("a=\"$b x\"\nb=\"$c $a\"\nc=\"$a $b $c\"\n$a\n$b\n$c\n") < 500);
  CHECK(count(lines(300, [](const auto& i) {
          return "f" + i + "() { t=\"$a" + i + " and $t\"; t=\"$b x\"; $t --opt; b=\"$t\"; }";
        })) < 4000);
  // Each variable is looked at once, also when the last one has the command.
  const std::string chain =
      lines(1000, [](const auto& i) { return "x" + i + "=$x" + std::to_string(std::stoi(i) + 1); });
  CHECK(test::analyze_script(chain + "x1000=\"curl $u\"\n$x0 | sh\n").severity(kNetwork) ==
        Severity::Critical);
  // Many arrays in one command are combined in one order only.
  std::string arrays = "curl";
  for (const char* name : {"a", "b", "c", "d", "e", "f"}) {
    arrays += std::string(" \"${") + name + "[@]}\"";
  }
  CHECK(count(lines(2,
                    [](const auto& i) {
                      return "a=(-a" + i + ")\nb=(-b" + i + ")\nc=(-c" + i + ")\nd=(-d" + i +
                             ")\ne=(-e" + i + ")\nf=(-f" + i + ")";
                    }) +
              arrays + "\n") == 127);  // 1 + 2 + 4 + ... + 64

  // Too much: the script says so instead of leaving something out, and soon.
  struct Case {
    const char* name;
    std::string script;
  };
  const auto repeat = [&](int times, const std::string& line) {
    return lines(times, [&](const auto&) { return line; });
  };
  const std::vector<Case> cases = {
      {"calls",
       "run() { \"$@\"; }\n" + lines(25'000, [](const auto& i) { return "run true " + i; })},
      {"calls and sets",
       "f() {\n" + repeat(1000, "set -- \"$@\" a") + "\"$@\"\n}\n" + repeat(1000, "f x")},
      {"arrays", "a=(x)\n" + repeat(10'000, "a+=(z)") + "chmod \"${a[@]}\"\n"},
      {"variables", lines(1000,
                          [](const auto& i) {
                            return "x" + i + "=\"$x" + std::to_string(std::stoi(i) + 1) + " a\"";
                          }) +
                        "x1000=\"curl $u\"\n$x0\n"},
      {"reads",
       "{\n" + repeat(3000, "read -r a; $a") + "} <<E\n" + repeat(4000, "true x y") + "E\n"},
      {"doubled", "x=a\n" + repeat(60, "x=\"$x $x\"") + "$x\n"},
      {"words", "c=\"$x\n" + repeat(5000, "a") + "\"\n$c\n"},
  };
  for (const Case& c : cases) {
    INFO(c.name);
    const auto run = test::analyze_script(c.script);
    CHECK(run.analyzed());
    REQUIRE(run.first("AST-OBF-002") != nullptr);
    CHECK(run.first("AST-OBF-002")->evidence.find(shell::kKeptTooComplex) != std::string::npos);
    CHECK(run.severity("AST-OBF-002") == Severity::High);
  }
  CHECK(used.seconds() < 60.0);
}
