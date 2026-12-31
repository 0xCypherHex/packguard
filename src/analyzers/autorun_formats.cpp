// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Locations of the files the system runs by itself, and the commands inside
// the configuration formats among them (autorun.hpp).

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <packguard/analyzers/autorun.hpp>
#include <packguard/analyzers/shell_model.hpp>
#include <packguard/ingestion/manifest.hpp>

namespace packguard::analyzers::autorun {

namespace {

// --- Locations ------------------------------------------------------------------------

constexpr std::string_view kUnitEndings = ".service .socket .conf";
constexpr std::string_view kSkelStartup =
    "/.profile /.bashrc /.bash_profile /.bash_login /.bash_logout /.zshrc /.zshenv /.zprofile "
    "/.zlogin /.zlogout /.xinitrc /.xprofile /.xsession /.xsessionrc";

using enum Depth;
using F = Format;

constexpr std::array kPathRules = std::to_array<PathRule>({
    // systemd: units and drop-ins on every search path of the system and
    // user managers, generators, and the hooks of sleep and shutdown.
    {Tree, "etc/systemd/system", kUnitEndings, F::SystemdUnit, "systemd unit"},
    {Tree, "etc/systemd/system.control", kUnitEndings, F::SystemdUnit, "systemd unit"},
    {Tree, "etc/systemd/user", kUnitEndings, F::SystemdUnit, "systemd unit"},
    {Tree, "etc/xdg/systemd/user", kUnitEndings, F::SystemdUnit, "systemd unit"},
    {Tree, "run/systemd/system", kUnitEndings, F::SystemdUnit, "systemd unit"},
    {Tree, "run/systemd/user", kUnitEndings, F::SystemdUnit, "systemd unit"},
    {Tree, "usr/lib/systemd/system", kUnitEndings, F::SystemdUnit, "systemd unit"},
    {Tree, "usr/lib/systemd/user", kUnitEndings, F::SystemdUnit, "systemd unit"},
    {Tree, "usr/local/lib/systemd/system", kUnitEndings, F::SystemdUnit, "systemd unit"},
    {Tree, "usr/local/lib/systemd/user", kUnitEndings, F::SystemdUnit, "systemd unit"},
    {Tree, "usr/share/systemd/user", kUnitEndings, F::SystemdUnit, "systemd unit"},
    {Tree, "usr/local/share/systemd/user", kUnitEndings, F::SystemdUnit, "systemd unit"},
    {Tree, "etc/skel/.config/systemd/user", kUnitEndings, F::SystemdUnit, "systemd unit"},
    {Direct, "etc/systemd/system-generators", "", F::Executable, "systemd generator"},
    {Direct, "etc/systemd/user-generators", "", F::Executable, "systemd generator"},
    {Direct, "etc/systemd/system-environment-generators", "", F::Executable, "systemd generator"},
    {Direct, "etc/systemd/user-environment-generators", "", F::Executable, "systemd generator"},
    {Direct, "run/systemd/system-generators", "", F::Executable, "systemd generator"},
    {Direct, "usr/lib/systemd/system-generators", "", F::Executable, "systemd generator"},
    {Direct, "usr/lib/systemd/user-generators", "", F::Executable, "systemd generator"},
    {Direct, "usr/lib/systemd/system-environment-generators", "", F::Executable,
     "systemd generator"},
    {Direct, "usr/lib/systemd/user-environment-generators", "", F::Executable, "systemd generator"},
    {Direct, "usr/local/lib/systemd/system-generators", "", F::Executable, "systemd generator"},
    {Direct, "usr/local/lib/systemd/user-generators", "", F::Executable, "systemd generator"},
    {Direct, "usr/local/lib/systemd/system-environment-generators", "", F::Executable,
     "systemd generator"},
    {Direct, "usr/local/lib/systemd/user-environment-generators", "", F::Executable,
     "systemd generator"},
    {Direct, "etc/systemd/system-sleep", "", F::Executable, "sleep hook"},
    {Direct, "usr/lib/systemd/system-sleep", "", F::Executable, "sleep hook"},
    {Direct, "etc/systemd/system-shutdown", "", F::Executable, "shutdown hook"},
    {Direct, "usr/lib/systemd/system-shutdown", "", F::Executable, "shutdown hook"},
    // Activation by the message bus and the desktop session.
    {Direct, "usr/share/dbus-1/system-services", ".service", F::DbusService, "D-Bus service"},
    {Direct, "usr/share/dbus-1/services", ".service", F::DbusService, "D-Bus service"},
    {Direct, "usr/local/share/dbus-1/system-services", ".service", F::DbusService, "D-Bus service"},
    {Direct, "usr/local/share/dbus-1/services", ".service", F::DbusService, "D-Bus service"},
    {Direct, "usr/lib/dbus-1/system-services", ".service", F::DbusService, "D-Bus service"},
    {Direct, "etc/xdg/autostart", ".desktop", F::DesktopEntry, "desktop autostart"},
    {Direct, "usr/share/autostart", ".desktop", F::DesktopEntry, "desktop autostart"},
    {Direct, "usr/share/gnome/autostart", ".desktop", F::DesktopEntry, "desktop autostart"},
    {Direct, "etc/skel/.config/autostart", ".desktop", F::DesktopEntry, "desktop autostart"},
    // Devices and kernel modules.
    {Direct, "etc/udev/rules.d", ".rules", F::UdevRules, "udev rule"},
    {Direct, "run/udev/rules.d", ".rules", F::UdevRules, "udev rule"},
    {Direct, "usr/lib/udev/rules.d", ".rules", F::UdevRules, "udev rule"},
    {Direct, "usr/local/lib/udev/rules.d", ".rules", F::UdevRules, "udev rule"},
    {Direct, "etc/modprobe.d", ".conf", F::ModprobeConfig, "modprobe rule"},
    {Direct, "run/modprobe.d", ".conf", F::ModprobeConfig, "modprobe rule"},
    {Direct, "usr/lib/modprobe.d", ".conf", F::ModprobeConfig, "modprobe rule"},
    {Direct, "usr/local/lib/modprobe.d", ".conf", F::ModprobeConfig, "modprobe rule"},
    // Scheduled jobs.
    {File, "etc/crontab", "", F::Crontab, "cron job"},
    {Direct, "etc/cron.d", "", F::Crontab, "cron job"},
    {File, "etc/anacrontab", "", F::Anacrontab, "cron job"},
    {Direct, "etc/cron.hourly", "", F::Executable, "cron job"},
    {Direct, "etc/cron.daily", "", F::Executable, "cron job"},
    {Direct, "etc/cron.weekly", "", F::Executable, "cron job"},
    {Direct, "etc/cron.monthly", "", F::Executable, "cron job"},
    {Direct, "etc/cron.yearly", "", F::Executable, "cron job"},
    {File, "etc/logrotate.conf", "", F::Logrotate, "logrotate script"},
    {Direct, "etc/logrotate.d", "", F::Logrotate, "logrotate script"},
    // Package-manager hooks.
    {File, "etc/apt/apt.conf", "", F::AptConfig, "package-manager hook"},
    {Direct, "etc/apt/apt.conf.d", "", F::AptConfig, "package-manager hook"},
    {File, "etc/dpkg/dpkg.cfg", "", F::DpkgConfig, "package-manager hook"},
    {Direct, "etc/dpkg/dpkg.cfg.d", "", F::DpkgConfig, "package-manager hook"},
    {Direct, "usr/share/libalpm/hooks", ".hook", F::AlpmHook, "package-manager hook"},
    {Direct, "etc/pacman.d/hooks", ".hook", F::AlpmHook, "package-manager hook"},
    {Direct, "etc/ca-certificates/update.d", "", F::Executable, "package-manager hook"},
    {Direct, "etc/needrestart/hook.d", "", F::Executable, "package-manager hook"},
    {Direct, "etc/needrestart/notify.d", "", F::Executable, "package-manager hook"},
    {Direct, "etc/needrestart/restart.d", "", F::Executable, "package-manager hook"},
    // Boot, boot loader, kernel and initramfs.
    {Direct, "etc/init.d", "", F::Executable, "init script"},
    {File, "etc/rc.local", "", F::Mixed, "init script"},
    {Direct, "etc/local.d", ".start .stop", F::Executable, "init script"},
    {Tree, "etc/sv", "/run /finish /check", F::Executable, "init script"},
    {Direct, "etc/grub.d", "", F::Executable, "boot loader script"},
    {File, "etc/default/grub", "", F::Sourced, "boot loader script"},
    {Direct, "etc/default/grub.d", ".cfg", F::Sourced, "boot loader script"},
    {Tree, "etc/kernel", "", F::Executable, "kernel hook"},
    {Tree, "usr/share/kernel", "", F::Executable, "kernel hook"},
    {Direct, "usr/lib/kernel/install.d", "", F::Executable, "kernel hook"},
    {Tree, "etc/initramfs-tools/hooks", "", F::Mixed, "initramfs hook"},
    {Tree, "etc/initramfs-tools/scripts", "", F::Mixed, "initramfs hook"},
    {Direct, "etc/initramfs-tools/conf.d", "", F::Sourced, "initramfs hook"},
    {File, "etc/initramfs-tools/initramfs.conf", "", F::Sourced, "initramfs hook"},
    {File, "etc/initramfs-tools/update-initramfs.conf", "", F::Sourced, "initramfs hook"},
    {Direct, "etc/initramfs/post-update.d", "", F::Executable, "initramfs hook"},
    {Tree, "usr/share/initramfs-tools/hooks", "", F::Mixed, "initramfs hook"},
    {Tree, "usr/share/initramfs-tools/scripts", "", F::Mixed, "initramfs hook"},
    {Direct, "usr/share/initramfs-tools/conf.d", "", F::Sourced, "initramfs hook"},
    {Direct, "usr/share/initramfs-tools/conf-hooks.d", "", F::Sourced, "initramfs hook"},
    {File, "usr/share/initramfs-tools/init", "", F::Mixed, "initramfs hook"},
    {File, "etc/dracut.conf", "", F::Sourced, "initramfs hook"},
    {Direct, "etc/dracut.conf.d", ".conf", F::Sourced, "initramfs hook"},
    {Direct, "usr/lib/dracut/dracut.conf.d", ".conf", F::Sourced, "initramfs hook"},
    {Tree, "usr/lib/dracut/modules.d", ".sh", F::Sourced, "initramfs hook"},
    {File, "etc/mkinitcpio.conf", "", F::Sourced, "initramfs hook"},
    {Direct, "etc/mkinitcpio.conf.d", ".conf", F::Sourced, "initramfs hook"},
    {Direct, "etc/initcpio/hooks", "", F::Sourced, "initramfs hook"},
    {Direct, "etc/initcpio/install", "", F::Sourced, "initramfs hook"},
    {Direct, "etc/initcpio/post", "", F::Executable, "initramfs hook"},
    {Direct, "usr/lib/initcpio/hooks", "", F::Sourced, "initramfs hook"},
    {Direct, "usr/lib/initcpio/install", "", F::Sourced, "initramfs hook"},
    {Direct, "usr/lib/initcpio/post", "", F::Executable, "initramfs hook"},
    // Power management.
    {File, "etc/sysctl.conf", "", F::SysctlConfig, "kernel parameters"},
    {Direct, "etc/sysctl.d", ".conf", F::SysctlConfig, "kernel parameters"},
    {Direct, "run/sysctl.d", ".conf", F::SysctlConfig, "kernel parameters"},
    {Direct, "usr/lib/sysctl.d", ".conf", F::SysctlConfig, "kernel parameters"},
    {Direct, "usr/local/lib/sysctl.d", ".conf", F::SysctlConfig, "kernel parameters"},
    {Direct, "etc/acpi/events", "", F::AcpiEvent, "power event hook"},
    {Tree, "etc/acpi", ".sh", F::Executable, "power event hook"},
    {Direct, "etc/pm/config.d", "", F::Sourced, "sleep hook"},
    {Direct, "etc/pm/power.d", "", F::Executable, "power event hook"},
    {Direct, "etc/pm/sleep.d", "", F::Executable, "sleep hook"},
    {Direct, "usr/lib/pm-utils/power.d", "", F::Executable, "power event hook"},
    {Direct, "usr/lib/pm-utils/sleep.d", "", F::Executable, "sleep hook"},
    // Network events.
    {Tree, "etc/NetworkManager/dispatcher.d", "", F::Executable, "network event hook"},
    {Tree, "usr/lib/NetworkManager/dispatcher.d", "", F::Executable, "network event hook"},
    {Tree, "etc/networkd-dispatcher", "", F::Executable, "network event hook"},
    {Tree, "usr/lib/networkd-dispatcher", "", F::Executable, "network event hook"},
    {File, "etc/network/interfaces", "", F::NetworkInterfaces, "network event hook"},
    {Direct, "etc/network/interfaces.d", "", F::NetworkInterfaces, "network event hook"},
    {Direct, "etc/network/if-up.d", "", F::Executable, "network event hook"},
    {Direct, "etc/network/if-down.d", "", F::Executable, "network event hook"},
    {Direct, "etc/network/if-pre-up.d", "", F::Executable, "network event hook"},
    {Direct, "etc/network/if-post-down.d", "", F::Executable, "network event hook"},
    {Direct, "etc/ppp",
     "/ip-up /ip-down /ip-pre-up /ipv6-up /ipv6-down /auth-up /auth-down /ip-up.local "
     "/ip-down.local",
     F::Mixed, "network event hook"},
    {Direct, "etc/ppp/ip-up.d", "", F::Executable, "network event hook"},
    {Direct, "etc/ppp/ip-down.d", "", F::Executable, "network event hook"},
    {Direct, "etc/ppp/ipv6-up.d", "", F::Executable, "network event hook"},
    {Direct, "etc/ppp/ipv6-down.d", "", F::Executable, "network event hook"},
    {File, "etc/dhcp/dhclient-enter-hooks", "", F::Sourced, "network event hook"},
    {File, "etc/dhcp/dhclient-exit-hooks", "", F::Sourced, "network event hook"},
    {Direct, "etc/dhcp/dhclient-enter-hooks.d", "", F::Sourced, "network event hook"},
    {Direct, "etc/dhcp/dhclient-exit-hooks.d", "", F::Sourced, "network event hook"},
    {File, "etc/dhcpcd.enter-hook", "", F::Sourced, "network event hook"},
    {File, "etc/dhcpcd.exit-hook", "", F::Sourced, "network event hook"},
    {Direct, "usr/lib/dhcpcd/dhcpcd-hooks", "", F::Sourced, "network event hook"},
    {Direct, "usr/libexec/dhcpcd-hooks", "", F::Sourced, "network event hook"},
    {Direct, "etc/resolvconf/update.d", "", F::Executable, "network event hook"},
    {Direct, "etc/resolvconf/update-libc.d", "", F::Executable, "network event hook"},
    // Logins and sessions.
    {Direct, "etc/update-motd.d", "", F::Executable, "login script"},
    {File, "etc/profile", "", F::Sourced, "shell startup"},
    {Direct, "etc/profile.d", ".sh", F::Sourced, "shell startup"},
    {Direct, "etc/profile.d", ".csh", F::OtherShell, "shell startup"},
    {Direct, "etc/fish/conf.d", ".fish", F::OtherShell, "shell startup"},
    {Direct, "usr/share/fish/vendor_conf.d", ".fish", F::OtherShell, "shell startup"},
    {File, "etc/bash.bashrc", "", F::Sourced, "shell startup"},
    {File, "etc/bash.bash_logout", "", F::Sourced, "shell startup"},
    {Direct, "etc/bash_completion.d", "", F::Sourced, "shell startup"},
    {Direct, "etc/zsh", "/zshenv /zprofile /zshrc /zlogin /zlogout", F::Sourced, "shell startup"},
    {Direct, "etc/skel", kSkelStartup, F::Sourced, "shell startup"},
    {File, "etc/X11/Xsession", "", F::Mixed, "login script"},
    {Direct, "etc/X11/Xsession.d", "", F::Sourced, "login script"},
    {File, "etc/X11/xinit/xinitrc", "", F::Mixed, "login script"},
    {Direct, "etc/X11/xinit/xinitrc.d", "", F::Sourced, "login script"},
    {Tree, "etc/gdm", "", F::Executable, "login script"},
    {Tree, "etc/gdm3", "", F::Executable, "login script"},
    {Direct, "etc/xdg/plasma-workspace/env", ".sh", F::Sourced, "login script"},
    {Direct, "etc/xdg/plasma-workspace/shutdown", ".sh", F::Sourced, "login script"},
});

std::string_view basename_of(std::string_view path) noexcept {
  const auto slash = path.rfind('/');
  return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

bool ends_with_any(std::string_view path, std::string_view endings) noexcept {
  if (endings.empty()) {
    return true;
  }
  while (!endings.empty()) {
    const std::size_t blank = endings.find(' ');
    const std::string_view one = endings.substr(0, blank);
    if (!one.empty() && path.size() > one.size() && path.ends_with(one)) {
      return true;
    }
    if (blank == std::string_view::npos) {
      break;
    }
    endings.remove_prefix(blank + 1);
  }
  return false;
}

bool matches(const PathRule& rule, std::string_view path) noexcept {
  if (rule.depth == File) {
    return path == rule.path;
  }
  if (path.size() <= rule.path.size() + 1 || !path.starts_with(rule.path) ||
      path[rule.path.size()] != '/') {
    return false;
  }
  if (rule.depth == Direct && path.find('/', rule.path.size() + 1) != std::string_view::npos) {
    return false;
  }
  return ends_with_any(path, rule.endings);
}

// --- Text helpers -----------------------------------------------------------------------

bool is_blank(char c) noexcept {
  return c == ' ' || c == '\t';
}

// The separators of systemd's WHITESPACE; the other formats never see a
// newline or carriage return inside a line.
bool is_space(char c) noexcept {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

std::string_view ltrim(std::string_view s) noexcept {
  while (!s.empty() && is_space(s.front())) {
    s.remove_prefix(1);
  }
  return s;
}

std::string_view trim(std::string_view s) noexcept {
  s = ltrim(s);
  while (!s.empty() && is_space(s.back())) {
    s.remove_suffix(1);
  }
  return s;
}

std::string lower(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(), [](char c) {
    return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  });
  return out;
}

// Removes and returns the first blank-separated field of `rest`.
std::string_view take_field(std::string_view& rest) noexcept {
  rest = ltrim(rest);
  std::size_t end = 0;
  while (end < rest.size() && !is_space(rest[end])) {
    ++end;
  }
  const std::string_view field = rest.substr(0, end);
  rest.remove_prefix(end);
  rest = ltrim(rest);
  return field;
}

struct Line {
  std::string_view text;
  std::uint32_t number{1};
};

std::vector<Line> physical_lines(std::string_view content) {
  std::vector<Line> out;
  std::uint32_t number = 0;
  while (!content.empty()) {
    const std::size_t nl = content.find('\n');
    std::string_view line = content.substr(0, nl);
    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    out.push_back(Line{line, ++number});
    if (nl == std::string_view::npos) {
      break;
    }
    content.remove_prefix(nl + 1);
  }
  return out;
}

struct LogicalLine {
  std::string text;
  std::uint32_t number{1};  // of its first physical line
};

// How a format continues a line that ends in a backslash. The differences
// matter: a wrong join would show the analyzer another command than the one
// that runs.
struct Joining {
  std::string_view comments;  // first characters of a comment line
  bool blank;                 // the backslash becomes a blank instead of nothing
  bool trims;                 // leading blanks of continued lines are dropped
  bool skips_comments;        // comment lines between continued lines are dropped
  bool counts_escapes;        // an escaped backslash does not continue the line
};
constexpr Joining kSystemdLines{"#;", true, true, true, true};
constexpr Joining kUdevLines{"#", false, true, true, false};
constexpr Joining kIfupdownLines{"#", false, false, false, false};

bool continues(std::string_view line, bool counts_escapes) noexcept {
  std::size_t n = 0;
  while (n < line.size() && line[line.size() - 1 - n] == '\\') {
    ++n;
  }
  return counts_escapes ? n % 2 == 1 : n > 0;
}

std::vector<LogicalLine> logical_lines(std::string_view content, const Joining& how) {
  std::vector<LogicalLine> out;
  std::optional<LogicalLine> pending;
  for (const Line& l : physical_lines(content)) {
    const std::string_view text = ltrim(l.text);
    const bool comment = !text.empty() && how.comments.find(text.front()) != std::string_view::npos;
    if (comment && (!pending.has_value() || how.skips_comments)) {
      continue;
    }
    std::string_view body = pending.has_value() && !how.trims ? l.text : text;
    const bool more = continues(body, how.counts_escapes);
    if (more) {
      body.remove_suffix(1);
    }
    if (!pending.has_value()) {
      pending = LogicalLine{std::string(body), l.number};
    } else {
      pending->text += body;
    }
    if (more) {
      if (how.blank) {
        pending->text += ' ';
      }
      continue;
    }
    out.push_back(std::move(*pending));
    pending.reset();
  }
  if (pending.has_value()) {
    out.push_back(std::move(*pending));
  }
  return out;
}

// One shell word that evaluates to exactly `value`.
std::string shell_quote(std::string_view value) {
  std::string out;
  out.reserve(value.size() + 2);
  out.push_back('\'');
  for (const char c : value) {
    if (c == '\'') {
      out += "'\\''";
    } else {
      out.push_back(c);
    }
  }
  out.push_back('\'');
  return out;
}

class Collector {
 public:
  // Shell text whose lines all come from source line `line`.
  void add(std::string text, std::uint32_t line) {
    const auto newlines = static_cast<std::size_t>(std::count(text.begin(), text.end(), '\n'));
    add(CommandText{std::move(text), std::vector<std::uint32_t>(newlines + 1, line)});
  }

  void add(CommandText command) {
    if (trim(command.text).empty()) {
      return;
    }
    if (command.text.size() > kMaxExtractedBytes - bytes_) {
      out_.truncated = true;
      return;
    }
    bytes_ += command.text.size();
    out_.commands.push_back(std::move(command));
  }

  void mark_truncated() noexcept { out_.truncated = true; }

  // A command that is executed directly, without a shell.
  void add_argv(const std::vector<std::string>& argv, std::uint32_t line) {
    std::string text;
    for (const std::string& a : argv) {
      if (text.size() > kMaxExtractedBytes) {
        break;
      }
      if (!text.empty()) {
        text.push_back(' ');
      }
      text += shell_quote(a);
    }
    add(std::move(text), line);
  }

  Extraction take() { return std::move(out_); }

 private:
  Extraction out_;
  std::size_t bytes_{0};
};

// Words of a command line as POSIX-like splitters read them (GLib's and
// libdbus' shell parsers, libalpm's wordsplit): quotes and backslashes are
// removed, nothing is expanded. An unterminated quote extends to the end.
std::vector<std::string> shell_words(std::string_view s) {
  std::vector<std::string> out;
  std::string word;
  bool in_word = false;
  for (std::size_t i = 0; i < s.size(); ++i) {
    const char c = s[i];
    if (is_space(c)) {
      if (in_word) {
        out.push_back(std::move(word));
        word.clear();
        in_word = false;
      }
      continue;
    }
    in_word = true;
    if (c == '\\') {
      if (i + 1 < s.size()) {
        word.push_back(s[++i]);
      }
    } else if (c == '\'') {
      const std::size_t close = std::min(s.find('\'', i + 1), s.size());
      word += s.substr(i + 1, close - i - 1);
      i = close;
    } else if (c == '"') {
      for (++i; i < s.size() && s[i] != '"'; ++i) {
        if (s[i] == '\\' && i + 1 < s.size() &&
            std::string_view("\"\\$`").find(s[i + 1]) != std::string_view::npos) {
          ++i;
        }
        word.push_back(s[i]);
      }
    } else {
      word.push_back(c);
    }
  }
  if (in_word) {
    out.push_back(std::move(word));
  }
  return out;
}

int digit_value(char c) noexcept {
  if (c >= '0' && c <= '9') {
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
  if (cp < 0x80) {
    out.push_back(static_cast<char>(cp));
  } else if (cp < 0x800) {
    out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else if (cp < 0x10000) {
    out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else {
    out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  }
}

// systemd's cunescape_one(): `s` starts after the backslash. Appends the
// character and returns how many were consumed, or 0 for an escape that does
// not exist (the backslash is then literal).
std::size_t c_unescape(std::string_view s, std::string& out) {
  if (s.empty()) {
    return 0;
  }
  const auto number = [&](std::size_t from, std::size_t digits,
                          unsigned base) -> std::optional<std::uint32_t> {
    if (s.size() < from + digits) {
      return std::nullopt;
    }
    std::uint32_t v = 0;
    for (std::size_t i = from; i < from + digits; ++i) {
      const int d = digit_value(s[i]);
      if (d < 0 || static_cast<unsigned>(d) >= base) {
        return std::nullopt;
      }
      v = v * base + static_cast<std::uint32_t>(d);
    }
    return v;
  };
  switch (s[0]) {
    case 'a':
      out.push_back('\a');
      return 1;
    case 'b':
      out.push_back('\b');
      return 1;
    case 'f':
      out.push_back('\f');
      return 1;
    case 'n':
      out.push_back('\n');
      return 1;
    case 'r':
      out.push_back('\r');
      return 1;
    case 't':
      out.push_back('\t');
      return 1;
    case 'v':
      out.push_back('\v');
      return 1;
    case 's':
      out.push_back(' ');
      return 1;
    case '\\':
    case '"':
    case '\'':
      out.push_back(s[0]);
      return 1;
    case 'x':
      if (const auto v = number(1, 2, 16); v.has_value() && *v != 0) {
        out.push_back(static_cast<char>(*v));
        return 3;
      }
      return 0;
    case 'u':
      if (const auto v = number(1, 4, 16); v.has_value() && *v != 0) {
        append_utf8(out, *v);
        return 5;
      }
      return 0;
    case 'U':
      if (const auto v = number(1, 8, 16); v.has_value() && *v != 0 && *v <= 0x10FFFFU) {
        append_utf8(out, *v);
        return 9;
      }
      return 0;
    default:
      if (const auto v = number(0, 3, 8); v.has_value() && *v != 0 && *v <= 255) {
        out.push_back(static_cast<char>(*v));
        return 3;
      }
      return 0;
  }
}

// --- systemd units ------------------------------------------------------------------------

using Environment = std::map<std::string, std::string>;
constexpr std::size_t kMaxVariables = 512;

bool is_variable_name(std::string_view s) noexcept {
  if (s.empty() || std::isdigit(static_cast<unsigned char>(s.front())) != 0) {
    return false;
  }
  return std::all_of(s.begin(), s.end(), [](char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
  });
}

void define(Environment& env, std::string_view name, std::string value) {
  if (is_variable_name(name) && value.size() <= kMaxArgumentBytes &&
      (env.size() < kMaxVariables || env.find(std::string(name)) != env.end())) {
    env[std::string(name)] = std::move(value);
  }
}

// systemd's extract_first_word() with EXTRACT_UNQUOTE and EXTRACT_CUNESCAPE
// (relaxed, as after its warning): quotes may start anywhere in a word and
// C escapes work inside and outside of them.
std::optional<std::string> systemd_word(std::string_view& rest) {
  rest = ltrim(rest);
  if (rest.empty()) {
    return std::nullopt;
  }
  std::string out;
  char quote = 0;
  std::size_t i = 0;
  while (i < rest.size()) {
    const char c = rest[i];
    if (c == '\\') {
      const std::size_t used = c_unescape(rest.substr(i + 1), out);
      if (used == 0) {
        out.push_back('\\');
      }
      i += used + 1;
      continue;
    }
    if (quote != 0) {
      if (c == quote) {
        quote = 0;
      } else {
        out.push_back(c);
      }
    } else if (c == '\'' || c == '"') {
      quote = c;
    } else if (is_space(c)) {
      break;
    } else {
      out.push_back(c);
    }
    ++i;
  }
  rest.remove_prefix(std::min(i, rest.size()));
  return out;
}

// "%%" is a literal percent sign. Other specifiers (%i, %h, ...) stay as
// written: they are ordinary characters for the shell analyzer.
std::string without_double_percent(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size(); ++i) {
    out.push_back(s[i]);
    if (s[i] == '%' && i + 1 < s.size() && s[i + 1] == '%') {
      ++i;
    }
  }
  return out;
}

// ${NAME} anywhere in an argument is replaced by the variable, "$$" by "$".
// A variable the package does not define stays as written, so that
// `sh -c 'curl ${URL} | sh'` is still analysed as that pipeline.
std::string substitute(std::string_view word, const Environment& env) {
  std::string out;
  for (std::size_t i = 0; i < word.size(); ++i) {
    if (out.size() > kMaxArgumentBytes) {
      break;
    }
    if (word[i] != '$' || i + 1 >= word.size()) {
      out.push_back(word[i]);
      continue;
    }
    if (word[i + 1] == '$') {
      out.push_back('$');
      ++i;
      continue;
    }
    if (word[i + 1] == '{') {
      const std::size_t close = word.find('}', i + 2);
      if (close != std::string_view::npos) {
        const auto it = env.find(std::string(word.substr(i + 2, close - i - 2)));
        if (it != env.end()) {
          out += it->second;
        } else {
          out += word.substr(i, close - i + 1);
        }
        i = close;
        continue;
      }
    }
    out.push_back('$');
  }
  return out;
}

// EnvironmentFile= syntax: NAME=value lines with optional quotes.
void read_environment_file(std::string_view content, Environment& env) {
  std::size_t i = 0;
  const auto skip_line = [&] {
    const std::size_t nl = content.find('\n', i);
    i = nl == std::string_view::npos ? content.size() : nl + 1;
  };
  while (i < content.size()) {
    while (i < content.size() && is_space(content[i])) {
      ++i;
    }
    if (i >= content.size()) {
      break;
    }
    const std::size_t eol = std::min(content.find('\n', i), content.size());
    const std::size_t eq = content.find('=', i);
    if (content[i] == '#' || content[i] == ';' || eq == std::string_view::npos || eq > eol) {
      skip_line();
      continue;
    }
    const std::string_view name = trim(content.substr(i, eq - i));
    std::string value;
    i = eq + 1;
    while (i < content.size() && is_blank(content[i])) {
      ++i;
    }
    std::size_t kept = 0;  // trailing blanks outside quotes do not count
    while (i < content.size() && content[i] != '\n') {
      const char c = content[i];
      if (c == '\\') {
        if (i + 1 < content.size()) {
          if (content[i + 1] != '\n') {
            value.push_back(content[i + 1]);
            kept = value.size();
          }
          ++i;
        }
        ++i;
        continue;
      }
      if (c == '\'' || c == '"') {
        for (++i; i < content.size() && content[i] != c; ++i) {
          if (c == '"' && content[i] == '\\' && i + 1 < content.size()) {
            const char n = content[i + 1];
            if (n == '\n') {
              ++i;
              continue;
            }
            if (std::string_view("\"\\$`").find(n) != std::string_view::npos) {
              ++i;
            }
          }
          value.push_back(content[i]);
        }
        ++i;
        kept = value.size();
        continue;
      }
      value.push_back(c);
      ++i;
      if (!is_space(c)) {
        kept = value.size();
      }
    }
    value.resize(kept);
    define(env, name, std::move(value));
  }
}

bool is_exec_key(std::string_view section, std::string_view key) noexcept {
  static constexpr std::array<std::string_view, 9> kService = {
      "ExecCondition",  "ExecStartPre", "ExecStart",    "ExecStartPost", "ExecReload",
      "ExecReloadPost", "ExecStop",     "ExecStopPost", "ExecStopPre"};
  static constexpr std::array<std::string_view, 4> kSocket = {"ExecStartPre", "ExecStartPost",
                                                              "ExecStopPre", "ExecStopPost"};
  if (section == "Service") {
    return std::find(kService.begin(), kService.end(), key) != kService.end();
  }
  return section == "Socket" && std::find(kSocket.begin(), kSocket.end(), key) != kSocket.end();
}

// One Exec*= value: commands separated by a lone ";" (config_parse_exec()).
void add_systemd_commands(std::string_view value, std::uint32_t line, const Environment& env,
                          Collector& out) {
  bool more = true;
  while (more) {
    more = false;
    const std::optional<std::string> first = systemd_word(value);
    if (!first.has_value()) {
      return;
    }
    if (*first == ";") {
      more = true;
      continue;
    }
    // Prefixes: '-' ignore failure, '@' the next word is argv[0], ':' no
    // variable substitution, '+' and '!' privileges, '|' run by the shell.
    bool replaces_argv0 = false;
    bool expands = true;
    bool by_shell = false;
    std::size_t p = 0;
    for (; p < first->size(); ++p) {
      const char c = (*first)[p];
      if (c == '@') {
        replaces_argv0 = true;
      } else if (c == ':') {
        expands = false;
      } else if (c == '|') {
        by_shell = true;
      } else if (c != '-' && c != '+' && c != '!') {
        break;
      }
    }
    std::string program = without_double_percent(std::string_view(*first).substr(p));
    if (program.empty() && by_shell) {
      program = "/bin/sh";  // a lone "|" is the user's shell
    }
    std::vector<std::string> argv;
    std::size_t argv_bytes = 0;
    const auto append = [&](std::string word) {
      argv_bytes += word.size() + 1;
      argv.push_back(std::move(word));
    };
    const auto push = [&](std::string word) {
      if (!expands) {
        append(std::move(word));
        return;
      }
      // "$NAME" as a separate word is split at blanks; "${NAME}" is not.
      if (word.size() > 1 && word[0] == '$' && word[1] != '{' && word[1] != '$') {
        if (const auto it = env.find(word.substr(1)); it != env.end()) {
          std::string_view rest = it->second;
          while (auto w = systemd_word(rest)) {
            append(std::move(*w));
          }
          return;
        }
      }
      append(substitute(word, env));
    };
    push(std::move(program));
    bool drop_next = replaces_argv0;
    for (;;) {
      if (argv_bytes > kMaxExtractedBytes) {
        out.mark_truncated();  // far beyond what execve() accepts
        return;
      }
      value = ltrim(value);
      if (value.empty()) {
        break;
      }
      if (value[0] == ';' && (value.size() == 1 || is_space(value[1]))) {
        value.remove_prefix(1);
        more = true;
        break;
      }
      if (value.starts_with("\\;") && (value.size() == 2 || is_space(value[2]))) {
        value.remove_prefix(2);
        argv.emplace_back(";");
        continue;
      }
      std::optional<std::string> word = systemd_word(value);
      if (!word.has_value()) {
        break;
      }
      if (drop_next) {
        drop_next = false;
        continue;
      }
      push(without_double_percent(*word));
    }
    if (!argv.empty() && !argv.front().empty()) {
      out.add_argv(argv, line);
    }
  }
}

struct Setting {
  std::string section;
  std::string key;
  std::string value;
  std::uint32_t line{1};
};

// [section] / key = value files.
std::vector<Setting> settings(const std::vector<LogicalLine>& lines) {
  std::vector<Setting> out;
  std::string section;
  for (const LogicalLine& l : lines) {
    const std::string_view text = trim(l.text);
    if (text.empty()) {
      continue;
    }
    if (text.front() == '[') {
      section = text.back() == ']' ? std::string(text.substr(1, text.size() - 2)) : std::string{};
      continue;
    }
    const std::size_t eq = text.find('=');
    if (eq == std::string_view::npos) {
      continue;
    }
    out.push_back(Setting{section, std::string(trim(text.substr(0, eq))),
                          std::string(trim(text.substr(eq + 1))), l.number});
  }
  return out;
}

void extract_systemd(std::string_view content, const EnvironmentReader& read, Collector& out) {
  const std::vector<Setting> all = settings(logical_lines(content, kSystemdLines));
  // The environment applies to every command of the section, whatever the
  // order; EnvironmentFile= overrides Environment=.
  std::map<std::string, Environment> environments;
  for (const Setting& s : all) {
    if (s.key != "Environment") {
      continue;
    }
    std::string_view rest = s.value;
    while (const auto word = systemd_word(rest)) {
      const std::size_t eq = word->find('=');
      if (eq != std::string::npos) {
        define(environments[s.section], std::string_view(*word).substr(0, eq),
               without_double_percent(std::string_view(*word).substr(eq + 1)));
      }
    }
  }
  if (read) {
    for (const Setting& s : all) {
      if (s.key != "EnvironmentFile") {
        continue;
      }
      std::string_view path = s.value;
      if (path.starts_with('-')) {
        path.remove_prefix(1);
      }
      if (!path.starts_with('/')) {
        continue;
      }
      if (const auto text = read(path); text.has_value()) {
        read_environment_file(*text, environments[s.section]);
      }
    }
  }
  for (const Setting& s : all) {
    if (is_exec_key(s.section, s.key)) {
      add_systemd_commands(s.value, s.line, environments[s.section], out);
    }
  }
}

// --- D-Bus, desktop entries, libalpm hooks --------------------------------------------------

// String escapes of desktop files (also used by D-Bus service files).
std::string desktop_unescape(std::string_view s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] != '\\' || i + 1 >= s.size()) {
      out.push_back(s[i]);
      continue;
    }
    switch (s[i + 1]) {
      case 's':
        out.push_back(' ');
        break;
      case 'n':
        out.push_back('\n');
        break;
      case 't':
        out.push_back('\t');
        break;
      case 'r':
        out.push_back('\r');
        break;
      case '\\':
        out.push_back('\\');
        break;
      default:
        out.push_back('\\');
        out.push_back(s[i + 1]);
        break;
    }
    ++i;
  }
  return out;
}

void extract_keyed_exec(std::string_view content, std::string_view section, bool desktop_strings,
                        Collector& out) {
  std::vector<LogicalLine> lines;
  for (const Line& l : physical_lines(content)) {
    const std::string_view text = trim(l.text);
    if (!text.empty() && text.front() != '#') {
      lines.push_back(LogicalLine{std::string(text), l.number});
    }
  }
  for (const Setting& s : settings(lines)) {
    if (s.section != section || s.key != "Exec") {
      continue;
    }
    std::vector<std::string> argv =
        shell_words(desktop_strings ? desktop_unescape(s.value) : s.value);
    for (std::string& a : argv) {
      a = without_double_percent(a);
    }
    out.add_argv(argv, s.line);
  }
}

// --- udev -----------------------------------------------------------------------------------

// udev splits RUN values at blanks; quotes group, backslashes are literal.
std::vector<std::string> udev_words(std::string_view s) {
  std::vector<std::string> out;
  std::string word;
  bool in_word = false;
  char quote = 0;
  for (const char c : s) {
    if (quote != 0) {
      if (c == quote) {
        quote = 0;
      } else {
        word.push_back(c);
      }
    } else if (c == '\'' || c == '"') {
      quote = c;
      in_word = true;
    } else if (is_space(c)) {
      if (in_word) {
        out.push_back(std::move(word));
        word.clear();
        in_word = false;
      }
    } else {
      word.push_back(c);
      in_word = true;
    }
  }
  if (in_word) {
    out.push_back(std::move(word));
  }
  return out;
}

void add_udev_command(std::string_view value, std::uint32_t line, Collector& out) {
  // "$$" and "%%" are literal; $env{X}, %k and the like stay as written.
  std::string text;
  for (std::size_t i = 0; i < value.size(); ++i) {
    text.push_back(value[i]);
    if ((value[i] == '$' || value[i] == '%') && i + 1 < value.size() && value[i + 1] == value[i]) {
      ++i;
    }
  }
  std::vector<std::string> argv = udev_words(text);
  if (argv.empty() || argv.front().empty() || argv.front().starts_with("socket:")) {
    return;
  }
  if (argv.front().find('/') == std::string::npos) {
    argv.front().insert(0, "/usr/lib/udev/");
  }
  out.add_argv(argv, line);
}

void extract_udev(std::string_view content, Collector& out) {
  for (const LogicalLine& l : logical_lines(content, kUdevLines)) {
    std::string_view s = l.text;
    for (;;) {
      while (!s.empty() && (is_space(s.front()) || s.front() == ',')) {
        s.remove_prefix(1);
      }
      std::size_t k = 0;
      while (k < s.size() && !is_space(s[k]) &&
             std::string_view("={+-!:").find(s[k]) == std::string_view::npos) {
        ++k;
      }
      if (k == 0 || k >= s.size()) {
        break;
      }
      const std::string_view key = s.substr(0, k);
      s.remove_prefix(k);
      std::string_view attribute;
      if (s.starts_with('{')) {
        const std::size_t close = s.find('}');
        if (close == std::string_view::npos) {
          break;
        }
        attribute = s.substr(1, close - 1);
        s.remove_prefix(close + 1);
      }
      s = ltrim(s);
      const std::string_view op = s.starts_with("==") || s.starts_with("!=") ||
                                          s.starts_with("+=") || s.starts_with("-=") ||
                                          s.starts_with(":=")
                                      ? s.substr(0, 2)
                                      : (s.starts_with('=') ? s.substr(0, 1) : std::string_view{});
      if (op.empty()) {
        break;
      }
      s.remove_prefix(op.size());
      s = ltrim(s);
      const bool escaped = s.starts_with("e\"");
      if (escaped) {
        s.remove_prefix(1);
      }
      if (!s.starts_with('"')) {
        break;
      }
      std::string value;
      std::size_t i = 1;
      while (i < s.size() && s[i] != '"') {
        if (s[i] == '\\' && i + 1 < s.size()) {
          if (escaped) {
            const std::size_t used = c_unescape(s.substr(i + 1), value);
            if (used != 0) {
              i += used + 1;
              continue;
            }
          } else if (s[i + 1] == '"') {
            value.push_back('"');
            i += 2;
            continue;
          }
        }
        value.push_back(s[i]);
        ++i;
      }
      s.remove_prefix(std::min(i + 1, s.size()));
      const bool command = (key == "RUN" && attribute != "builtin") || key == "PROGRAM" ||
                           (key == "IMPORT" && attribute == "program");
      if (command && op != "-=") {
        add_udev_command(value, l.number, out);
      }
    }
  }
}

// --- modprobe, dpkg, ifupdown, acpid ----------------------------------------------------------

// libkmod removes every backslash while it reads a line: before a newline it
// continues the line, before any other character it keeps that character.
void extract_modprobe(std::string_view content, Collector& out) {
  std::string line;
  std::uint32_t number = 1;
  std::uint32_t start = 1;
  const auto finish = [&] {
    std::string_view rest = line;
    if (!rest.starts_with('#')) {
      const std::string_view directive = take_field(rest);
      if (directive == "install" || directive == "remove") {
        take_field(rest);  // module name
        out.add(std::string(rest), start);
      }
    }
    line.clear();
    start = number;
  };
  for (std::size_t i = 0; i < content.size(); ++i) {
    char c = content[i];
    if (c == '\\' && i + 1 < content.size()) {
      c = content[++i];
      if (c == '\n') {
        ++number;
        continue;
      }
    } else if (c == '\n') {
      ++number;
      finish();
      continue;
    }
    line.push_back(c);
  }
  finish();
}

void extract_dpkg(std::string_view content, Collector& out) {
  for (const Line& l : physical_lines(content)) {
    std::string_view text = trim(l.text);
    if (text.empty() || text.front() == '#') {
      continue;
    }
    while (text.starts_with('-')) {
      text.remove_prefix(1);
    }
    const std::size_t end = text.find_first_of("= \t");
    const std::string_view name = text.substr(0, end);
    if (end == std::string_view::npos ||
        (name != "pre-invoke" && name != "post-invoke" && name != "status-logger")) {
      continue;
    }
    std::string_view value = trim(text.substr(end));
    if (value.starts_with('=')) {
      value = trim(value.substr(1));
    }
    if (value.size() >= 2 && (value.front() == '"' || value.front() == '\'') &&
        value.back() == value.front()) {
      value = value.substr(1, value.size() - 2);
    }
    out.add(std::string(value), l.number);
  }
}

void extract_interfaces(std::string_view content, Collector& out) {
  static constexpr std::array<std::string_view, 6> kHooks = {"up",   "post-up",  "pre-up",
                                                             "down", "pre-down", "post-down"};
  for (const LogicalLine& l : logical_lines(content, kIfupdownLines)) {
    std::string_view rest = l.text;
    const std::string_view option = take_field(rest);
    if (std::find(kHooks.begin(), kHooks.end(), option) != kHooks.end()) {
      out.add(std::string(rest), l.number);
    }
  }
}

// Kernel parameters that name a program the kernel starts as root. It splits
// them at blanks, without quoting: kernel.core_pattern = |/usr/lib/x/dump %p
void extract_sysctl(std::string_view content, Collector& out) {
  for (const Line& l : physical_lines(content)) {
    std::string_view text = trim(l.text);
    if (text.starts_with('-')) {
      text = trim(text.substr(1));  // "-key = value": errors do not matter
    }
    const std::size_t eq = text.find('=');
    if (text.starts_with('#') || text.starts_with(';') || eq == std::string_view::npos) {
      continue;
    }
    std::string key(trim(text.substr(0, eq)));
    std::replace(key.begin(), key.end(), '/', '.');
    std::string_view value = trim(text.substr(eq + 1));
    const bool pattern = key == "kernel.core_pattern";
    if ((!pattern && key != "kernel.modprobe" && key != "kernel.hotplug" &&
         key != "kernel.poweroff_cmd") ||
        (pattern && !value.starts_with('|'))) {
      continue;
    }
    if (pattern) {
      value.remove_prefix(1);
    }
    std::vector<std::string> argv;
    while (!(value = trim(value)).empty()) {
      const std::size_t end = std::min(value.find_first_of(" \t"), value.size());
      argv.emplace_back(value.substr(0, end));
      value.remove_prefix(end);
    }
    if (!argv.empty()) {
      out.add_argv(argv, l.number);
    }
  }
}

void extract_acpi(std::string_view content, Collector& out) {
  for (const Line& l : physical_lines(content)) {
    const std::string_view text = trim(l.text);
    const std::size_t eq = text.find('=');
    if (text.starts_with('#') || eq == std::string_view::npos ||
        trim(text.substr(0, eq)) != "action") {
      continue;
    }
    out.add(std::string(trim(text.substr(eq + 1))), l.number);
  }
}

// --- logrotate -------------------------------------------------------------------------------

void extract_logrotate(std::string_view content, Collector& out) {
  static constexpr std::array<std::string_view, 5> kBlocks = {
      "prerotate", "postrotate", "firstaction", "lastaction", "preremove"};
  std::optional<CommandText> block;
  for (const Line& l : physical_lines(content)) {
    std::string_view rest = l.text;
    const std::string_view word = take_field(rest);
    if (block.has_value()) {
      if (word == "endscript") {
        out.add(std::move(*block));
        block.reset();
        continue;
      }
      if (!block->lines.empty()) {
        block->text.push_back('\n');
      }
      block->text += l.text;
      block->lines.push_back(l.number);
      continue;
    }
    if (std::find(kBlocks.begin(), kBlocks.end(), word) != kBlocks.end()) {
      block.emplace();
    } else if (word == "compresscmd" || word == "uncompresscmd") {
      out.add_argv(shell_words(rest), l.number);
    }
  }
  if (block.has_value() && !block->lines.empty()) {
    out.add(std::move(*block));  // never terminated: logrotate refuses the file, read it anyway
  }
}

// --- cron ------------------------------------------------------------------------------------

// "NAME = value" lines (load_env()): the first word must be followed by '='.
std::optional<std::pair<std::string, std::string>> cron_variable(std::string_view line) {
  std::string name;
  std::size_t i = 0;
  if (!line.empty() && (line[0] == '"' || line[0] == '\'')) {
    const std::size_t close = line.find(line[0], 1);
    if (close == std::string_view::npos) {
      return std::nullopt;
    }
    name = std::string(line.substr(1, close - 1));
    i = close + 1;
  } else {
    while (i < line.size() && !is_blank(line[i]) && line[i] != '=') {
      name.push_back(line[i++]);
    }
  }
  while (i < line.size() && is_blank(line[i])) {
    ++i;
  }
  if (name.empty() || i >= line.size() || line[i] != '=') {
    return std::nullopt;
  }
  std::string_view value = trim(line.substr(i + 1));
  if (value.size() >= 2 && (value.front() == '"' || value.front() == '\'') &&
      value.back() == value.front()) {
    value = value.substr(1, value.size() - 2);
  }
  return std::pair{std::move(name), std::string(value)};
}

void add_cron_command(std::string_view raw, const std::string& shell, std::uint32_t line,
                      Collector& out) {
  // An unescaped '%' ends the command; the rest, with '%' as line break, is
  // its standard input. "\%" is a literal percent sign.
  std::string command;
  std::optional<std::string> input;
  for (std::size_t i = 0; i < raw.size(); ++i) {
    std::string& target = input.has_value() ? *input : command;
    if (raw[i] == '\\' && i + 1 < raw.size() && raw[i + 1] == '%') {
      target.push_back('%');
      ++i;
    } else if (raw[i] == '%') {
      if (input.has_value()) {
        input->push_back('\n');
      } else {
        input.emplace();
      }
    } else {
      target.push_back(raw[i]);
    }
  }
  if (!shell.empty() && !shell::is_shell(basename_of(shell))) {
    out.add_argv({shell, "-c", command}, line);  // SHELL=/usr/bin/python3
    return;
  }
  if (input.has_value() && !input->empty()) {
    static constexpr std::string_view kDelimiter = "PACKGUARD_CRON_INPUT";
    if (input->find(kDelimiter) == std::string::npos) {
      command += " <<'" + std::string(kDelimiter) + "'\n" + *input + "\n" + std::string(kDelimiter);
    } else {
      out.add(std::move(*input), line);
    }
  }
  out.add(std::move(command), line);
}

// `fields` of a job line precede the command: minute, hour, day, month,
// weekday and user (a "@daily" nickname replaces the first five); period,
// delay and identifier in an anacrontab.
void extract_cron(std::string_view content, bool anacron, Collector& out) {
  std::string shell;
  for (const Line& l : physical_lines(content)) {
    std::string_view rest = ltrim(l.text);
    if (rest.empty() || rest.front() == '#') {
      continue;
    }
    if (const auto variable = cron_variable(rest); variable.has_value()) {
      if (variable->first == "SHELL") {
        shell = variable->second;
      }
      continue;
    }
    const std::size_t fields = anacron ? 3 : (rest.front() == '@' ? 2 : 6);
    for (std::size_t i = 0; i < fields; ++i) {
      take_field(rest);
    }
    if (rest.empty()) {
      continue;
    }
    if (anacron) {
      out.add(std::string(rest), l.number);
    } else {
      add_cron_command(rest, shell, l.number, out);
    }
  }
}

// --- APT ---------------------------------------------------------------------------------------

std::string percent_decoded(std::string_view s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size()) {
      const int hi = digit_value(s[i + 1]);
      const int lo = digit_value(s[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>(hi * 16 + lo));
        i += 2;
        continue;
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

// APT configuration: "Scope::Name "value";" with nested "Scope { ... };" and
// lists of strings. Adjacent strings of one statement are one value.
class AptReader {
 public:
  AptReader(std::string_view content, Collector& out) : s_(content), out_(out) {}

  void run() {
    std::size_t i = 0;
    while (i < s_.size()) {
      const char c = s_[i];
      if (c == '\n') {
        ++line_;
        blank_ = true;
        ++i;
      } else if (is_space(c)) {
        blank_ = true;
        ++i;
      } else if (s_.substr(i, 2) == "//" || (c == '#' && !directive(s_.substr(i)))) {
        i = std::min(s_.find('\n', i), s_.size());
      } else if (s_.substr(i, 2) == "/*") {
        const std::size_t close = std::min(s_.find("*/", i + 2), s_.size());
        line_ += static_cast<std::uint32_t>(
            std::count(s_.begin() + static_cast<std::ptrdiff_t>(i),
                       s_.begin() + static_cast<std::ptrdiff_t>(close), '\n'));
        i = std::min(close + 2, s_.size());
        blank_ = true;
      } else if (c == '"') {
        i = string(i);
      } else if (c == '{') {
        scopes_.push_back(words_.empty() ? std::string{} : lower(words_.front()));
        clear();
        ++i;
      } else if (c == '}') {
        statement();
        if (!scopes_.empty()) {
          scopes_.pop_back();
        }
        ++i;
      } else if (c == ';') {
        statement();
        ++i;
      } else {
        if (blank_ || words_.empty()) {
          words_.emplace_back();
        }
        words_.back().push_back(c);
        blank_ = false;
        ++i;
      }
    }
    statement();
  }

 private:
  static bool directive(std::string_view s) {
    return s.starts_with("#clear") || s.starts_with("#include") || s.starts_with("#x-apt-");
  }

  std::size_t string(std::size_t open) {
    const std::size_t close = std::min(s_.find('"', open + 1), s_.size());
    if (!value_.has_value()) {
      value_.emplace();
      value_line_ = line_;
    } else if (blank_) {
      value_->push_back(' ');
    }
    for (std::size_t i = open + 1; i < close; ++i) {
      if (s_[i] == '\n') {
        ++line_;
        value_->push_back(' ');
      } else {
        value_->push_back(s_[i]);
      }
    }
    blank_ = false;
    return std::min(close + 1, s_.size());
  }

  void statement() {
    if (!value_.has_value() && words_.size() >= 2) {
      value_ = percent_decoded(words_[1]);  // an unquoted value
      value_line_ = line_;
    }
    if (value_.has_value()) {
      std::string key;
      for (const std::string& scope : scopes_) {
        key += scope + "::";
      }
      if (!words_.empty()) {
        key += lower(words_.front());
      }
      static constexpr std::array<std::string_view, 5> kCommands = {
          "pre-invoke", "post-invoke", "pre-install-pkgs", "proxy-auto-detect", "proxyautodetect"};
      if (std::any_of(kCommands.begin(), kCommands.end(),
                      [&](std::string_view k) { return key.find(k) != std::string::npos; })) {
        out_.add(std::move(*value_), value_line_);
      }
    }
    clear();
  }

  void clear() {
    words_.clear();
    value_.reset();
    blank_ = true;
  }

  std::string_view s_;
  Collector& out_;
  std::vector<std::string> scopes_;
  std::vector<std::string> words_;  // unquoted words of the current statement
  std::optional<std::string> value_;
  std::uint32_t value_line_{1};
  std::uint32_t line_{1};
  bool blank_{true};
};

}  // namespace

// --- Public interface ----------------------------------------------------------------------------

std::span<const PathRule> path_rules() noexcept {
  return kPathRules;
}

std::string usr_merged(std::string_view install_path) {
  while (install_path.starts_with('/')) {
    install_path.remove_prefix(1);
  }
  static constexpr std::array<std::string_view, 6> kMerged = {"bin/",   "sbin/",  "lib/",
                                                              "lib32/", "lib64/", "libx32/"};
  for (const std::string_view d : kMerged) {
    if (install_path.starts_with(d)) {
      return "usr/" + std::string(install_path);
    }
  }
  return std::string(install_path);
}

std::optional<FileClass> classify(std::string_view install_path) {
  const std::string path = usr_merged(install_path);
  if (basename_of(path).starts_with('.') && !path.starts_with("etc/skel/")) {
    return std::nullopt;
  }
  for (const PathRule& rule : kPathRules) {
    if (matches(rule, path)) {
      return FileClass{rule.format, rule.label};
    }
  }
  return std::nullopt;
}

bool is_command_list(Format format) noexcept {
  switch (format) {
    case Format::Executable:
    case Format::Sourced:
    case Format::Mixed:
    case Format::OtherShell:
      return false;
    default:
      return true;
  }
}

Extraction extract_commands(Format format, std::string_view content,
                            const EnvironmentReader& environment) {
  Collector out;
  switch (format) {
    case Format::SystemdUnit:
      extract_systemd(content, environment, out);
      break;
    case Format::DbusService:
      extract_keyed_exec(content, "D-BUS Service", true, out);
      break;
    case Format::DesktopEntry:
      extract_keyed_exec(content, "Desktop Entry", true, out);
      break;
    case Format::AlpmHook:
      extract_keyed_exec(content, "Action", false, out);
      break;
    case Format::UdevRules:
      extract_udev(content, out);
      break;
    case Format::ModprobeConfig:
      extract_modprobe(content, out);
      break;
    case Format::Logrotate:
      extract_logrotate(content, out);
      break;
    case Format::Crontab:
      extract_cron(content, false, out);
      break;
    case Format::Anacrontab:
      extract_cron(content, true, out);
      break;
    case Format::AptConfig:
      AptReader(content, out).run();
      break;
    case Format::DpkgConfig:
      extract_dpkg(content, out);
      break;
    case Format::NetworkInterfaces:
      extract_interfaces(content, out);
      break;
    case Format::AcpiEvent:
      extract_acpi(content, out);
      break;
    case Format::SysctlConfig:
      extract_sysctl(content, out);
      break;
    case Format::Executable:
    case Format::Sourced:
    case Format::Mixed:
    case Format::OtherShell:
      break;
  }
  return out.take();
}

}  // namespace packguard::analyzers::autorun
