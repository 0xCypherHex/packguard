// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Files the system runs by itself after the installation (1.0.4).
//
// A package does not need a maintainer script to run code as root: a systemd
// unit, a D-Bus service file, a udev or modprobe rule, a cron or logrotate
// job, an init script, a boot, kernel, network or login hook does it for the
// package, later and unattended. This module, part of the filesystem analyzer
// in Worker B, reads those files:
//
//   1. path_rules() lists the locations and how each file is interpreted;
//   2. extract_commands() turns a configuration file into the shell text of
//      the commands it makes the system run, with the quoting, escapes and
//      substitutions of the program that reads it (systemd does not use a
//      shell: "ExecStart=/usr/bin/curl x | sh" passes "|" and "sh" to curl);
//   3. scan() analyses that text and every script among those files with the
//      Phase 3 shell analyzer (Perl scripts with the Phase 4B one), follows
//      the scripts of the same package they run, source or name, at any
//      depth, and reports the results that are reliable outside install
//      scripts. The scripts that install scripts run are read as well: what
//      they do happens during the installation;
//   4. what the scripts of the package write, copy or link (shell_flow.hpp)
//      counts as a file of the package as well: in one of the locations, and
//      wherever another file of the package uses its name. Moving a unit from
//      the package to the postinst, or the code of a service to a data file
//      that the postinst copies, must not hide it.
//
// What scan() reports (as FS-PATH-001, by fs_analyzer.cpp):
//
//   critical  downloaded or decoded data is executed, or put where it runs,
//             or a shell is attached to a network connection (AST-NET-001 /
//             AST-OBF-001);
//   high      a change that install scripts are reported for as critical
//             (system_change_rules(): sudo rules, accounts, SSH keys, PAM,
//             ld.so.preload, setuid programs, ...); a shell that executes the
//             output of a program other than cat, find, sed and the like;
//             inline interpreter code with network or process primitives in
//             a configuration file; an archive or a compressed file that a
//             script unpacks where it runs; a file that downloads and runs
//             code, when an install script copies files to such a place in a
//             way that is not followed; content the analyzers refuse because
//             of its size, its nesting or a NUL byte (no distribution package
//             ships any);
//   medium    a shell script that cannot be parsed and mentions a download, a
//             decoder or a pipe into a shell; a session script that edits the
//             startup files of its own user;
//   unread    files in other languages (Python, Ruby, csh, ...) or with
//             syntax that is not supported: listed, not judged.
//
// Everything else the shell analyzer knows is expected in a daemon's helper
// scripts (curl, eval of computed text, systemctl) and is not reported here.
//
// Bounds: at most ScanOptions::max_files files and max_bytes bytes per
// package, every file once per language. More than that is itself reported.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/analyzers/ast_analyzer.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/core/result.hpp>
#include <packguard/ingestion/manifest.hpp>

namespace packguard::analyzers::autorun {

// --- Locations ------------------------------------------------------------------------

enum class Format : std::uint8_t {
  // Configuration files that name commands.
  SystemdUnit,        // Exec*= of [Service] and [Socket]
  DbusService,        // Exec= of [D-BUS Service]
  DesktopEntry,       // Exec= of [Desktop Entry]
  UdevRules,          // RUN, PROGRAM, IMPORT{program}
  ModprobeConfig,     // install / remove directives (run through a shell)
  Logrotate,          // prerotate ... endscript blocks, compresscmd
  Crontab,            // system crontab: schedule, user, command
  Anacrontab,         // period, delay, identifier, command
  AlpmHook,           // Exec = of [Action]
  AptConfig,          // *-Invoke, Pre-Install-Pkgs, Proxy-Auto-Detect
  DpkgConfig,         // pre-invoke, post-invoke, status-logger
  NetworkInterfaces,  // up, post-up, pre-down, ... of ifupdown
  AcpiEvent,          // action=
  SysctlConfig,       // kernel.core_pattern=|program and the like
  // Whole files of code.
  Executable,  // executed: the interpreter comes from the "#!" line
  Sourced,     // read by a shell: a "#!" line is only a comment
  Mixed,       // executed or sourced, depending on the caller
  OtherShell,  // read by csh or fish, which no analyzer supports
};

// Where a rule looks below its path.
enum class Depth : std::uint8_t {
  File,    // the path itself
  Direct,  // files directly in the directory
  Tree,    // files at any depth
};

struct PathRule {
  Depth depth;
  std::string_view path;     // install path without a leading '/', usr-merged
  std::string_view endings;  // blank-separated; empty: any name
  Format format;
  std::string_view label;  // "systemd unit", "udev rule", ... (used in evidence)
};

// Every location. The diff engine treats each of them as a persistence
// mechanism.
[[nodiscard]] std::span<const PathRule> path_rules() noexcept;

struct FileClass {
  Format format{Format::Executable};
  std::string_view label;

  friend bool operator==(const FileClass&, const FileClass&) = default;
};

// Classifies an install path ("usr/lib/systemd/system/x.service", also with a
// leading '/' or in the pre-usrmerge spelling "lib/systemd/..."). Hidden
// names are placeholders nothing runs, except under /etc/skel.
[[nodiscard]] std::optional<FileClass> classify(std::string_view install_path);

// True for the configuration formats extract_commands() understands.
[[nodiscard]] bool is_command_list(Format format) noexcept;

// "bin/x" -> "usr/bin/x", "/lib/x" -> "usr/lib/x"; other paths only lose
// their leading '/'. Both spellings are one file on every supported system.
[[nodiscard]] std::string usr_merged(std::string_view install_path);

// --- Commands of configuration files ----------------------------------------------------

// Shell text equivalent to one command or script block of a configuration
// file. Commands that are not run through a shell are written with every
// argument in single quotes.
struct CommandText {
  std::string text;
  std::vector<std::uint32_t> lines;  // 1-based source line of each line of `text`

  friend bool operator==(const CommandText&, const CommandText&) = default;
};

struct Extraction {
  std::vector<CommandText> commands;
  // More text than kMaxExtractedBytes: the rest was dropped.
  bool truncated{false};
};

inline constexpr std::size_t kMaxExtractedBytes = std::size_t{4} * 1024U * 1024U;
// The kernel refuses single arguments above MAX_ARG_STRLEN (E2BIG), so a
// longer one cannot run; substitutions stop there.
inline constexpr std::size_t kMaxArgumentBytes = std::size_t{128} * 1024U;

// Content of a file named by EnvironmentFile= (absolute path) when the
// package ships it, else nullopt.
using EnvironmentReader = std::function<std::optional<std::string>(std::string_view path)>;

// The commands of a configuration file; empty for Executable, Sourced, Mixed
// and OtherShell. Never fails: lines the real reader would refuse are skipped or
// read leniently.
[[nodiscard]] Extraction extract_commands(Format format, std::string_view content,
                                          const EnvironmentReader& environment = {});

// --- Scan ---------------------------------------------------------------------------------

// Declarative rules whose matches in these files are reported: the changes the
// default pack reports for install scripts as critical, plus setuid programs.
// Of 2 758 Ubuntu 24.04 packages that ship such files, four match one of them.
[[nodiscard]] std::span<const std::string_view> system_change_rules() noexcept;

enum class IssueKind : std::uint8_t {
  CodeExecution,  // critical / high
  SystemChange,   // high / medium
  InlineCode,     // high
  HiddenCode,     // critical / high: decoded or unpacked where it runs
  TooMuch,        // high: refused because of a limit
  Unparsable,     // medium: unsupported syntax that mentions a download
};

// Separates the evidence of a finding from its origin: "... [run by systemd
// unit /usr/lib/systemd/system/x.service]". The diff engine compares findings
// without the origin, so fs_analyzer.cpp keeps the mark out of payload text.
inline constexpr std::string_view kOriginMark = " [run by ";

struct Issue {
  // The regular member that holds the code: a payload file, or the install
  // script that writes the file.
  std::uint32_t entry{0};
  IssueKind kind{IssueKind::CodeExecution};
  Severity severity{Severity::High};
  Confidence confidence{Confidence::High};
  std::string evidence;  // without the origin
  std::string origin;    // "systemd unit /usr/lib/... via /usr/lib/x/run", "" for the file itself
  std::optional<SourceLocation> location;
};

// A file the system runs whose content no analyzer supports.
struct UnreadFile {
  std::uint32_t entry{0};
  std::string reason;  // "python3 script", "shell syntax not supported", ...
  std::string origin;
};

struct ScanResult {
  std::vector<Issue> issues;       // in discovery order, without duplicates
  std::vector<UnreadFile> unread;  // one per file, by path
  std::size_t files{0};            // files whose content was read
  std::size_t bytes{0};
};

struct ScanOptions {
  // May be null: only the built-in detectors run (the declarative rules of
  // system_change_rules() need a compiled pack that contains them).
  const CompiledRulePack* rules{nullptr};
  std::optional<std::string> package_name;
  bash::ParseLimits parse_limits;
  shell::ModelLimits model_limits;
  perl::Limits perl_limits;
  std::size_t max_files{2048};
  std::size_t max_bytes{std::size_t{16} * 1024U * 1024U};
};

// Largest file the scan reads; larger ones are reported (IssueKind::TooMuch).
inline constexpr std::size_t kMaxAutorunFileBytes = std::size_t{4} * 1024U * 1024U;

// Verified content of a regular member of at most kMaxAutorunFileBytes;
// nullopt when it is not stored or larger. An error aborts the scan.
using ContentReader = std::function<Result<std::optional<std::string>>(std::uint32_t entry)>;

// Reads the installed payload of a binary package. Fails only when `read`
// fails (the workspace does not match the manifest).
[[nodiscard]] Result<ScanResult> scan(const ingestion::PackageManifest& manifest,
                                      const ContentReader& read, const ScanOptions& options);

}  // namespace packguard::analyzers::autorun
