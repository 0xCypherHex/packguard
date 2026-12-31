// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Where the data of a shell script goes (1.0.4).
//
// shell_model.hpp says which commands a script runs. This module answers the
// next question: does something the script downloads or decodes end up being
// executed? "curl ... | sh" is only the simplest way. follow_data() follows
// the data through
//
//   pipes                { curl ...; } | tee log | sh; pipes inside pipes
//   substitutions        eval "$(curl ...)"; sh <(curl ...); curl ... > >(sh)
//   variables            x=$(curl ...); eval "$x"; read, printf -v, for loops
//   here-documents       sh <<< "$x"; sh <<E ... $(curl ...) ... E
//   files                curl -o "$t" ...; mv "$t" /tmp/x; sh /tmp/x; archives
//   file descriptors     exec 3< <(curl ...); sh <&3
//   functions            get() { curl "$1"; }; get URL | sh; their arguments
//   nested code          su -c 'curl ...' | sh; curl ... | sudo sh -c 'cat | sh'
//
// to the commands that execute it. The result is an over-approximation: the
// order of commands is ignored, a variable has one content for the whole
// script, and a program that is not known to print something else is taken to
// pass its input on. What counts as execution is strict instead: data that is
// only an argument ("apt-get install $version") is not executed.
//
// The work is bounded (FlowOptions::max_steps). When the bound is reached,
// DataFlows::complete is false and the caller must assume the worst.
//
// build_complete_model() uses the same engine for text that is in the script
// itself: a file that is written with "cat > x <<EOF" and run with "sh x" is
// code like the argument of "sh -c". stored_texts(), follow_shipped() and
// stored_data() tell what a script leaves for others to run: such text, files
// of the package that it copies or links, and data that nobody has reviewed.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/analyzers/shell_model.hpp>

namespace packguard::analyzers::shell {

// --- What one command does --------------------------------------------------------------

enum class NetKind : std::uint8_t {
  None,
  Fetch,   // curl, wget, scp, git clone, ...
  Socket,  // nc, socat, telnet, openssl s_client
  Dns,     // dig, host, ... with a computed name
  DevTcp,  // Bash's /dev/tcp and /dev/udp
};

[[nodiscard]] bool mentions_dev_tcp(std::string_view text) noexcept;
[[nodiscard]] NetKind classify_network(const Command& command);
// Network access other than DNS, or an unknown program that is given a URL:
// $FETCH -o x http://...
[[nodiscard]] bool brings_data(const Command& command);

// Whether the command prints text of the script it is in, which may be a
// comment or come after "exit": sed -n 's/^#x //p' "$0".
[[nodiscard]] bool prints_own_script(const Command& command);

// Index of the first argument that is not an option: the script of a shell or
// an interpreter.
[[nodiscard]] std::optional<std::size_t> first_operand_index(const Command& command);

// The argument with the program of an interpreter: python -c, perl -e, ruby
// -e, node -e, php -r, ... Null when there is none.
[[nodiscard]] const Word* interpreter_code(const Command& command);
// An interpreter that is not a shell, without a program or script argument.
[[nodiscard]] bool interpreter_reads_stdin(const Command& command);

// Whether the command executes its standard input: true for a shell or
// "source", false for another interpreter, nullopt when it does not.
[[nodiscard]] std::optional<bool> executes_input(const Command& command);

// Whether argument `index` (nullopt: the command name) is executed, as code
// or as the name of a script.
[[nodiscard]] bool executes_word(const Command& command, std::optional<std::size_t> index);

// --- Data flow ----------------------------------------------------------------------------

// Something that brings data in: a command, or the /dev/tcp redirection of a
// compound command (ScriptModel::blocks). With `text`, the data is text of the
// script: what the command prints (echo), or the here-document that the
// command or compound command reads.
enum class ScriptText : std::uint8_t { None, Printed, Input };

struct DataSource {
  std::uint32_t command{kNone};
  std::uint32_t block{kNone};
  ScriptText text{ScriptText::None};
  // Sources with the same number are followed as one: the lines of a file that
  // is written with one echo per line.
  std::uint32_t group{kNone};
};

enum class Use : std::uint8_t {
  Runs,             // a command executes the data
  MakesExecutable,  // a command makes a program of the file with the data
  SystemRuns,       // the data is stored where the system runs it
};

struct Execution {
  Use use{Use::Runs};
  std::uint32_t command{kNone};  // the command that does it; kNone: SystemRuns, LD_PRELOAD
  bool shell{true};              // as shell code or as a program; false: by an interpreter
  std::string file;              // the file that held the data, "" when there was none
};

struct FlowOptions {
  // Paths whose files the system runs by itself. Without it, only Use::Runs
  // is reported.
  std::function<bool(std::string_view path)> system_runs;
  // "-o FILE" is an output only of programs that are known to have one.
  bool known_outputs_only{false};
  std::size_t max_steps{std::size_t{32} * 1024U * 1024U};
};

struct DataFlows {
  // For every source, the first command that executes its data.
  std::vector<std::optional<Execution>> executed;
  bool complete{true};
};

[[nodiscard]] DataFlows follow_data(const ScriptModel& model,
                                    const std::vector<DataSource>& sources,
                                    const FlowOptions& options = {});

// The files into which the script writes text of its own: cat > /etc/cron.d/x
// <<EOF.
struct StoredTexts {
  // Those that are wanted, by path: the text, and the first command that
  // writes it.
  std::vector<WrittenCode> files;
  struct Other {
    std::string path;
    bool program{false};  // text that starts with "#!" goes there
  };
  std::vector<Other> others;
};
enum class Interest : std::uint8_t { None, Programs, All };  // Programs: Other::program
[[nodiscard]] StoredTexts stored_texts(const ScriptModel& model,
                                       const std::function<Interest(std::string_view path)>& wanted,
                                       const ModelLimits& limits = {});

// The text that each group of commands with the same output prints, for those
// with a part for which `interesting` is true: echo 'a' > "$f"; echo 'b' >> "$f".
[[nodiscard]] std::vector<WrittenCode> printed_texts(
    const ScriptModel& model, const std::function<bool(std::string_view text)>& interesting,
    const ModelLimits& limits = {});

// What the script does with a file of the package.
struct ShippedUse {
  std::string name;                   // as the script names it: a file, a directory or a pattern
  std::optional<Execution> executed;  // the first command that runs it, or a copy of it
  std::vector<std::string> copies;    // where the script copies or links it
};
struct ShippedUses {
  std::vector<ShippedUse> files;
  bool complete{true};
};
// `ships` says whether the package has a path, which can also be a directory
// or a pattern.
[[nodiscard]] ShippedUses follow_shipped(const ScriptModel& model,
                                         const std::function<bool(std::string_view path)>& ships);

// Data that is in no file of the package, and where the script puts it: base64
// -d /usr/share/x/data > /usr/lib/x/run.
enum class Content : std::uint8_t {
  Downloaded,
  Decoded,
  Unpacked,  // from an archive or a compressed file of the package
};
struct StoredData {
  std::uint32_t command{kNone};
  Content content{Content::Downloaded};
  std::string place;  // a directory has a '/' at the end
};
// Only places for which `place` is true.
[[nodiscard]] std::vector<StoredData> stored_data(
    const ScriptModel& model, const std::function<bool(std::string_view path)>& ships,
    const std::function<bool(std::string_view path)>& place);

// How OpaqueCode::reason ends for code that the script writes and another
// program may change. The text as the script has it is analysed.
inline constexpr std::string_view kChangedText = " may change the text before it runs";

// build_model() with the code that the script writes to files and runs
// (WrittenCode), at any depth. Text for another interpreter than a shell is in
// ScriptModel::programs. What cannot be followed is in ScriptModel::opaque.
[[nodiscard]] Result<ScriptModel> build_complete_model(const bash::ParsedScript& script,
                                                       ScriptKind kind, bash::BashParser& parser,
                                                       const ModelLimits& limits = {},
                                                       Alternative alternative = {});

}  // namespace packguard::analyzers::shell
