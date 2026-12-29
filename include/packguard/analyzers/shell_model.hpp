// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Normalised, statically deobfuscated model of a shell script, built from a
// verified tree-sitter parse (bash_ast.hpp). Detectors and declarative rules
// match this model, never raw text, so the usual static evasions collapse to
// the command bash would really run:
//
//   quote splitting       b""a""s""h, 'c''u''r''l'          -> bash, curl
//   ANSI-C quoting        $'\x63\x75\x72\x6c'               -> curl
//   escaped letters       \c\u\r\l                          -> curl
//   variable assembly     a=cu; b=rl; $a$b                  -> curl
//   parameter operations  ${a:0:2} ${a/x/y} ${a^^} ${a:-d}  -> evaluated
//   static substitutions  $(echo cu)rl, $(printf '\x63')    -> evaluated
//   static decoders       echo Y3VybA== | base64 -d          -> curl
//   wrappers              sudo/nohup/env/timeout/busybox ... -> the wrapped command
//   nested code           eval '...', sh -c '...', su -c '...', sh <<EOF,
//                         static or decoded text piped into a shell
//                         -> parsed and modelled as well (bounded depth)
//
// Variables are resolved flow-insensitively in textual order within their
// scope (a function body starts from the global values known at its
// definition). Anything that cannot be resolved statically is kept as a
// visible placeholder - ${NAME}, $(...), <(...), $((...)) - and the word is
// marked non-static, so rules can tell "certainly curl" from "unknown".
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/analyzers/bash_ast.hpp>
#include <packguard/core/result.hpp>
#include <packguard/rules/rule_pack.hpp>

namespace packguard::analyzers::shell {

enum class ScriptKind : std::uint8_t {
  DebianMaintainer,  // control/{preinst,postinst,prerm,postrm,config}
  ArchInstall,       // .INSTALL, *.install (sourced by pacman's bash)
  ArchPkgbuild,      // PKGBUILD (sourced by makepkg's bash)
};

[[nodiscard]] std::string_view to_string(ScriptKind kind) noexcept;
[[nodiscard]] rules::ScriptScope scope_of(ScriptKind kind) noexcept;

using Context = rules::ScriptContext;

inline constexpr std::uint32_t kNone = 0xFFFFFFFFU;

struct Word {
  std::string text;              // normalised value (placeholders for unknown parts)
  bool is_static{true};          // fully resolved
  bool has_substitution{false};  // contains $(...), `...` or <(...) (resolved or not)
  bool obfuscated{false};        // value differs from the plain spelling (quote splitting, ...)
  bool decoded{false};           // a static decoder produced part of the value
  std::uint32_t offset{0};       // byte range in the script the word came from
  std::uint32_t end{0};
  std::vector<std::uint32_t> substitutions;  // ScriptModel::substitutions inside this word
};

// A $(...), `...`, <(...) or >(...) and the commands that run inside it.
struct Substitution {
  bool process{false};                             // <(...) / >(...)
  std::vector<std::uint32_t> commands;             // every command inside, at any depth
  std::vector<std::vector<std::uint32_t>> stages;  // shape when it is one pipeline/command
  std::optional<std::string> value;                // statically evaluated output ($(...) only)
  std::uint32_t offset{0};
};

enum class RedirectKind : std::uint8_t {
  Write,       // > >| &>
  Append,      // >> &>>
  ReadWrite,   // <>
  Read,        // <
  Duplicate,   // >&N <&N
  Heredoc,     // << <<-
  Herestring,  // <<<
};

struct Redirect {
  RedirectKind kind{RedirectKind::Write};
  std::optional<int> fd;
  Word target;  // file, descriptor, or (here-doc / here-string) the delimiter / string
  std::uint32_t offset{0};
};

struct Command {
  Word name;         // effective command after wrappers
  std::string base;  // basename of name.text
  std::vector<Word> args;
  std::vector<std::string> wrappers;  // removed wrappers, outermost first
  std::vector<Redirect> redirects;
  std::optional<std::string> stdin_text;  // statically known here-document / here-string input
  bool stdin_dynamic{false};              // here-document / here-string with unknown content
  Context context{Context::TopLevel};
  std::string function;  // outermost enclosing function, "" at top level
  std::uint32_t pipeline{kNone};
  std::uint32_t stage{0};
  bool in_substitution{false};              // runs inside $(...), `...` or <(...)
  std::uint32_t substitution_owner{kNone};  // command whose word contains that substitution
  std::uint32_t offset{0};
  std::uint32_t end{0};
  std::uint32_t origin{kNone};  // nested script this command came from (ScriptModel::origins)
};

struct Pipeline {
  // Commands of each stage (a stage may be a compound command).
  std::vector<std::vector<std::uint32_t>> stages;
  std::uint32_t offset{0};
};

struct Literal {
  std::string text;
  std::uint32_t offset{0};
  Context context{Context::TopLevel};
  std::string variable;  // assignment target when the literal is (part of) its value
  std::uint32_t origin{kNone};
};

struct Assignment {
  std::string name;
  Word value;  // arrays: the element values joined by single spaces
  bool array{false};
  Context context{Context::TopLevel};
  std::uint32_t offset{0};
  std::uint32_t origin{kNone};
  // Phase 4A (supply-chain metadata): one word per array element, after
  // brace expansion of unquoted braces ("x.tar.gz{,.sig}" is two elements);
  // `append` for NAME+=(...) / NAME+=value; the outermost enclosing
  // function ("" at top level, "package_foo" in a split PKGBUILD).
  std::vector<Word> elements;
  bool append{false};
  std::string function;
};

struct FileOp {
  rules::FileOperation kind{rules::FileOperation::Write};
  std::string path;  // lexically normalised target
  std::string raw;   // target as written (normalised word text)
  bool is_static{true};
  bool staged{false};                  // below $pkgdir / $srcdir / $startdir (PKGBUILD staging)
  std::optional<std::string> content;  // statically known content written / link target / mode
  std::optional<std::string> source;   // cp/mv/install: the single source file (normalised)
  std::string via;                     // ">", ">>", "tee", "cp", "ln", "sed -i", ...
  std::uint32_t command{kNone};
  std::uint32_t offset{0};
  Context context{Context::TopLevel};
  std::uint32_t origin{kNone};
};

// Provenance of commands that came from nested code.
struct Origin {
  std::string how;          // "eval", "sh -c", "decoded stdin of sh", ...
  std::uint32_t offset{0};  // where the outermost script hands the code over
  std::uint32_t depth{1};
  bool decoded{false};
  std::uint32_t command{kNone};  // command (of the enclosing script) that runs the code
};

// Origin::how of a PKGBUILD split-package template:
//   eval "package_${name}() { _package ${name}; }"
// The text is parsed with every unresolved ${VAR} replaced by the name VAR
// and $(...) removed, and analysed like any nested code.
inline constexpr std::string_view kTemplateEval = "eval (split-package function template)";

// Origin::how of an eval inside a `for` loop over literal words (1.0.3):
//   for f in modules.dep modules.\*.bin; do eval rm -f /lib/modules/$version/$f; done
// The loop variable holds one of the words when eval runs, so the eval
// executes one of a few static texts; each is parsed and analysed like any
// nested code. kLoopEvalRevoked marks such code when the complete model
// contradicts the binding (a trap, a nameref or attribute, IFS assigned, or
// a script function called in the body before the eval): its commands stay
// in the model, but the eval is reported as computed text again.
inline constexpr std::string_view kLoopEval = "eval (static loop values)";
inline constexpr std::string_view kLoopEvalRevoked = "eval (loop values not provable)";

// Static code that could not be parsed when it was nested (fed to eval,
// sh -c, a shell's stdin, ...). Executing opaque code is itself reported.
struct OpaqueCode {
  std::string how;
  std::uint32_t offset{0};
  std::string reason;
  bool decoded{false};
  std::uint32_t command{kNone};
};

struct ModelLimits {
  std::uint32_t max_nesting{3};
  std::size_t max_nested_scripts{64};
  std::size_t max_nested_bytes{std::size_t{1} * 1024U * 1024U};
  std::size_t max_commands{200'000};
  std::size_t max_word_bytes{std::size_t{64} * 1024U};
  std::size_t max_static_output{std::size_t{64} * 1024U};
};

struct ScriptModel {
  ScriptKind kind{ScriptKind::DebianMaintainer};
  std::vector<Command> commands;
  std::vector<Pipeline> pipelines;
  std::vector<Literal> literals;
  std::vector<Assignment> assignments;
  std::vector<FileOp> file_ops;
  std::vector<Substitution> substitutions;
  std::vector<Origin> origins;
  std::vector<OpaqueCode> opaque;
  std::vector<std::string> functions;
};

// InternalAnalyzerUnavailable when a model bound is exceeded (the caller
// fails closed for the script).
[[nodiscard]] Result<ScriptModel> build_model(const bash::ParsedScript& script, ScriptKind kind,
                                              bash::BashParser& parser,
                                              const ModelLimits& limits = {});

// --- Helpers shared with the analyzer (exposed for tests) -------------------------

// Command classification by normalised basename.
[[nodiscard]] bool is_shell(std::string_view base) noexcept;
[[nodiscard]] bool is_interpreter(std::string_view base) noexcept;  // python, perl, ruby, ...

// True when the shell invocation executes its standard input (no -c, no
// script operand, or an explicit -s / - / /dev/stdin).
[[nodiscard]] bool shell_reads_stdin(const Command& command) noexcept;
// The -c operand of a shell invocation, if any.
[[nodiscard]] const Word* shell_command_string(const Command& command) noexcept;

// What a command writes to standard output when that is statically known
// (echo, printf, cat of a here-document, base64/base32/xxd/openssl decoding,
// rev, tr), given its standard input.
[[nodiscard]] std::optional<std::string> static_stdout(const Command& command,
                                                       const std::optional<std::string>& input,
                                                       std::size_t max_bytes);
// True for decoders/deobfuscators (base64 -d, xxd -r, openssl enc -d,
// gzip -d, rev, rot13 tr, printf/echo -e with byte escapes, ...).
[[nodiscard]] bool is_decoder(const Command& command) noexcept;

// Lexical normalisation of a file target for `kind`: "${DPKG_ROOT}" is the
// host root for maintainer scripts; "${pkgdir}", "${srcdir}" and
// "${startdir}" are PKGBUILD staging areas.
struct NormalizedTarget {
  std::string path;
  bool staged{false};
};
[[nodiscard]] NormalizedTarget normalize_target(std::string_view text, ScriptKind kind);

// ANSI-C ($'...') escape decoding.
[[nodiscard]] std::string decode_ansi_c(std::string_view body);

// Bash brace expansion of an unquoted word ("{curl,-s,URL}" -> 3 words,
// "x{a,b}y" -> 2 words, "{1..3}" -> 3 words); at most `max_words` results,
// nullopt when the text has no expandable brace group.
[[nodiscard]] std::optional<std::vector<std::string>> brace_expand(std::string_view text,
                                                                   std::size_t max_words);

// Standard base64 (also URL-safe alphabet), base32 and hex decoding with
// whitespace ignored; nullopt on invalid input.
[[nodiscard]] std::optional<std::string> decode_base64(std::string_view text);
[[nodiscard]] std::optional<std::string> decode_base32(std::string_view text);
[[nodiscard]] std::optional<std::string> decode_hex(std::string_view text);

}  // namespace packguard::analyzers::shell
