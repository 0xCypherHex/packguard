// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Perl maintainer script analyzer (Phase 4B). Runs inside Worker B, from
// analyze_scripts(), for Debian maintainer scripts whose #! line names perl
// (`#!/usr/bin/perl`, `#!/usr/bin/env perl`). It never executes anything:
// the script is tokenised by the bounded lexer in perl_lexer.hpp and judged
// statically.
//
// What it does, in order:
//
//   1. #! line: only the distribution's perl (/usr/bin/perl, /bin/perl,
//      /usr/bin/perl5.X, or perl through /usr/bin/env) with switches whose
//      effect is static. -x, -d, -e and unknown switches are gaps; -M/-m are
//      treated as `use`, -I as `use lib`.
//   2. Lexing of the script, of every code region inside it (interpolated
//      subscripts and ${ } / @{[ ]} blocks, s///e replacements) and of
//      constant strings given to string eval or s///ee (nesting depth 3).
//   3. Facts: modules loaded (use/no/require/use parent/use base), strict
//      refs, sub declarations, scalar variables that hold a statically known
//      value (single assignment, every other use a pure read: no aliasing
//      through sub arguments, foreach, map/grep, references or modifying
//      builtins), `use constant` values, variables derived from decoders.
//   4. Detection:
//        AST-UNI-001    critical  bidi controls / zero-width characters (the
//                                 Phase 3 text scanner, whole file)
//        AST-OBF-004    medium    high-entropy string literals (Phase 3
//                                 thresholds)
//        PERL-EXEC-001  high      dynamic Perl code: string eval of computed
//                                 text, s///ee, do/require of a computed file,
//                                 modules loaded from writable or computed
//                                 directories; critical with network access
//        PERL-EXEC-002  high      an external command whose program is computed
//                                 at run time (system, exec, backticks, qx,
//                                 readpipe, piped open, IPC::Open2/3,
//                                 IPC::System::Simple, IPC::Cmd, IPC::Run),
//                                 an interpreter fed through a pipe, syscall,
//                                 references to command builtins; low/medium
//                                 for open() calls whose mode is computed
//        PERL-NET-001   high      network modules (IO::Socket, LWP, HTTP::Tiny,
//                                 Net::HTTP, Socket, ...) and socket builtins;
//                                 critical when the script also evaluates
//                                 computed code or runs computed commands
//        PERL-OBF-001   critical  decoded or packed data (pack/unpack,
//                                 MIME::Base64, uncompress, chr/reverse
//                                 assembly, tr/// rotations) given to eval, to
//                                 a command or to a piped interpreter
//   5. Effects: every external command and every file operation (open for
//      writing, sysopen, unlink, rename, link, symlink, chmod, chown, mkdir,
//      rmdir, truncate, File::Copy, File::Path, File::Slurp, Path::Tiny,
//      IO::File) is rendered as an equivalent POSIX shell command (statically
//      known parts verbatim, computed parts as ${perl_NAME} placeholders,
//      $ENV{X} as ${X}, content written through the file handle as printf
//      input) and the resulting script is analysed by the Phase 3 shell
//      analyzer with the same rule pack. Its findings (AST-NET-001,
//      AST-PERSIST-001 for /etc/ld.so.preload, AST-SEC-001 for sudoers,
//      AST-PERSIST-009 for authorized_keys, AST-PERSIST-003 for cron,
//      AST-PERSIST-006 for PAM, every declarative and administrator rule)
//      are reported at the Perl statement that performs the operation.
//
// Coverage (the gate stays fail-closed): the script is reported as
// Unanalyzable, so the scan exits 2, when it cannot be verified statically:
// lexer problems (see perl_lexer.hpp), an unsupported #! line, source
// filters and syntax extensions (Filter::*, Switch, Acme::*, Inline, Devel::
// Declare, Keyword::*, `use encoding`, `use subs`, `use re 'eval'`), core
// overrides (CORE::GLOBAL::), symbolic code references without strict refs,
// decoded data that is executed (PERL-OBF-001), string eval nested deeper
// than Limits::max_nesting, any other limit, effects the shell analyzer
// cannot analyse, or effects without an available Bash grammar. Findings
// collected before the gap are still reported.
//
// Every finding is Category::Script, bound to the SHA-256 of the script
// member (ScriptInput::digest) and capped like the shell analyzer's findings
// (kMaxScriptFindingsPerRulePerScript per rule).
#pragma once

#include <string_view>

#include <packguard/analyzers/ast_analyzer.hpp>
#include <packguard/analyzers/bash_ast.hpp>
#include <packguard/analyzers/perl_lexer.hpp>

namespace packguard::analyzers {

inline constexpr std::string_view kRulePerlDynamicCode = "PERL-EXEC-001";
inline constexpr std::string_view kRulePerlCommand = "PERL-EXEC-002";
inline constexpr std::string_view kRulePerlNetwork = "PERL-NET-001";
inline constexpr std::string_view kRulePerlDecodeExec = "PERL-OBF-001";

// True when the #! line of `source` names a perl interpreter (any path,
// directly or through env). Such Debian maintainer scripts are analysed by
// analyze_perl_text(); whether the interpreter path itself is acceptable is
// decided there.
[[nodiscard]] bool is_perl_script(std::string_view source);

// Analyses one Perl maintainer script. `parser` may be null (no Bash grammar
// in this build): the script is then only certified when it performs no
// command or file operation.
[[nodiscard]] ScriptResult analyze_perl_text(const ScriptInput& input,
                                             const CompiledRulePack& rules,
                                             const ScriptAnalysisOptions& options,
                                             bash::BashParser* parser);

}  // namespace packguard::analyzers
