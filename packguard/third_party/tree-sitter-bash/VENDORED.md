<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# Vendored tree-sitter Bash grammar

PackGuard prefers the distribution's `tree-sitter-bash` library (Arch Linux:
`tree-sitter-bash`). Distributions that do not package the grammar as a
library (Debian 12/13, Ubuntu 24.04) use this byte-identical copy of the
upstream sources, built by `CMakeLists.txt` in this directory.

| Item | Value |
|---|---|
| Upstream | <https://github.com/tree-sitter/tree-sitter-bash> |
| Release | `v0.23.3` |
| Commit | `487734f87fd87118028a65a4599352fa99c9cde8` |
| Language ABI | 14 (loads with libtree-sitter 0.20 through 0.27) |
| License | MIT (`LICENSE`), compatible with GPL-3.0-or-later |

The files are unmodified upstream sources, so they keep their MIT terms and
carry no PackGuard header. The CTest test `cli.vendored_grammar_integrity`
fails if any byte changes:

| File | SHA-256 |
|---|---|
| `LICENSE` | `49bf33cf78ef5897e4e161ce1517df7de1ae5042a65b6bcfd44401e0fc606559` |
| `src/parser.c` | `b9cff39a81cf3e6e06f2dc8d9610f49bb947bea08c54aaf880955e40e0e9c3d5` |
| `src/scanner.c` | `cd589544f07eed1b9a12233c1dd6406a64ae874ee7db8a5b9407297896001202` |
| `src/tree_sitter/alloc.h` | `b29c1c9fb7cc82f58c84b376df1297d6e2737a1d655fd356db0859e3c29c2fea` |
| `src/tree_sitter/array.h` | `4ff743903dc46f5db6aa54f31c6b4d160a8a9779e5b2ab1ee59ae7ebcd850ea1` |
| `src/tree_sitter/parser.h` | `a1f6ef161fbaf48a0e10fca90ef5290a062462b307b3898aa562993853b9f80a` |

v0.23.3 is the newest release generated for ABI 14. v0.25.x is generated for
ABI 15, which libtree-sitter older than 0.25 cannot load (Debian 12 ships
0.20.7, Debian 13 0.22, Ubuntu 24.04 0.20.8). The node-type inventory of
v0.23.3 and v0.25.1 is identical, and PackGuard checks at start-up that every
node type it relies on exists in whichever grammar it was linked with
(`analyzers::bash::Grammar`).

## Updating

1. Pick a release whose `src/parser.c` defines `LANGUAGE_VERSION 14`.
2. Copy `LICENSE`, `src/parser.c`, `src/scanner.c` and `src/tree_sitter/*.h`.
3. Update the table above and `tests/cli/vendored_grammar.cmake`.
4. Run the full test suite, in particular `unit.Bash grammar contract*` and the
   parser-differential tests in `tests/unit/test_bash_ast.cpp`.
