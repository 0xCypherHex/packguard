# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# Asserts that the vendored tree-sitter-bash sources are byte-identical to
# upstream v0.23.3 (third_party/tree-sitter-bash/VENDORED.md).
#
#   cmake -DGRAMMAR_DIR=<third_party/tree-sitter-bash> -P vendored_grammar.cmake

if(NOT DEFINED GRAMMAR_DIR)
  message(FATAL_ERROR "GRAMMAR_DIR must be defined")
endif()

set(expected
    "LICENSE=49bf33cf78ef5897e4e161ce1517df7de1ae5042a65b6bcfd44401e0fc606559"
    "src/parser.c=b9cff39a81cf3e6e06f2dc8d9610f49bb947bea08c54aaf880955e40e0e9c3d5"
    "src/scanner.c=cd589544f07eed1b9a12233c1dd6406a64ae874ee7db8a5b9407297896001202"
    "src/tree_sitter/alloc.h=b29c1c9fb7cc82f58c84b376df1297d6e2737a1d655fd356db0859e3c29c2fea"
    "src/tree_sitter/array.h=4ff743903dc46f5db6aa54f31c6b4d160a8a9779e5b2ab1ee59ae7ebcd850ea1"
    "src/tree_sitter/parser.h=a1f6ef161fbaf48a0e10fca90ef5290a062462b307b3898aa562993853b9f80a")

set(failed FALSE)
foreach(item IN LISTS expected)
  string(FIND "${item}" "=" eq)
  string(SUBSTRING "${item}" 0 ${eq} file)
  math(EXPR start "${eq} + 1")
  string(SUBSTRING "${item}" ${start} -1 digest)
  if(NOT EXISTS "${GRAMMAR_DIR}/${file}")
    message(SEND_ERROR "missing vendored file: ${file}")
    set(failed TRUE)
    continue()
  endif()
  file(SHA256 "${GRAMMAR_DIR}/${file}" actual)
  if(NOT actual STREQUAL digest)
    message(SEND_ERROR "${file}: SHA-256 ${actual}, expected ${digest}")
    set(failed TRUE)
  else()
    message(STATUS "${file}: OK")
  endif()
endforeach()

# Every digest above must also be listed in VENDORED.md.
file(READ "${GRAMMAR_DIR}/VENDORED.md" notes)
foreach(item IN LISTS expected)
  string(FIND "${item}" "=" eq)
  math(EXPR start "${eq} + 1")
  string(SUBSTRING "${item}" ${start} -1 digest)
  string(FIND "${notes}" "${digest}" found)
  if(found EQUAL -1)
    message(SEND_ERROR "VENDORED.md does not list ${digest}")
    set(failed TRUE)
  endif()
endforeach()

if(failed)
  message(FATAL_ERROR "the vendored tree-sitter-bash grammar was modified")
endif()
