# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# Vendored fallback for the tree-sitter Bash grammar (MIT, see LICENSE and
# VENDORED.md). Only used when the distribution does not ship the grammar as
# a library. The generated parser is third-party C code: it is compiled with
# its own flags and never receives PackGuard's warning set or -Werror, so the
# first-party C++20 code stays strictly warning-free without patching
# upstream sources. Sanitizer and hardening flags are applied, because this
# code parses hostile input inside the analysis worker.

include(CheckCCompilerFlag)

add_library(packguard_tree_sitter_bash STATIC src/parser.c src/scanner.c)
add_library(packguard::tree_sitter_bash ALIAS packguard_tree_sitter_bash)

set_target_properties(
  packguard_tree_sitter_bash
  PROPERTIES C_STANDARD 11
             C_STANDARD_REQUIRED ON
             C_EXTENSIONS OFF
             POSITION_INDEPENDENT_CODE ON)

target_include_directories(packguard_tree_sitter_bash PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
# Generated code: silence its warnings instead of editing it.
target_compile_options(packguard_tree_sitter_bash PRIVATE -w)

# Instrument with the same sanitizer runtime as the C++ code, which is only
# possible when both compilers come from the same family.
if(CMAKE_C_COMPILER_ID STREQUAL CMAKE_CXX_COMPILER_ID)
  if(PACKGUARD_ENABLE_SANITIZERS)
    target_compile_options(packguard_tree_sitter_bash PRIVATE -fsanitize=address,undefined
                                                              -fno-sanitize-recover=all -fno-omit-frame-pointer)
  endif()
  if(PACKGUARD_BUILD_FUZZERS)
    target_compile_options(packguard_tree_sitter_bash PRIVATE -fsanitize=fuzzer-no-link)
  endif()
endif()

if(PACKGUARD_ENABLE_HARDENING)
  target_compile_options(packguard_tree_sitter_bash PRIVATE -fstack-protector-strong)
  check_c_compiler_flag(-fstack-clash-protection PACKGUARD_C_HAVE_STACK_CLASH_PROTECTION)
  if(PACKGUARD_C_HAVE_STACK_CLASH_PROTECTION)
    target_compile_options(packguard_tree_sitter_bash PRIVATE -fstack-clash-protection)
  endif()
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i[3-6]86")
    check_c_compiler_flag(-fcf-protection=full PACKGUARD_C_HAVE_CF_PROTECTION)
    if(PACKGUARD_C_HAVE_CF_PROTECTION)
      target_compile_options(packguard_tree_sitter_bash PRIVATE -fcf-protection=full)
    endif()
  endif()
  if(NOT PACKGUARD_ENABLE_SANITIZERS)
    target_compile_options(packguard_tree_sitter_bash
                           PRIVATE $<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE>
                                   $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=3>)
  endif()
endif()
