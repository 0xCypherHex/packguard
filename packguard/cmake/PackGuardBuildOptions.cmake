# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# Defines the INTERFACE target `packguard_build_options`, which carries the
# project's warning, sanitizer and hardening flags. It is linked PRIVATE into
# every first-party target so that third-party code is never affected.

include(CheckCXXCompilerFlag)
include(CheckPIESupported)

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  message(FATAL_ERROR "PackGuard supports GCC and Clang only (found ${CMAKE_CXX_COMPILER_ID})")
endif()

# --- Release optimisation level ---------------------------------------------
# CMake's built-in Release flags are "-O3 -DNDEBUG". PackGuard defaults to -O2,
# the level distributions build with and the one _FORTIFY_SOURCE=3 is tuned
# for. An explicit -DCMAKE_<LANG>_FLAGS_RELEASE (or a value from a previous
# configure) is left untouched; the code is also kept warning-free at -O3.
macro(packguard_default_release_flags lang)
  if(NOT _pg_user_release_flags_${lang} AND DEFINED CMAKE_${lang}_FLAGS_RELEASE)
    string(REGEX REPLACE "(^| )-O3( |$)" "\\1-O2\\2" _pg_release_flags "${CMAKE_${lang}_FLAGS_RELEASE}")
    set(CMAKE_${lang}_FLAGS_RELEASE
        "${_pg_release_flags}"
        CACHE STRING "Flags used by the ${lang} compiler during Release builds." FORCE)
    set(_pg_user_release_flags_${lang} ON)
  endif()
endmacro()
packguard_default_release_flags(CXX)

add_library(packguard_build_options INTERFACE)

# --- Warnings ---------------------------------------------------------------
target_compile_options(
  packguard_build_options
  INTERFACE -Wall
            -Wextra
            -Wpedantic
            -Wconversion
            -Wsign-conversion
            -Wshadow
            -Wformat=2
            -Wnon-virtual-dtor
            -Wold-style-cast
            -Woverloaded-virtual
            -Wimplicit-fallthrough
            -Wcast-qual
            -Wundef)
if(PACKGUARD_WARNINGS_AS_ERRORS)
  target_compile_options(packguard_build_options INTERFACE -Werror)
endif()

# --- Sanitizers -------------------------------------------------------------
if(PACKGUARD_ENABLE_SANITIZERS)
  set(_pg_san_flags -fsanitize=address,undefined -fno-sanitize-recover=all
                    -fno-omit-frame-pointer)
  target_compile_options(packguard_build_options INTERFACE ${_pg_san_flags})
  target_link_options(packguard_build_options INTERFACE -fsanitize=address,undefined)
  # Lets the worker sandbox keep stderr open and allow the few extra syscalls
  # the sanitizer runtimes need to print a report (never in production).
  target_compile_definitions(packguard_build_options INTERFACE PACKGUARD_SANITIZER_BUILD=1)
endif()

# --- Fuzzing instrumentation for the library --------------------------------
if(PACKGUARD_BUILD_FUZZERS)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "PACKGUARD_BUILD_FUZZERS requires Clang (libFuzzer)")
  endif()
  target_compile_options(packguard_build_options INTERFACE -fsanitize=fuzzer-no-link)
endif()

# --- Hardening --------------------------------------------------------------
if(PACKGUARD_ENABLE_HARDENING)
  check_pie_supported(OUTPUT_VARIABLE _pg_pie_msg LANGUAGES CXX)
  if(NOT CMAKE_CXX_LINK_PIE_SUPPORTED)
    message(FATAL_ERROR "PIE linking is required for hardened builds: ${_pg_pie_msg}")
  endif()
  set(CMAKE_POSITION_INDEPENDENT_CODE ON)

  target_compile_options(packguard_build_options INTERFACE -fstack-protector-strong -fPIE
                                                           -D_GLIBCXX_ASSERTIONS)

  check_cxx_compiler_flag(-fstack-clash-protection PACKGUARD_HAVE_STACK_CLASH_PROTECTION)
  if(PACKGUARD_HAVE_STACK_CLASH_PROTECTION)
    target_compile_options(packguard_build_options INTERFACE -fstack-clash-protection)
  endif()

  if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i[3-6]86")
    check_cxx_compiler_flag(-fcf-protection=full PACKGUARD_HAVE_CF_PROTECTION)
    if(PACKGUARD_HAVE_CF_PROTECTION)
      target_compile_options(packguard_build_options INTERFACE -fcf-protection=full)
    endif()
  endif()

  # _FORTIFY_SOURCE requires optimisation and conflicts with ASan's
  # interceptors. Distributions may predefine it, so undefine first to avoid
  # a redefinition warning under -Werror.
  if(NOT PACKGUARD_ENABLE_SANITIZERS)
    target_compile_options(
      packguard_build_options
      INTERFACE $<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE> $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=3>)
  endif()

  target_link_options(
    packguard_build_options
    INTERFACE
    -pie
    -Wl,-z,relro
    -Wl,-z,now
    -Wl,-z,noexecstack
    -Wl,--as-needed)
endif()
