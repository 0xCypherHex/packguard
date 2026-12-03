# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# Locates system-provided dependencies. Every dependency must come from the
# distribution (Debian 12/13, Arch Linux); nothing is downloaded at build time.
#
#   Library        License      Debian package          Arch package
#   OpenSSL 3      Apache-2.0   libssl-dev              openssl
#   nlohmann/json  MIT          nlohmann-json3-dev      nlohmann-json
#   toml++ 3       MIT          libtomlplusplus-dev     tomlplusplus
#   CLI11 2        BSD-3        libcli11-dev            cli11
#   libarchive 3.6 BSD-2-Clause libarchive-dev          libarchive
#   libseccomp 2.5 LGPL-2.1+    libseccomp-dev          libseccomp
#   Linux UAPI     GPL-2.0 WITH Linux-syscall-note (headers only: <linux/landlock.h>)
#                               linux-libc-dev          linux-api-headers
#   tree-sitter    MIT          libtree-sitter-dev      tree-sitter      (>= 0.20)
#   tree-sitter-bash MIT        (vendored fallback)     tree-sitter-bash
#   PCRE2 (8-bit)  BSD-3-Clause libpcre2-dev            pcre2
#   libelf (elfutils) GPL-2.0+ OR LGPL-3.0+
#                               libelf-dev              libelf   (>= 0.176)
#   Catch2 3       BSL-1.0      catch2                  catch2   (tests only)
#
# All of the above are compatible with GPL-3.0-or-later. The only vendored
# code is the tree-sitter Bash grammar (third_party/tree-sitter-bash), used
# when the distribution does not package it as a library.

find_package(PkgConfig QUIET)
include(CheckCXXSourceCompiles)
include(CMakePushCheckState)

# --- OpenSSL (libcrypto only) ----------------------------------------------
find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

# --- nlohmann/json ----------------------------------------------------------
find_package(nlohmann_json 3.10 REQUIRED)

# --- toml++ -----------------------------------------------------------------
find_package(tomlplusplus 3 CONFIG QUIET)
if(TARGET tomlplusplus::tomlplusplus)
  add_library(packguard::tomlplusplus ALIAS tomlplusplus::tomlplusplus)
  message(STATUS "Found toml++ (CMake config): ${tomlplusplus_VERSION}")
else()
  if(NOT PkgConfig_FOUND)
    message(FATAL_ERROR "toml++ not found (no CMake config and pkg-config is unavailable)")
  endif()
  pkg_check_modules(PG_TOMLPP REQUIRED IMPORTED_TARGET tomlplusplus>=3.0)
  add_library(packguard::tomlplusplus ALIAS PkgConfig::PG_TOMLPP)
  message(STATUS "Found toml++ (pkg-config): ${PG_TOMLPP_VERSION}")
endif()

# --- CLI11 ------------------------------------------------------------------
find_package(CLI11 2.0 CONFIG QUIET)
if(TARGET CLI11::CLI11)
  add_library(packguard::cli11 ALIAS CLI11::CLI11)
  set(_pg_cli11_target CLI11::CLI11)
  message(STATUS "Found CLI11 (CMake config): ${CLI11_VERSION}")
else()
  if(NOT PkgConfig_FOUND)
    message(FATAL_ERROR "CLI11 not found (no CMake config and pkg-config is unavailable)")
  endif()
  pkg_check_modules(PG_CLI11 REQUIRED IMPORTED_TARGET CLI11>=2.0)
  add_library(packguard::cli11 ALIAS PkgConfig::PG_CLI11)
  set(_pg_cli11_target PkgConfig::PG_CLI11)
  message(STATUS "Found CLI11 (pkg-config): ${PG_CLI11_VERSION}")
endif()
# Phase 5B: CLI11 >= 2.5 re-flows --help footers as paragraphs, which
# collapses the aligned columns of the exit-code and file tables; the same
# release added Formatter::enable_footer_formatting() to turn that off.
cmake_push_check_state(RESET)
set(CMAKE_REQUIRED_LIBRARIES ${_pg_cli11_target})
set(CMAKE_REQUIRED_QUIET ON)
check_cxx_source_compiles(
  "#include <CLI/CLI.hpp>
   int main() { CLI::Formatter f; f.enable_footer_formatting(false); return 0; }"
  PACKGUARD_CLI11_HAS_FOOTER_FORMATTING)
cmake_pop_check_state()

# --- libarchive (archive parsing inside the ingestion worker only) -----------
find_package(LibArchive 3.6 REQUIRED)
if(NOT TARGET LibArchive::LibArchive)
  add_library(LibArchive::LibArchive UNKNOWN IMPORTED)
  set_target_properties(LibArchive::LibArchive PROPERTIES IMPORTED_LOCATION "${LibArchive_LIBRARIES}"
                        INTERFACE_INCLUDE_DIRECTORIES "${LibArchive_INCLUDE_DIRS}")
endif()
message(STATUS "Found libarchive: ${LibArchive_VERSION}")

# --- libseccomp (worker syscall allowlists) ---------------------------------
if(NOT PkgConfig_FOUND)
  message(FATAL_ERROR "pkg-config is required to locate libseccomp")
endif()
pkg_check_modules(PG_SECCOMP REQUIRED IMPORTED_TARGET libseccomp>=2.5)
add_library(packguard::seccomp ALIAS PkgConfig::PG_SECCOMP)
message(STATUS "Found libseccomp: ${PG_SECCOMP_VERSION}")

# --- Landlock UAPI header (the syscalls are invoked directly) ---------------
include(CheckIncludeFileCXX)
check_include_file_cxx("linux/landlock.h" PACKGUARD_HAVE_LINUX_LANDLOCK_H)
if(NOT PACKGUARD_HAVE_LINUX_LANDLOCK_H)
  message(FATAL_ERROR "<linux/landlock.h> not found; install the Linux UAPI headers "
                      "(Debian: linux-libc-dev, Arch: linux-api-headers)")
endif()

# --- tree-sitter runtime (shell parsing inside the analysis worker only) ------
pkg_check_modules(PG_TREE_SITTER QUIET IMPORTED_TARGET tree-sitter>=0.20)
if(PG_TREE_SITTER_FOUND)
  add_library(packguard::tree_sitter ALIAS PkgConfig::PG_TREE_SITTER)
  set(_pg_ts_include_dirs ${PG_TREE_SITTER_INCLUDE_DIRS})
  set(_pg_ts_link ${PG_TREE_SITTER_LINK_LIBRARIES})
  message(STATUS "Found tree-sitter (pkg-config): ${PG_TREE_SITTER_VERSION}")
else()
  find_path(PG_TREE_SITTER_INCLUDE_DIR tree_sitter/api.h)
  find_library(PG_TREE_SITTER_LIBRARY NAMES tree-sitter)
  if(NOT PG_TREE_SITTER_INCLUDE_DIR OR NOT PG_TREE_SITTER_LIBRARY)
    message(FATAL_ERROR "tree-sitter not found; install it (Debian: libtree-sitter-dev, "
                        "Arch: tree-sitter)")
  endif()
  add_library(packguard_tree_sitter_runtime UNKNOWN IMPORTED)
  set_target_properties(
    packguard_tree_sitter_runtime PROPERTIES IMPORTED_LOCATION "${PG_TREE_SITTER_LIBRARY}"
                                             INTERFACE_INCLUDE_DIRECTORIES "${PG_TREE_SITTER_INCLUDE_DIR}")
  add_library(packguard::tree_sitter ALIAS packguard_tree_sitter_runtime)
  set(_pg_ts_include_dirs "${PG_TREE_SITTER_INCLUDE_DIR}")
  set(_pg_ts_link "${PG_TREE_SITTER_LIBRARY}")
  message(STATUS "Found tree-sitter: ${PG_TREE_SITTER_LIBRARY}")
endif()

# The parse-timeout API changed: 0.20-0.24 use ts_parser_set_timeout_micros(),
# 0.25 deprecated it and 0.26 removed it in favour of a progress callback.
cmake_push_check_state(RESET)
set(CMAKE_REQUIRED_INCLUDES ${_pg_ts_include_dirs})
set(CMAKE_REQUIRED_LIBRARIES ${_pg_ts_link})
set(CMAKE_REQUIRED_QUIET ON)
check_cxx_source_compiles(
  "#include <tree_sitter/api.h>
   static bool cb(TSParseState*) { return false; }
   int main() {
     TSParser* p = ts_parser_new();
     TSInput in{}; TSParseOptions o{}; o.progress_callback = cb;
     TSTree* t = ts_parser_parse_with_options(p, nullptr, in, o);
     ts_tree_delete(t); ts_parser_delete(p); return 0; }"
  PACKGUARD_TS_HAVE_PARSE_WITH_OPTIONS)
check_cxx_source_compiles(
  "#include <tree_sitter/api.h>
   int main() { TSParser* p = ts_parser_new(); ts_parser_set_timeout_micros(p, 1);
                ts_parser_delete(p); return 0; }"
  PACKGUARD_TS_HAVE_TIMEOUT_MICROS)
cmake_pop_check_state()
if(NOT PACKGUARD_TS_HAVE_PARSE_WITH_OPTIONS AND NOT PACKGUARD_TS_HAVE_TIMEOUT_MICROS)
  message(FATAL_ERROR "tree-sitter provides neither ts_parser_parse_with_options() nor "
                      "ts_parser_set_timeout_micros(); a bounded parse is required")
endif()

# --- tree-sitter Bash grammar ------------------------------------------------
set(PACKGUARD_TREE_SITTER_BASH
    "AUTO"
    CACHE STRING "tree-sitter Bash grammar: AUTO (system library, else vendored), SYSTEM or VENDORED")
set_property(CACHE PACKGUARD_TREE_SITTER_BASH PROPERTY STRINGS AUTO SYSTEM VENDORED)
if(NOT PACKGUARD_TREE_SITTER_BASH MATCHES "^(AUTO|SYSTEM|VENDORED)$")
  message(FATAL_ERROR "PACKGUARD_TREE_SITTER_BASH must be AUTO, SYSTEM or VENDORED")
endif()

set(PACKGUARD_TREE_SITTER_BASH_SOURCE "")
if(NOT PACKGUARD_TREE_SITTER_BASH STREQUAL "VENDORED")
  pkg_check_modules(PG_TS_BASH QUIET IMPORTED_TARGET tree-sitter-bash)
  if(PG_TS_BASH_FOUND)
    set(_pg_ts_bash_link ${PG_TS_BASH_LINK_LIBRARIES})
    set(_pg_ts_bash_target PkgConfig::PG_TS_BASH)
  else()
    find_library(PG_TS_BASH_LIBRARY NAMES tree-sitter-bash)
    if(PG_TS_BASH_LIBRARY)
      set(_pg_ts_bash_link "${PG_TS_BASH_LIBRARY}")
      add_library(packguard_tree_sitter_bash_system UNKNOWN IMPORTED)
      set_target_properties(packguard_tree_sitter_bash_system PROPERTIES IMPORTED_LOCATION
                                                                         "${PG_TS_BASH_LIBRARY}")
      set(_pg_ts_bash_target packguard_tree_sitter_bash_system)
    endif()
  endif()
  if(_pg_ts_bash_target)
    # The library must export tree_sitter_bash() and link with the runtime.
    cmake_push_check_state(RESET)
    set(CMAKE_REQUIRED_INCLUDES ${_pg_ts_include_dirs})
    set(CMAKE_REQUIRED_LIBRARIES ${_pg_ts_bash_link} ${_pg_ts_link})
    set(CMAKE_REQUIRED_QUIET ON)
    check_cxx_source_compiles(
      "#include <tree_sitter/api.h>
       extern \"C\" const TSLanguage* tree_sitter_bash(void);
       int main() { TSParser* p = ts_parser_new();
                    bool ok = ts_parser_set_language(p, tree_sitter_bash());
                    ts_parser_delete(p); return ok ? 0 : 1; }"
      PACKGUARD_SYSTEM_TS_BASH_LINKS)
    cmake_pop_check_state()
    if(PACKGUARD_SYSTEM_TS_BASH_LINKS)
      add_library(packguard::tree_sitter_bash ALIAS ${_pg_ts_bash_target})
      set(PACKGUARD_TREE_SITTER_BASH_SOURCE "system")
      message(STATUS "Found tree-sitter-bash (system): ${_pg_ts_bash_link}")
    endif()
  endif()
  if(NOT PACKGUARD_TREE_SITTER_BASH_SOURCE AND PACKGUARD_TREE_SITTER_BASH STREQUAL "SYSTEM")
    message(FATAL_ERROR "PACKGUARD_TREE_SITTER_BASH=SYSTEM but no usable system tree-sitter-bash "
                        "library was found")
  endif()
endif()
if(NOT PACKGUARD_TREE_SITTER_BASH_SOURCE)
  enable_language(C)
  packguard_default_release_flags(C)
  if(NOT CMAKE_C_COMPILER_ID STREQUAL CMAKE_CXX_COMPILER_ID)
    message(WARNING "The C compiler (${CMAKE_C_COMPILER_ID}) differs from the C++ compiler "
                    "(${CMAKE_CXX_COMPILER_ID}); the vendored grammar is built without sanitizer "
                    "instrumentation. Set CC to the matching C compiler.")
  endif()
  add_subdirectory("${PROJECT_SOURCE_DIR}/third_party/tree-sitter-bash"
                   "${PROJECT_BINARY_DIR}/third_party/tree-sitter-bash")
  set(PACKGUARD_TREE_SITTER_BASH_SOURCE "vendored v0.23.3")
  message(STATUS "Using the vendored tree-sitter-bash grammar (v0.23.3, MIT)")
endif()

# --- PCRE2 (bounded regular expressions in rule packs; JIT is never used) ----
pkg_check_modules(PG_PCRE2 REQUIRED IMPORTED_TARGET libpcre2-8>=10.34)
add_library(packguard::pcre2 ALIAS PkgConfig::PG_PCRE2)
message(STATUS "Found PCRE2: ${PG_PCRE2_VERSION}")

# --- libelf from elfutils (ELF parsing inside the analysis worker only) -------
# >= 0.176 for ELF_T_NHDR8 (8-byte aligned notes); elf_getdata_rawchunk is
# elfutils API, so other libelf implementations are not accepted.
pkg_check_modules(PG_LIBELF REQUIRED IMPORTED_TARGET libelf>=0.176)
add_library(packguard::libelf ALIAS PkgConfig::PG_LIBELF)
message(STATUS "Found libelf (elfutils): ${PG_LIBELF_VERSION}")

# --- Catch2 v3 (tests only) -------------------------------------------------
if(PACKGUARD_BUILD_TESTS)
  find_package(Catch2 3 REQUIRED)
endif()
