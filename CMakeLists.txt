# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors

cmake_minimum_required(VERSION 3.22)

# Remember whether the caller chose Release optimisation flags explicitly
# (-DCMAKE_<LANG>_FLAGS_RELEASE=... or a previous configure); see
# packguard_default_release_flags() in cmake/PackGuardBuildOptions.cmake.
foreach(_pg_lang C CXX)
  if(DEFINED CMAKE_${_pg_lang}_FLAGS_RELEASE)
    set(_pg_user_release_flags_${_pg_lang} ON)
  endif()
endforeach()

project(
  packguard
  VERSION 1.0.4
  DESCRIPTION "Pre-installation package security auditor for Debian and Arch Linux"
  LANGUAGES CXX)

if(PROJECT_SOURCE_DIR STREQUAL PROJECT_BINARY_DIR)
  message(FATAL_ERROR "In-source builds are not allowed. Use: cmake -S . -B build")
endif()

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE
      Release
      CACHE STRING "Build type (Debug, Release, RelWithDebInfo, MinSizeRel)" FORCE)
  set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS Debug Release RelWithDebInfo MinSizeRel)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ---------------------------------------------------------------------------
# Options
# ---------------------------------------------------------------------------
if(CMAKE_BUILD_TYPE STREQUAL "Release")
  set(_packguard_hardening_default ON)
else()
  set(_packguard_hardening_default OFF)
endif()

option(PACKGUARD_ENABLE_SANITIZERS "Instrument with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
option(PACKGUARD_ENABLE_HARDENING "Enable FORTIFY/stack-protector/RELRO/PIE hardening"
       ${_packguard_hardening_default})
option(PACKGUARD_BUILD_TESTS "Build the Catch2 unit and CLI test suites" ON)
option(PACKGUARD_BUILD_FUZZERS "Build libFuzzer targets (requires Clang)" OFF)
option(PACKGUARD_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)

include(GNUInstallDirs)
list(APPEND CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/cmake")
include(PackGuardBuildOptions)
include(PackGuardDependencies)

# ---------------------------------------------------------------------------
# Generated headers
# ---------------------------------------------------------------------------
set(PACKGUARD_GENERATED_INCLUDE_DIR "${PROJECT_BINARY_DIR}/generated/include")
# Phase 5B: everything the binary looks up by default follows the install
# prefix (GNUInstallDirs). Distribution packages configure with
# -DCMAKE_INSTALL_PREFIX=/usr, for which GNUInstallDirs maps SYSCONFDIR to
# /etc: the defaults are then /etc/packguard/{policy.toml,allowlist.toml,
# rules.d}. A source build with the default prefix /usr/local reads
# /usr/local/etc/packguard/... instead. Every default stays overridable on
# the command line (--policy, --allowlist, --rules-dir, --cache-dir,
# --dbpath).
set(PACKGUARD_INSTALL_FULL_CONFDIR "${CMAKE_INSTALL_FULL_SYSCONFDIR}/packguard")
set(PACKGUARD_INSTALL_FULL_PKGDATADIR "${CMAKE_INSTALL_FULL_DATADIR}/packguard")
set(PACKGUARD_INSTALLED_BINARY "${CMAKE_INSTALL_FULL_BINDIR}/packguard")

# packguard_default_path(<variable> <derived default> <description>)
# An empty cache value (the default) means "derived from the install prefix",
# so changing CMAKE_INSTALL_PREFIX later still moves the default; a non-empty
# value is used as given.
function(packguard_default_path var derived description)
  set(${var}
      ""
      CACHE STRING "${description} (empty: ${derived})")
  if("${${var}}" STREQUAL "")
    set(${var}
        "${derived}"
        PARENT_SCOPE)
  endif()
endfunction()

packguard_default_path(PACKGUARD_DEFAULT_POLICY_PATH "${PACKGUARD_INSTALL_FULL_CONFDIR}/policy.toml"
                       "Default policy file consulted when --policy is not given")
# Administrator rule packs (*.toml) read when --rules-dir is not given.
packguard_default_path(PACKGUARD_DEFAULT_RULES_DIR "${PACKGUARD_INSTALL_FULL_CONFDIR}/rules.d"
                       "Directory of administrator TOML rule packs consulted when --rules-dir is not given")
# Phase 5A: hash-pinned exceptions kept apart from the policy.
packguard_default_path(PACKGUARD_DEFAULT_ALLOWLIST_PATH "${PACKGUARD_INSTALL_FULL_CONFDIR}/allowlist.toml"
                       "Default allowlist file consulted when --allowlist is not given")
# Phase 5A: package caches and the pacman database used by scan-hook. These
# belong to the package managers, not to PackGuard, so they do not follow
# PackGuard's install prefix.
set(PACKGUARD_DEFAULT_APT_CACHE_DIR
    "/var/cache/apt/archives"
    CACHE STRING "APT archive cache searched for installed baselines (scan-hook --apt)")
set(PACKGUARD_DEFAULT_PACMAN_CACHE_DIR
    "/var/cache/pacman/pkg"
    CACHE STRING "pacman package cache searched by scan-hook --pacman")
set(PACKGUARD_DEFAULT_PACMAN_DBPATH
    "/var/lib/pacman"
    CACHE STRING "pacman database directory (installed versions in <dbpath>/local)")

# The paths are compiled into C++ string literals, written into hook
# templates (APT takes the hook's first word as the key of its protocol
# version) and run as root, so they must be absolute and plain: no quotes,
# backslashes, spaces, control characters or '..' components.
foreach(
  _pg_path_var
  PACKGUARD_DEFAULT_POLICY_PATH
  PACKGUARD_DEFAULT_RULES_DIR
  PACKGUARD_DEFAULT_ALLOWLIST_PATH
  PACKGUARD_DEFAULT_APT_CACHE_DIR
  PACKGUARD_DEFAULT_PACMAN_CACHE_DIR
  PACKGUARD_DEFAULT_PACMAN_DBPATH
  PACKGUARD_INSTALL_FULL_CONFDIR
  PACKGUARD_INSTALL_FULL_PKGDATADIR
  PACKGUARD_INSTALLED_BINARY)
  if(NOT "${${_pg_path_var}}" MATCHES "^/[A-Za-z0-9._+/-]*$" OR "${${_pg_path_var}}" MATCHES
                                                                 "(^|/)\\.\\.(/|$)")
    message(FATAL_ERROR "${_pg_path_var} must be an absolute path made of [A-Za-z0-9._+/-] "
                        "without '..' components (got '${${_pg_path_var}}')")
  endif()
endforeach()
foreach(_pg_pair "PACKGUARD_DEFAULT_POLICY_PATH;${PACKGUARD_INSTALL_FULL_CONFDIR}/policy.toml"
                 "PACKGUARD_DEFAULT_ALLOWLIST_PATH;${PACKGUARD_INSTALL_FULL_CONFDIR}/allowlist.toml"
                 "PACKGUARD_DEFAULT_RULES_DIR;${PACKGUARD_INSTALL_FULL_CONFDIR}/rules.d")
  list(GET _pg_pair 0 _pg_var)
  list(GET _pg_pair 1 _pg_installed)
  if(NOT "${${_pg_var}}" STREQUAL "${_pg_installed}")
    message(WARNING "${_pg_var} is '${${_pg_var}}', but 'cmake --install' puts that file at "
                    "'${_pg_installed}': the installed copy is not read by default")
  endif()
endforeach()
configure_file("${PROJECT_SOURCE_DIR}/include/packguard/version.hpp.in"
               "${PACKGUARD_GENERATED_INCLUDE_DIR}/packguard/version.hpp" @ONLY)

# The default rule pack is compiled into the binary, so script analysis can
# never silently lose its rules because a data file is missing or replaced.
set(PACKGUARD_DEFAULT_RULES_FILE "${PROJECT_SOURCE_DIR}/rules/default/ast_rules.toml")
set(PACKGUARD_EMBEDDED_RULES_SOURCE "${PROJECT_BINARY_DIR}/generated/src/default_rules.cpp")
add_custom_command(
  OUTPUT "${PACKGUARD_EMBEDDED_RULES_SOURCE}"
  COMMAND ${CMAKE_COMMAND} "-DINPUT=${PACKGUARD_DEFAULT_RULES_FILE}"
          "-DOUTPUT=${PACKGUARD_EMBEDDED_RULES_SOURCE}" -P "${PROJECT_SOURCE_DIR}/cmake/EmbedRules.cmake"
  DEPENDS "${PACKGUARD_DEFAULT_RULES_FILE}" "${PROJECT_SOURCE_DIR}/cmake/EmbedRules.cmake"
  COMMENT "Embedding the default script rule pack"
  VERBATIM)

# ---------------------------------------------------------------------------
# Core library (everything except main) — shared by the CLI, tests and fuzzers
# ---------------------------------------------------------------------------
add_library(
  packguard_lib STATIC
  src/core/result.cpp
  src/core/finding.cpp
  src/core/exit_codes.cpp
  src/core/sha256.cpp
  src/core/unique_fd.cpp
  src/core/file_io.cpp
  src/core/artifact.cpp
  src/rules/policy.cpp
  src/rules/policy_loader.cpp
  src/rules/allowlist.cpp
  src/rules/scorer.cpp
  src/rules/rule_pack.cpp
  src/rules/bounded_regex.cpp
  src/rules/toml_rule_loader.cpp
  "${PACKGUARD_EMBEDDED_RULES_SOURCE}"
  src/sandbox/privdrop.cpp
  src/ingestion/manifest.cpp
  src/ingestion/magic_bytes.cpp
  src/ingestion/archive_reader.cpp
  src/ingestion/ingest_common.cpp
  src/ingestion/deb_reader.cpp
  src/ingestion/arch_reader.cpp
  src/ingestion/pkgbuild_reader.cpp
  src/ingestion/metadata_parsers.cpp
  src/ingestion/blob_store.cpp
  src/ingestion/file_capability.cpp
  src/analyzers/container_analyzer.cpp
  src/analyzers/bash_ast.cpp
  src/analyzers/bash_rewrite.cpp
  src/analyzers/text_scan.cpp
  src/analyzers/shell_flow.cpp
  src/analyzers/shell_kept.cpp
  src/analyzers/shell_model.cpp
  src/analyzers/ast_analyzer.cpp
  src/analyzers/finding_budget.cpp
  src/analyzers/elf_analyzer.cpp
  src/analyzers/fs_analyzer.cpp
  src/analyzers/autorun_formats.cpp
  src/analyzers/autorun_scan.cpp
  src/analyzers/perl_lexer.cpp
  src/analyzers/perl_analyzer.cpp
  src/sandbox/cancellation.cpp
  src/sandbox/ipc_frames.cpp
  src/sandbox/ipc_codec.cpp
  src/sandbox/rlimits.cpp
  src/sandbox/namespaces.cpp
  src/sandbox/landlock.cpp
  src/sandbox/seccomp.cpp
  src/sandbox/workspace.cpp
  src/sandbox/sandbox_setup.cpp
  src/sandbox/worker_stderr.cpp
  src/sandbox/worker_manager.cpp
  src/sandbox/worker_roles.cpp
  src/sandbox/backend.cpp
  src/diff/version_compare.cpp
  src/diff/diff_engine.cpp
  src/reporting/sanitize.cpp
  src/reporting/terminal_reporter.cpp
  src/reporting/json_reporter.cpp
  src/reporting/sarif_reporter.cpp
  src/orchestrator/pipeline.cpp
  src/orchestrator/hook_input.cpp
  src/orchestrator/package_cache.cpp
  src/orchestrator/hook_decision.cpp
  src/cli/cli_support.cpp
  src/cli/scan_hook.cpp
  src/cli/cli.cpp)
add_library(packguard::lib ALIAS packguard_lib)

target_include_directories(
  packguard_lib
  PUBLIC "${PROJECT_SOURCE_DIR}/include" "${PACKGUARD_GENERATED_INCLUDE_DIR}"
  PRIVATE "${PROJECT_SOURCE_DIR}/src")

target_link_libraries(
  packguard_lib
  PUBLIC OpenSSL::Crypto nlohmann_json::nlohmann_json packguard::tomlplusplus packguard::tree_sitter
  PRIVATE packguard::cli11 LibArchive::LibArchive packguard::seccomp packguard::tree_sitter_bash
          packguard::pcre2 packguard::libelf packguard_build_options)
if(PACKGUARD_TS_HAVE_PARSE_WITH_OPTIONS)
  target_compile_definitions(packguard_lib PRIVATE PACKGUARD_TS_HAVE_PARSE_WITH_OPTIONS=1)
endif()
if(PACKGUARD_CLI11_HAS_FOOTER_FORMATTING)
  target_compile_definitions(packguard_lib PRIVATE PACKGUARD_CLI11_HAS_FOOTER_FORMATTING=1)
endif()
target_compile_definitions(
  packguard_lib PRIVATE "PACKGUARD_TREE_SITTER_BASH_SOURCE=\"${PACKGUARD_TREE_SITTER_BASH_SOURCE}\"")

add_executable(packguard src/main.cpp)
target_include_directories(packguard PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(packguard PRIVATE packguard_lib packguard_build_options)

# ---------------------------------------------------------------------------
# Install (GNUInstallDirs layout, configured hook templates, manual pages,
# shell completions): see cmake/PackGuardInstall.cmake
# ---------------------------------------------------------------------------
include(PackGuardInstall)

# ---------------------------------------------------------------------------
# Tests and fuzzers
# ---------------------------------------------------------------------------
if(PACKGUARD_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

if(PACKGUARD_BUILD_FUZZERS)
  add_subdirectory(fuzz)
endif()

message(STATUS "PackGuard ${PROJECT_VERSION}: build type=${CMAKE_BUILD_TYPE}, "
               "sanitizers=${PACKGUARD_ENABLE_SANITIZERS}, hardening=${PACKGUARD_ENABLE_HARDENING}, "
               "tests=${PACKGUARD_BUILD_TESTS}, fuzzers=${PACKGUARD_BUILD_FUZZERS}, "
               "tree-sitter-bash=${PACKGUARD_TREE_SITTER_BASH_SOURCE}, "
               "release flags=${CMAKE_CXX_FLAGS_RELEASE}, prefix=${CMAKE_INSTALL_PREFIX}, "
               "policy=${PACKGUARD_DEFAULT_POLICY_PATH}")
