# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors

cmake_minimum_required(VERSION 3.22)

project(
  packguard
  VERSION 0.1.0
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
# Distribution packages configure with -DCMAKE_INSTALL_PREFIX=/usr, which makes
# GNUInstallDirs install config/policy.toml to exactly this path.
set(PACKGUARD_DEFAULT_POLICY_PATH
    "/etc/packguard/policy.toml"
    CACHE STRING "Default policy file consulted when --policy is not given")
configure_file("${PROJECT_SOURCE_DIR}/include/packguard/version.hpp.in"
               "${PACKGUARD_GENERATED_INCLUDE_DIR}/packguard/version.hpp" @ONLY)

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
  src/analyzers/container_analyzer.cpp
  src/sandbox/cancellation.cpp
  src/sandbox/ipc_frames.cpp
  src/sandbox/ipc_codec.cpp
  src/sandbox/rlimits.cpp
  src/sandbox/namespaces.cpp
  src/sandbox/landlock.cpp
  src/sandbox/seccomp.cpp
  src/sandbox/workspace.cpp
  src/sandbox/sandbox_setup.cpp
  src/sandbox/worker_manager.cpp
  src/sandbox/worker_roles.cpp
  src/sandbox/backend.cpp
  src/reporting/sanitize.cpp
  src/reporting/terminal_reporter.cpp
  src/reporting/json_reporter.cpp
  src/reporting/sarif_reporter.cpp
  src/orchestrator/pipeline.cpp
  src/orchestrator/hook_input.cpp
  src/cli/cli.cpp)
add_library(packguard::lib ALIAS packguard_lib)

target_include_directories(
  packguard_lib
  PUBLIC "${PROJECT_SOURCE_DIR}/include" "${PACKGUARD_GENERATED_INCLUDE_DIR}"
  PRIVATE "${PROJECT_SOURCE_DIR}/src")

target_link_libraries(
  packguard_lib
  PUBLIC OpenSSL::Crypto nlohmann_json::nlohmann_json packguard::tomlplusplus
  PRIVATE packguard::cli11 LibArchive::LibArchive packguard::seccomp packguard_build_options)

add_executable(packguard src/main.cpp)
target_include_directories(packguard PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(packguard PRIVATE packguard_lib packguard_build_options)

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------
install(TARGETS packguard RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(
  FILES config/policy.toml
  DESTINATION ${CMAKE_INSTALL_FULL_SYSCONFDIR}/packguard
  PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ WORLD_READ)
install(FILES schema/report-1.0.schema.json DESTINATION ${CMAKE_INSTALL_DATADIR}/packguard/schema)
install(FILES COPYING README.md SECURITY.md DESTINATION ${CMAKE_INSTALL_DOCDIR})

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
               "tests=${PACKGUARD_BUILD_TESTS}, fuzzers=${PACKGUARD_BUILD_FUZZERS}")
