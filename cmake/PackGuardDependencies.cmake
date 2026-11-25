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
#   Catch2 3       BSL-1.0      catch2                  catch2   (tests only)
#
# All of the above are compatible with GPL-3.0-or-later.

find_package(PkgConfig QUIET)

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
  message(STATUS "Found CLI11 (CMake config): ${CLI11_VERSION}")
else()
  if(NOT PkgConfig_FOUND)
    message(FATAL_ERROR "CLI11 not found (no CMake config and pkg-config is unavailable)")
  endif()
  pkg_check_modules(PG_CLI11 REQUIRED IMPORTED_TARGET CLI11>=2.0)
  add_library(packguard::cli11 ALIAS PkgConfig::PG_CLI11)
  message(STATUS "Found CLI11 (pkg-config): ${PG_CLI11_VERSION}")
endif()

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

# --- Catch2 v3 (tests only) -------------------------------------------------
if(PACKGUARD_BUILD_TESTS)
  find_package(Catch2 3 REQUIRED)
endif()
