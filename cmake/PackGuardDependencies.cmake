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

# --- Catch2 v3 (tests only) -------------------------------------------------
if(PACKGUARD_BUILD_TESTS)
  find_package(Catch2 3 REQUIRED)
endif()
