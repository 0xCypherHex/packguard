# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors

include(Catch)

# ---------------------------------------------------------------------------
# Unit tests (Catch2 v3)
# ---------------------------------------------------------------------------
add_executable(
  packguard_unit_tests
  unit/test_result.cpp
  unit/test_core.cpp
  unit/test_sha256.cpp
  unit/test_policy_loader.cpp
  unit/test_allowlist.cpp
  unit/test_scorer.cpp
  unit/test_reporters.cpp
  unit/test_pipeline.cpp
  unit/test_hook_input.cpp
  unit/test_privdrop.cpp)

target_compile_definitions(packguard_unit_tests
                           PRIVATE PACKGUARD_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
target_link_libraries(packguard_unit_tests PRIVATE packguard_lib Catch2::Catch2WithMain
                                                   packguard_build_options)

catch_discover_tests(
  packguard_unit_tests
  TEST_PREFIX "unit."
  DISCOVERY_MODE PRE_TEST
  PROPERTIES ENVIRONMENT "NO_COLOR=1")

# ---------------------------------------------------------------------------
# CLI tests: exact exit codes of the installed binary
# ---------------------------------------------------------------------------
set(PG_FIXTURES "${CMAKE_CURRENT_BINARY_DIR}/fixtures")
file(MAKE_DIRECTORY "${PG_FIXTURES}/pkgbuild")
file(WRITE "${PG_FIXTURES}/demo_1.0_amd64.deb" "!<arch>\n")
file(WRITE "${PG_FIXTURES}/demo_1.1_amd64.deb" "!<arch>\nnew\n")
file(WRITE "${PG_FIXTURES}/demo-1.0-1-x86_64.pkg.tar.zst" "")
file(WRITE "${PG_FIXTURES}/notes.txt" "not a package\n")
file(WRITE "${PG_FIXTURES}/pkgbuild/PKGBUILD" "pkgname=demo\npkgver=1.0\npkgrel=1\n")
file(WRITE "${PG_FIXTURES}/apt_v1.txt" "${PG_FIXTURES}/demo_1.0_amd64.deb\n")
file(WRITE "${PG_FIXTURES}/apt_empty.txt" "")
file(WRITE "${PG_FIXTURES}/apt_bad.txt" "relative.deb\n")
file(WRITE "${PG_FIXTURES}/pacman_names.txt" "linux\n")

set(PG_EXPECT "${CMAKE_CURRENT_SOURCE_DIR}/cli/expect_exit.cmake")
set(PG_DATA "${CMAKE_CURRENT_SOURCE_DIR}/data")

# packguard_cli_test(<name> <expected-exit> [STDIN <file>] [STDOUT_REGEX <re>] ARGS <args...>)
function(packguard_cli_test name expected)
  cmake_parse_arguments(PARSE_ARGV 2 T "" "STDIN;STDOUT_REGEX;STDERR_REGEX" "ARGS")
  string(REPLACE ";" "|" joined_args "${T_ARGS}")
  add_test(
    NAME "cli.${name}"
    COMMAND
      ${CMAKE_COMMAND} "-DPACKGUARD=$<TARGET_FILE:packguard>" "-DEXPECTED=${expected}"
      "-DARGS=${joined_args}" "-DSTDIN=${T_STDIN}" "-DSTDOUT_REGEX=${T_STDOUT_REGEX}"
      "-DSTDERR_REGEX=${T_STDERR_REGEX}" -P "${PG_EXPECT}")
  set_tests_properties("cli.${name}" PROPERTIES ENVIRONMENT "NO_COLOR=1")
endfunction()

# --- help / version ---
packguard_cli_test(help 0 STDOUT_REGEX "verify-policy" ARGS --help)
packguard_cli_test(version 0 STDOUT_REGEX "packguard ${PROJECT_VERSION}" ARGS --version)
packguard_cli_test(scan_help 0 STDOUT_REGEX "--non-interactive" ARGS scan --help)
packguard_cli_test(no_subcommand 1 ARGS)
packguard_cli_test(unknown_flag 1 ARGS --definitely-not-a-flag)
packguard_cli_test(bad_format 1 ARGS scan --format xml "${PG_FIXTURES}/demo_1.0_amd64.deb")
packguard_cli_test(bad_profile 1 ARGS scan --profile yolo "${PG_FIXTURES}/demo_1.0_amd64.deb")

# --- verify-policy ---
packguard_cli_test(verify_shipped_policy 0 STDOUT_REGEX "policy OK"
                   ARGS verify-policy "${PROJECT_SOURCE_DIR}/config/policy.toml")
packguard_cli_test(verify_full_policy 0 STDOUT_REGEX "allowlist +2 entries"
                   ARGS verify-policy "${PG_DATA}/policy_full.toml")
packguard_cli_test(verify_malformed_policy 1 STDERR_REGEX "policy_parse_error"
                   ARGS verify-policy "${PG_DATA}/policy_malformed.toml")
packguard_cli_test(verify_unknown_key_policy 1 STDERR_REGEX "policy_unknown_key"
                   ARGS verify-policy "${PG_DATA}/policy_unknown_key.toml")
packguard_cli_test(verify_short_hash_policy 1 STDERR_REGEX "64 hexadecimal"
                   ARGS verify-policy "${PG_DATA}/policy_short_hash.toml")
packguard_cli_test(verify_missing_policy 1 ARGS verify-policy "${PG_DATA}/does-not-exist.toml")

# --- scan pipeline: fails closed without an analysis backend ---
packguard_cli_test(scan_deb_fails_closed 2 STDERR_REGEX "internal_analyzer_unavailable"
                   ARGS scan --non-interactive "${PG_FIXTURES}/demo_1.0_amd64.deb")
packguard_cli_test(scan_arch_fails_closed 2
                   ARGS scan "${PG_FIXTURES}/demo-1.0-1-x86_64.pkg.tar.zst")
packguard_cli_test(scan_json_error_document 2 STDOUT_REGEX "\"status\": \"error\""
                   ARGS scan --format json "${PG_FIXTURES}/demo_1.0_amd64.deb")
packguard_cli_test(scan_sarif_error_document 2 STDOUT_REGEX "\"executionSuccessful\": false"
                   ARGS scan --format sarif "${PG_FIXTURES}/demo_1.0_amd64.deb")
packguard_cli_test(scan_missing_file 1 ARGS scan "${PG_FIXTURES}/missing.deb")
packguard_cli_test(scan_unsupported_file 1 ARGS scan "${PG_FIXTURES}/notes.txt")
packguard_cli_test(scan_bad_policy 1 ARGS scan --policy "${PG_DATA}/policy_malformed.toml"
                                          "${PG_FIXTURES}/demo_1.0_amd64.deb")
packguard_cli_test(scan_pkgbuild_fails_closed 2 ARGS scan-pkgbuild "${PG_FIXTURES}/pkgbuild")
packguard_cli_test(scan_pkgbuild_missing 1 ARGS scan-pkgbuild "${PG_FIXTURES}")
packguard_cli_test(diff_fails_closed 2 ARGS diff "${PG_FIXTURES}/demo_1.0_amd64.deb"
                                            "${PG_FIXTURES}/demo_1.1_amd64.deb")
packguard_cli_test(diff_mixed_kinds 1 ARGS diff "${PG_FIXTURES}/demo_1.0_amd64.deb"
                                           "${PG_FIXTURES}/demo-1.0-1-x86_64.pkg.tar.zst")

# --- scan-hook ---
packguard_cli_test(hook_requires_flavor 1 STDIN "${PG_FIXTURES}/apt_v1.txt" ARGS scan-hook)
packguard_cli_test(hook_flavors_exclusive 1 STDIN "${PG_FIXTURES}/apt_v1.txt"
                   ARGS scan-hook --apt --pacman)
packguard_cli_test(hook_apt_fails_closed 2 STDIN "${PG_FIXTURES}/apt_v1.txt"
                   ARGS scan-hook --apt --only-third-party)
packguard_cli_test(hook_apt_empty 0 STDIN "${PG_FIXTURES}/apt_empty.txt" ARGS scan-hook --apt)
packguard_cli_test(hook_apt_bad_input 1 STDIN "${PG_FIXTURES}/apt_bad.txt" ARGS scan-hook --apt)
packguard_cli_test(hook_pacman_names_unverifiable 1 STDIN "${PG_FIXTURES}/pacman_names.txt"
                   ARGS scan-hook --pacman)
