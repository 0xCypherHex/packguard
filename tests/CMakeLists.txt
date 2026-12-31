# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors

include(Catch)

# CMake >= 3.31: an empty keyword value (e.g. STDERR_REGEX "") sets the
# variable to "" instead of unsetting it. Both mean "no regex" here; opting
# in keeps CMake 4 from warning once per CLI test.
if(POLICY CMP0174)
  cmake_policy(SET CMP0174 NEW)
endif()

# ---------------------------------------------------------------------------
# Reproducible synthetic adversarial corpus (see corpus/README.md)
# ---------------------------------------------------------------------------
add_library(packguard_corpus STATIC corpus/corpus_builder.cpp)
target_include_directories(packguard_corpus PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/corpus")
target_link_libraries(packguard_corpus PRIVATE LibArchive::LibArchive packguard_build_options)

add_executable(packguard_corpus_gen corpus/generate_corpus.cpp)
# packguard_lib: SHA-256 of script members for the generated allowlist policy.
target_link_libraries(packguard_corpus_gen PRIVATE packguard_corpus packguard_lib
                                                   packguard_build_options)

set(PG_CORPUS "${CMAKE_CURRENT_BINARY_DIR}/corpus-fixtures")
add_custom_command(
  OUTPUT "${PG_CORPUS}/.stamp"
  COMMAND packguard_corpus_gen "${PG_CORPUS}"
  DEPENDS packguard_corpus_gen
  COMMENT "Generating the synthetic adversarial corpus"
  VERBATIM)
add_custom_target(packguard_corpus_fixtures ALL DEPENDS "${PG_CORPUS}/.stamp")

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
  unit/test_privdrop.cpp
  unit/test_magic_bytes.cpp
  unit/test_manifest.cpp
  unit/test_ingestion.cpp
  unit/test_container_analyzer.cpp
  unit/test_ipc.cpp
  unit/test_sandbox_primitives.cpp
  # Phase 3: AST script analyzer and declarative rules
  unit/test_bash_ast.cpp
  unit/test_text_scan.cpp
  unit/test_shell_model.cpp
  unit/test_shell_flow.cpp
  unit/test_shell_kept.cpp
  unit/test_shell_reading.cpp
  unit/test_shell_values.cpp
  unit/test_written_code.cpp
  unit/test_ast_analyzer.cpp
  unit/test_rule_pack.cpp
  # Phase 4A: ELF, filesystem, capability and supply-chain analyzers
  unit/test_elf_analyzer.cpp
  unit/test_fs_analyzer.cpp
  unit/test_autorun.cpp
  unit/test_phase4_plumbing.cpp
  # Phase 4B: Perl maintainer script analyzer
  unit/test_perl_analyzer.cpp
  # Phase 4C: packguard diff (diff engine, reporters, plumbing)
  unit/test_diff_engine.cpp
  unit/test_diff_reporters.cpp
  unit/test_diff_plumbing.cpp
  # Phase 5A: worker stderr capture, hook protocol, package caches, hook
  # decisions, the separate allowlist file and the hook templates
  unit/test_worker_stderr.cpp
  unit/test_hook_protocol.cpp
  unit/test_package_cache.cpp
  unit/test_hook_decision.cpp
  unit/test_allowlist_file.cpp
  unit/test_hook_templates.cpp
  unit/test_hook_config.cpp
  unit/test_upgrade_pipeline.cpp
  # Phase 5B: v1.0.0 interface freeze, release metadata, install defaults
  unit/test_release_freeze.cpp
  unit/test_install_defaults.cpp
  # 1.0.1: site examples and release notes
  unit/test_site_examples.cpp
  # 1.0.2: the APT hook must run before every other DPkg::Pre-Install-Pkgs command
  unit/test_hook_order.cpp
  # Exit-code normalisation: a failure is never reported as CTest's skip code 4.
  unit/catch_main.cpp)

target_compile_definitions(packguard_unit_tests
                           PRIVATE PACKGUARD_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
# Phase 5B: the configured install layout (test_install_defaults.cpp).
if(PACKGUARD_DEFAULT_POLICY_PATH STREQUAL "${PACKGUARD_INSTALL_FULL_CONFDIR}/policy.toml"
   AND PACKGUARD_DEFAULT_ALLOWLIST_PATH STREQUAL "${PACKGUARD_INSTALL_FULL_CONFDIR}/allowlist.toml"
   AND PACKGUARD_DEFAULT_RULES_DIR STREQUAL "${PACKGUARD_INSTALL_FULL_CONFDIR}/rules.d")
  set(_pg_defaults_overridden 0)
else()
  set(_pg_defaults_overridden 1)
endif()
target_compile_definitions(
  packguard_unit_tests
  PRIVATE PACKGUARD_TEST_INSTALL_PREFIX="${CMAKE_INSTALL_PREFIX}"
          PACKGUARD_TEST_INSTALL_FULL_CONFDIR="${PACKGUARD_INSTALL_FULL_CONFDIR}"
          PACKGUARD_TEST_INSTALL_FULL_PKGDATADIR="${PACKGUARD_INSTALL_FULL_PKGDATADIR}"
          PACKGUARD_TEST_DEFAULTS_OVERRIDDEN="${_pg_defaults_overridden}")
# Phase 5A: the hook's configuration resolution (src/cli/cli_support.hpp).
target_include_directories(packguard_unit_tests PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(packguard_unit_tests PRIVATE packguard_lib packguard_corpus Catch2::Catch2
                                                   packguard_build_options)

catch_discover_tests(
  packguard_unit_tests
  TEST_PREFIX "unit."
  DISCOVERY_MODE PRE_TEST
  # Catch2 exits with 4 when a test SKIPs (e.g. root-only privilege-drop tests
  # run unprivileged). Catch2 >= 3.5 adds this itself; older releases do not.
  PROPERTIES ENVIRONMENT "NO_COLOR=1" SKIP_RETURN_CODE 4)

# Developer tool (never installed): runs the script analyzer WITHOUT the
# sandbox over script files; used for false-positive sweeps (see
# tests/corpus/README.md).
add_executable(packguard_script_probe tools/script_probe.cpp)
target_link_libraries(packguard_script_probe PRIVATE packguard_lib packguard_build_options)
# Phase 4A: the same for the ELF hardening analyzer (false-positive sweeps
# over a trusted system's binaries).
add_executable(packguard_elf_probe tools/elf_probe.cpp)
target_link_libraries(packguard_elf_probe PRIVATE packguard_lib packguard_build_options)

# ---------------------------------------------------------------------------
# Integration tests: real sandboxed workers (fork, namespaces, Landlock,
# seccomp), the backend over the adversarial corpus, and the pipeline.
# ---------------------------------------------------------------------------
add_executable(
  packguard_integration_tests
  integration/test_isolation_primitives.cpp
  integration/test_worker_manager.cpp
  integration/test_backend.cpp
  # Phase 4C: packguard diff end to end
  integration/test_diff.cpp
  # Phase 5A: worker stderr capture with real workers; hooks end to end
  integration/test_worker_stderr.cpp
  integration/test_hooks.cpp
  unit/catch_main.cpp)
target_include_directories(packguard_integration_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/unit")
target_compile_definitions(packguard_integration_tests
                           PRIVATE PACKGUARD_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
target_link_libraries(packguard_integration_tests PRIVATE packguard_lib packguard_corpus
                                                          Catch2::Catch2 packguard_build_options)
# openpty() (Phase 5A prompt tests): in libc since glibc 2.34, libutil before.
include(CheckSymbolExists)
check_symbol_exists(openpty "pty.h" PACKGUARD_LIBC_HAS_OPENPTY)
if(NOT PACKGUARD_LIBC_HAS_OPENPTY)
  target_link_libraries(packguard_integration_tests PRIVATE util)
endif()
catch_discover_tests(
  packguard_integration_tests
  TEST_PREFIX "integration."
  DISCOVERY_MODE PRE_TEST
  # Catch2 exits with 4 when a test SKIPs (e.g. a kernel without Landlock).
  PROPERTIES ENVIRONMENT "NO_COLOR=1" TIMEOUT 300 SKIP_RETURN_CODE 4)

# Running the suite as root drops worker privileges to the dedicated account,
# exactly as in production. The corpus tests use a policy with the nobody
# fallback; the Phase 1 CLI tests use the default policy and therefore need
# the account (Debian: adduser --system --group --no-create-home _packguard).
execute_process(COMMAND id -u OUTPUT_VARIABLE _pg_uid OUTPUT_STRIP_TRAILING_WHITESPACE)
if(_pg_uid STREQUAL "0")
  execute_process(COMMAND getent passwd _packguard RESULT_VARIABLE _pg_has_user OUTPUT_QUIET)
  if(NOT _pg_has_user EQUAL 0)
    message(WARNING "Tests are configured as root but the '_packguard' account does not exist; "
                    "scans with the default policy will fail closed with sandbox_user_not_found.")
  endif()
endif()

# ---------------------------------------------------------------------------
# CLI tests: exact exit codes of the installed binary
# ---------------------------------------------------------------------------
set(PG_FIXTURES "${CMAKE_CURRENT_BINARY_DIR}/fixtures")
file(MAKE_DIRECTORY "${PG_FIXTURES}/pkgbuild")
file(WRITE "${PG_FIXTURES}/demo_1.0_amd64.deb" "!<arch>\n")
file(WRITE "${PG_FIXTURES}/demo_1.1_amd64.deb" "!<arch>\nnew\n")
file(WRITE "${PG_FIXTURES}/demo-1.0-1-x86_64.pkg.tar.zst" "")
file(WRITE "${PG_FIXTURES}/notes.txt" "not a package\n")
# Phase 3 analyses PKGBUILDs; an unterminated `if` keeps this one
# unanalysable, so scan-pkgbuild still fails closed through the coverage gate.
file(WRITE "${PG_FIXTURES}/pkgbuild/PKGBUILD"
     "pkgname=demo\npkgver=1.0\npkgrel=1\nbuild() {\n  if true; then\n    make\n}\n")
file(WRITE "${PG_FIXTURES}/apt_v1.txt" "${PG_FIXTURES}/demo_1.0_amd64.deb\n")
file(WRITE "${PG_FIXTURES}/apt_empty.txt" "")
file(WRITE "${PG_FIXTURES}/apt_bad.txt" "relative.deb\n")
file(WRITE "${PG_FIXTURES}/pacman_names.txt" "linux\n")

set(PG_EXPECT "${CMAKE_CURRENT_SOURCE_DIR}/cli/expect_exit.cmake")
set(PG_DATA "${CMAKE_CURRENT_SOURCE_DIR}/data")

# 1.0.1: the CLI tests are hermetic. Without --policy, --allowlist or
# --rules-dir, packguard reads the system configuration under the install
# prefix (/etc/packguard for a distribution build). On a host where PackGuard
# is already installed that configuration either cannot be read by the build
# user (the packages install rules.d as root:_packguard 0750, so every scan
# exited 1) or, as root, adds the site's rule packs and allowlist to every
# test. packguard_cli_test() therefore passes each option a test leaves out,
# right after the subcommand: the built-in defaults as a file, an empty
# allowlist and an empty rules directory. Tests that pass an option keep
# their own value. cli.hermetic_configuration checks every registered command.
set(PG_HERMETIC_POLICY "${PG_DATA}/policy_builtin_defaults.toml")
set(PG_HERMETIC_ALLOWLIST "${PG_DATA}/allowlist_empty.toml")
set(PG_HERMETIC_RULES "${CMAKE_CURRENT_BINARY_DIR}/rules-none")
# Fixed modes: as root, the loader refuses group- or world-writable directories.
file(MAKE_DIRECTORY "${PG_HERMETIC_RULES}")
file(CHMOD "${PG_HERMETIC_RULES}" DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE
     GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
# Subcommands that read the configuration, and which options each accepts.
set(PG_CONFIG_SUBCOMMANDS scan scan-pkgbuild diff scan-hook verify-rules)

# packguard_cli_test(<name> <expected-exit> [STDIN <file>] [STDOUT_REGEX <re>]
#                    [RUNNER <program>] ARGS <args...>)
# RUNNER (Phase 5A) runs another program than packguard with ARGS, e.g. the
# fake pacman parent of a hook.
function(packguard_cli_test name expected)
  cmake_parse_arguments(PARSE_ARGV 2 T "" "STDIN;STDOUT_REGEX;STDERR_REGEX;RUNNER" "ARGS")
  set(subcommand_at -1)
  set(i 0)
  foreach(arg IN LISTS T_ARGS)
    if(arg IN_LIST PG_CONFIG_SUBCOMMANDS)
      set(subcommand_at ${i})
      break()
    endif()
    math(EXPR i "${i} + 1")
  endforeach()
  if(subcommand_at GREATER -1 AND NOT "--help" IN_LIST T_ARGS)
    list(GET T_ARGS ${subcommand_at} subcommand)
    set(hermetic "")
    if(NOT subcommand STREQUAL "verify-rules")
      if(NOT "--policy" IN_LIST T_ARGS)
        list(APPEND hermetic --policy "${PG_HERMETIC_POLICY}")
      endif()
      if(NOT "--allowlist" IN_LIST T_ARGS)
        list(APPEND hermetic --allowlist "${PG_HERMETIC_ALLOWLIST}")
      endif()
    endif()
    if(NOT "--rules-dir" IN_LIST T_ARGS)
      list(APPEND hermetic --rules-dir "${PG_HERMETIC_RULES}")
    endif()
    if(hermetic)
      math(EXPR insert_at "${subcommand_at} + 1")
      list(INSERT T_ARGS ${insert_at} ${hermetic})
    endif()
  endif()
  string(REPLACE ";" "|" joined_args "${T_ARGS}")
  if(NOT T_RUNNER)
    set(T_RUNNER "$<TARGET_FILE:packguard>")
  endif()
  add_test(
    NAME "cli.${name}"
    COMMAND
      ${CMAKE_COMMAND} "-DPACKGUARD=${T_RUNNER}" "-DEXPECTED=${expected}"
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
# Phase 2: the fixture ("!<arch>\n", no members) is now really parsed by the
# sandboxed ingestion worker and rejected as malformed (still exit 2).
packguard_cli_test(scan_deb_fails_closed 2 STDERR_REGEX "container_malformed"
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

# --- Phase 2: adversarial corpus through the sandboxed backend ---------------
set(PG_SANDBOX_POLICY "${PG_DATA}/policy_sandbox.toml")
# packguard_corpus_test(<name> <expected-exit> <fixture> [STDOUT_REGEX re] [STDERR_REGEX re] [EXTRA args...])
function(packguard_corpus_test name expected fixture)
  cmake_parse_arguments(PARSE_ARGV 3 T "" "STDOUT_REGEX;STDERR_REGEX;CMD" "EXTRA")
  if(NOT T_CMD)
    set(T_CMD scan)
  endif()
  packguard_cli_test(
    "corpus.${name}" ${expected} STDOUT_REGEX "${T_STDOUT_REGEX}" STDERR_REGEX "${T_STDERR_REGEX}"
    ARGS ${T_CMD} --non-interactive --policy "${PG_SANDBOX_POLICY}" ${T_EXTRA} "${PG_CORPUS}/${fixture}")
  set_tests_properties("cli.corpus.${name}" PROPERTIES DEPENDS "" REQUIRED_FILES
                                                       "${PG_CORPUS}/.stamp")
endfunction()

packguard_corpus_test(clean_deb 0 clean.deb STDOUT_REGEX "VERDICT: ALLOW")
packguard_corpus_test(clean_zstd_deb 0 clean-zstd.deb)
packguard_corpus_test(clean_gzip_deb 0 clean-gzip.deb)
packguard_corpus_test(clean_arch_zst 0 clean.pkg.tar.zst STDOUT_REGEX "Package +packguard-fixture")
packguard_corpus_test(clean_arch_xz 0 clean.pkg.tar.xz)
packguard_corpus_test(clean_arch_gz 0 clean.pkg.tar.gz)
packguard_corpus_test(clean_arch_uncompressed 0 clean.pkg.tar)
packguard_corpus_test(zipslip_deb 30 zipslip.deb STDOUT_REGEX "CONT-ZIPSLIP-001")
packguard_corpus_test(zipslip_arch 30 zipslip.pkg.tar.zst STDOUT_REGEX "CONT-ZIPSLIP-001")
packguard_corpus_test(shadow_deb 30 shadow.deb STDOUT_REGEX "CONT-SHADOW-001")
packguard_corpus_test(shadow_arch 30 shadow.pkg.tar.zst STDOUT_REGEX "CONT-SHADOW-001")
packguard_corpus_test(device_deb 30 device.deb STDOUT_REGEX "CONT-DEV-001")
packguard_corpus_test(device_arch 30 device.pkg.tar.zst STDOUT_REGEX "CONT-DEV-001")
packguard_corpus_test(disguised_elf_deb 20 disguised-elf.deb STDOUT_REGEX "CONT-MAGIC-001")
packguard_corpus_test(disguised_elf_arch 20 disguised-elf.pkg.tar.zst STDOUT_REGEX "CONT-MAGIC-001")
packguard_corpus_test(polyglot_deb 20 polyglot.deb STDOUT_REGEX "CONT-POLYGLOT-001")
packguard_corpus_test(mislabeled_arch 20 mislabeled.pkg.tar.zst STDOUT_REGEX "CONT-MAGIC-001")
packguard_corpus_test(bomb_deb 2 bomb.deb STDERR_REGEX "CONT-BOMB-001")
packguard_corpus_test(bomb_arch 2 bomb.pkg.tar.zst STDERR_REGEX "container_decompression_bomb")
packguard_corpus_test(elf_named_deb 2 elf-named.deb STDERR_REGEX "CONT-MAGIC-001")
# Phase 3: postinst.deb and install.pkg.tar.zst carry trivial scripts that the
# AST analyzer now covers (clean). The gate is exercised with content that
# stays unanalysable: a Perl maintainer script and a symlinked .INSTALL.
packguard_corpus_test(postinst_analyzed 0 postinst.deb STDOUT_REGEX "VERDICT: ALLOW")
packguard_corpus_test(install_analyzed 0 install.pkg.tar.zst STDOUT_REGEX "VERDICT: ALLOW")
packguard_corpus_test(postinst_gate 2 postinst-perl.deb STDERR_REGEX "control/postinst.*perl")
packguard_corpus_test(install_gate 2 install-symlink.pkg.tar.zst
                      STDERR_REGEX "internal_analyzer_unavailable")
packguard_corpus_test(json_findings 30 zipslip.deb EXTRA --format json
                      STDOUT_REGEX "\"rule_id\": \"CONT-ZIPSLIP-001\"")
packguard_corpus_test(sarif_findings 20 disguised-elf.deb EXTRA --format sarif
                      STDOUT_REGEX "CONT-MAGIC-001")
packguard_corpus_test(json_bomb 2 bomb.pkg.tar.zst EXTRA --format json
                      STDOUT_REGEX "\"code\": \"container_decompression_bomb\"")
packguard_corpus_test(strict_profile 30 device.deb EXTRA --profile strict STDOUT_REGEX "VERDICT: BLOCK")
packguard_corpus_test(pkgbuild_clean 0 pkgbuild-clean CMD scan-pkgbuild
                      STDOUT_REGEX "VERDICT: ALLOW")
packguard_corpus_test(pkgbuild_dir_gate 2 pkgbuild-unparsable CMD scan-pkgbuild
                      STDERR_REGEX "PKGBUILD build script")
packguard_corpus_test(pkgbuild_file_gate 2 pkgbuild-unparsable/PKGBUILD CMD scan-pkgbuild
                      STDERR_REGEX "internal_analyzer_unavailable")
# Phase 3: the PKGBUILD is analysed, so the symlinked source file is reported
# as a finding (exit 30) instead of being summarised by the coverage gate.
packguard_corpus_test(pkgbuild_escape 30 pkgbuild-escape CMD scan-pkgbuild
                      STDOUT_REGEX "CONT-ZIPSLIP-001")
packguard_corpus_test(pkgbuild_symlinked 2 pkgbuild-symlinked CMD scan-pkgbuild
                      STDERR_REGEX "container_malformed")
# Phase 4C: diffs are analysed; the gate now fires when either package has
# content no analyzer verifies (here the candidate's eval-packed Perl).
packguard_cli_test(corpus.diff_gate 2 STDERR_REGEX "package diff analysis is not available"
                   ARGS diff --policy "${PG_SANDBOX_POLICY}" "${PG_CORPUS}/clean.deb"
                        "${PG_CORPUS}/postinst-perl.deb")

# --- Phase 3: AST script analysis through the sandbox ----------------------
packguard_corpus_test(script_benign_postinst 0 postinst-benign.deb STDOUT_REGEX "VERDICT: ALLOW")
packguard_corpus_test(script_benign_install 0 install-benign.pkg.tar.zst
                      STDOUT_REGEX "VERDICT: ALLOW")
packguard_corpus_test(script_benign_pkgbuild 0 pkgbuild-benign CMD scan-pkgbuild
                      STDOUT_REGEX "VERDICT: ALLOW")
packguard_corpus_test(script_varsplit 30 postinst-varsplit.deb STDOUT_REGEX "AST-NET-001")
packguard_corpus_test(script_ansic 30 postinst-ansic.deb STDOUT_REGEX "AST-NET-001")
packguard_corpus_test(script_base64 30 postinst-base64.deb STDOUT_REGEX "AST-OBF-001")
packguard_corpus_test(script_bidi 30 postinst-bidi.deb STDOUT_REGEX "AST-UNI-001")
packguard_corpus_test(script_bidi_location 30 postinst-bidi.deb EXTRA --format json
                      STDOUT_REGEX "\"column\": 30,[ \n]*\"line\": 3")
packguard_corpus_test(script_preload 30 postinst-preload.deb STDOUT_REGEX "AST-PERSIST-001")
packguard_corpus_test(script_sshkey 30 postinst-sshkey.deb STDOUT_REGEX "AST-PERSIST-009")
packguard_corpus_test(script_cron_install 20 install-cron.pkg.tar.zst STDOUT_REGEX "AST-PERSIST-003")
packguard_corpus_test(script_pkgbuild_curl 20 pkgbuild-curl CMD scan-pkgbuild
                      STDOUT_REGEX "AST-NET-001")
packguard_corpus_test(script_sarif 30 postinst-base64.deb EXTRA --format sarif
                      STDOUT_REGEX "\"ruleId\": \"AST-OBF-001\"")
# Allowlisting is bound to the SHA-256 of the postinst member, not the .deb.
packguard_cli_test(corpus.script_allowlisted_member 0 STDOUT_REGEX "AST-PERSIST-001"
                   ARGS scan --non-interactive --policy "${PG_CORPUS}/policy-allow-preload.toml"
                        "${PG_CORPUS}/postinst-preload.deb")
set_tests_properties("cli.corpus.script_allowlisted_member" PROPERTIES REQUIRED_FILES
                                                                   "${PG_CORPUS}/.stamp")

# --- Phase 3: rule packs ------------------------------------------------------
# Copied into the build tree with fixed modes: the loader refuses group- or
# world-writable rule packs when it runs as root.
file(COPY "${PG_DATA}/rules" DESTINATION "${CMAKE_CURRENT_BINARY_DIR}"
     FILE_PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ WORLD_READ
     DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE
                           WORLD_READ WORLD_EXECUTE)
set(PG_RULES "${CMAKE_CURRENT_BINARY_DIR}/rules")
packguard_cli_test(verify_rules_default 0 STDOUT_REGEX "AST-PERSIST-001" ARGS verify-rules)
packguard_cli_test(verify_rules_dir 0 STDOUT_REGEX "ORG-EXIT-001"
                   ARGS verify-rules --rules-dir "${PG_RULES}/valid")
packguard_cli_test(verify_rules_invalid 1 STDERR_REGEX "policy_invalid_value"
                   ARGS verify-rules --rules-dir "${PG_RULES}/invalid")
packguard_cli_test(verify_rules_unknown_key 1 STDERR_REGEX "policy_unknown_key"
                   ARGS verify-rules --rules-dir "${PG_RULES}/unknown_key")
packguard_cli_test(verify_rules_builtin_id 1 STDERR_REGEX "AST-NET-001"
                   ARGS verify-rules --rules-dir "${PG_RULES}/builtin_id")
packguard_cli_test(verify_rules_missing_dir 1 ARGS verify-rules --rules-dir "${PG_RULES}/absent")
packguard_corpus_test(rules_dir_custom_rule 20 postinst.deb
                      EXTRA --rules-dir "${PG_RULES}/valid" STDOUT_REGEX "ORG-EXIT-001")
packguard_corpus_test(rules_dir_invalid 1 postinst.deb
                      EXTRA --rules-dir "${PG_RULES}/invalid" STDERR_REGEX "policy_invalid_value")
packguard_corpus_test(rules_dir_pkgbuild_invalid 1 pkgbuild-benign CMD scan-pkgbuild
                      EXTRA --rules-dir "${PG_RULES}/unknown_key" STDERR_REGEX "policy_unknown_key")

# --- Phase 4A: ELF hardening, file modes, capabilities, supply chain ---------
packguard_corpus_test(elf_execstack 10 elf-execstack.deb STDOUT_REGEX "ELF-HARD-001")
packguard_corpus_test(elf_wx 10 elf-wx.deb STDOUT_REGEX "writable and executable")
packguard_corpus_test(elf_rpath 20 elf-rpath.deb STDOUT_REGEX "ELF-HARD-002")
packguard_corpus_test(elf_nopie 0 elf-nopie.deb STDOUT_REGEX "\\[LOW\\] ELF-HARD-003")
packguard_corpus_test(elf_upx 20 elf-upx.deb STDOUT_REGEX "ELF-PACK-001")
packguard_corpus_test(elf_truncated 20 elf-truncated.deb STDOUT_REGEX "ELF-MALFORM-001")
packguard_corpus_test(elf_go 0 elf-go.deb STDOUT_REGEX "VERDICT: ALLOW")
packguard_corpus_test(elf_library 0 elf-library.deb STDOUT_REGEX "VERDICT: ALLOW")
packguard_corpus_test(fs_setuid 20 setuid.deb STDOUT_REGEX "FS-PERM-001")
packguard_corpus_test(fs_setuid_weak 30 setuid-weak.deb STDOUT_REGEX "weakly hardened ELF")
packguard_corpus_test(fs_setgid_static_group 20 setgid-static-group.deb
                      STDOUT_REGEX "setgid gid 42")
packguard_corpus_test(fs_world_writable 20 world-writable.deb STDOUT_REGEX "FS-PERM-002")
packguard_corpus_test(fs_owner 20 owner.deb STDOUT_REGEX "FS-PERM-003")
packguard_corpus_test(fs_preload 30 preload.deb STDOUT_REGEX "FS-PATH-001")
packguard_corpus_test(fs_sudoers 30 sudoers.deb STDOUT_REGEX "sudo rules")
packguard_corpus_test(fs_cron_backdoor 30 cron-backdoor.deb STDOUT_REGEX "executes what it downloads")
packguard_corpus_test(fs_cron_own 0 cron-own.deb STDOUT_REGEX "VERDICT: ALLOW")
packguard_corpus_test(fs_ssh_key 30 ssh-key.deb STDOUT_REGEX "root's SSH")
packguard_corpus_test(fs_capability 30 capability.pkg.tar.zst
                      STDOUT_REGEX "cap_setgid,cap_setuid=ep")
packguard_corpus_test(fs_capability_netraw 20 capability-netraw.pkg.tar.zst
                      STDOUT_REGEX "FS-CAP-001")
packguard_corpus_test(fs_pacman_hook 20 pacman-hook.pkg.tar.zst STDOUT_REGEX "pacman hook")
packguard_corpus_test(sup_meta_deb 20 takeover.deb STDOUT_REGEX "SUP-META-001")
packguard_corpus_test(sup_meta_arch 20 takeover.pkg.tar.zst STDOUT_REGEX "Replaces: pacman")
packguard_corpus_test(sup_meta_family 0 family.deb STDOUT_REGEX "VERDICT: ALLOW")
packguard_corpus_test(sup_src_pkgbuild 20 pkgbuild-insecure-source CMD scan-pkgbuild
                      STDOUT_REGEX "SUP-SRC-001")
packguard_corpus_test(sup_meta_pkgbuild 20 pkgbuild-takeover CMD scan-pkgbuild
                      STDOUT_REGEX "SUP-META-001")
packguard_corpus_test(phase4_json 20 elf-rpath.deb EXTRA --format json
                      STDOUT_REGEX "\"category\": \"elf\"")
packguard_corpus_test(phase4_sarif 30 capability.pkg.tar.zst EXTRA --format sarif
                      STDOUT_REGEX "\"ruleId\": \"FS-CAP-001\"")
packguard_corpus_test(phase4_strict 20 setuid.deb EXTRA --profile strict
                      STDOUT_REGEX "VERDICT: BLOCK")
# ELF findings are allow-listed by the SHA-256 of the binary member.
packguard_cli_test(corpus.elf_allowlisted_member 0 STDOUT_REGEX "ELF-HARD-001"
                   ARGS scan --non-interactive --policy "${PG_CORPUS}/policy-allow-execstack.toml"
                        "${PG_CORPUS}/elf-execstack.deb")
set_tests_properties("cli.corpus.elf_allowlisted_member" PROPERTIES REQUIRED_FILES
                                                                  "${PG_CORPUS}/.stamp")
packguard_cli_test(verify_rules_analyzer_ids 0 STDOUT_REGEX "analyzer rules .*FS-CAP-001"
                   ARGS verify-rules)
packguard_cli_test(verify_rules_analyzer_id_reused 1 STDERR_REGEX "ELF-HARD-001"
                   ARGS verify-rules --rules-dir "${PG_RULES}/analyzer_id")

# --- Phase 4B: Perl maintainer scripts ----------------------------------------
# A debconf config script plus a Perl postinst that writes its own
# configuration and runs fixed commands: analysed, no finding.
packguard_corpus_test(perl_debconf 0 config-perl.deb STDOUT_REGEX "VERDICT: ALLOW")
packguard_corpus_test(perl_debconf_json 0 config-perl.deb EXTRA --format json
                      STDOUT_REGEX "\"findings\": \\[\\]")
packguard_corpus_test(perl_socket_eval 30 postinst-perl-socket.deb STDOUT_REGEX "PERL-NET-001")
packguard_corpus_test(perl_socket_eval_exec 30 postinst-perl-socket.deb
                      STDOUT_REGEX "PERL-EXEC-001")
packguard_corpus_test(perl_preload 30 postinst-perl-preload.deb STDOUT_REGEX "AST-PERSIST-001")
packguard_corpus_test(perl_preload_location 30 postinst-perl-preload.deb EXTRA --format json
                      STDOUT_REGEX "\"column\": 5,[ \n]*\"line\": 8")
packguard_corpus_test(perl_curl 30 postinst-perl-curl.deb STDOUT_REGEX "AST-NET-001")
packguard_corpus_test(perl_bidi 30 postinst-perl-bidi.deb STDOUT_REGEX "AST-UNI-001")
packguard_corpus_test(perl_sarif 30 postinst-perl-socket.deb EXTRA --format sarif
                      STDOUT_REGEX "\"ruleId\": \"PERL-NET-001\"")
# Unverifiable Perl stays a coverage gap (exit 2) and names the reason.
packguard_corpus_test(perl_packed_gate 2 postinst-perl.deb STDERR_REGEX "eval of decoded or packed")
packguard_corpus_test(perl_filter_gate 2 postinst-perl-filter.deb
                      STDERR_REGEX "control/postinst.*Filter::cpp")
packguard_corpus_test(perl_packed_json 2 postinst-perl.deb EXTRA --format json
                      STDOUT_REGEX "\"code\": \"internal_analyzer_unavailable\"")
# Perl findings are allow-listed by the SHA-256 of the postinst member.
packguard_cli_test(corpus.perl_allowlisted_member 0 STDOUT_REGEX "AST-PERSIST-001"
                   ARGS scan --non-interactive --policy "${PG_CORPUS}/policy-allow-perl-preload.toml"
                        "${PG_CORPUS}/postinst-perl-preload.deb")
set_tests_properties("cli.corpus.perl_allowlisted_member" PROPERTIES REQUIRED_FILES
                                                                   "${PG_CORPUS}/.stamp")
packguard_cli_test(verify_rules_perl_ids 0 STDOUT_REGEX "built-in rules .*PERL-OBF-001"
                   ARGS verify-rules)
packguard_cli_test(verify_rules_perl_id_reused 1 STDERR_REGEX "PERL-EXEC-001"
                   ARGS verify-rules --rules-dir "${PG_RULES}/perl_id")
# Phase 4C: a diff against unverifiable Perl (a source filter) stays gated.
packguard_cli_test(corpus.perl_diff_gate 2 STDERR_REGEX "package diff analysis is not available"
                   ARGS diff --policy "${PG_SANDBOX_POLICY}" "${PG_CORPUS}/config-perl.deb"
                        "${PG_CORPUS}/postinst-perl-filter.deb")

# --- Phase 4C: packguard diff over the upgrade pairs ---------------------------
# packguard_diff_test(<name> <expected-exit> <old> <new> [STDOUT_REGEX re]
#                     [STDERR_REGEX re] [POLICY file] [EXTRA args...])
function(packguard_diff_test name expected old new)
  cmake_parse_arguments(PARSE_ARGV 4 T "" "STDOUT_REGEX;STDERR_REGEX;POLICY" "EXTRA")
  if(NOT T_POLICY)
    set(T_POLICY "${PG_SANDBOX_POLICY}")
  endif()
  packguard_cli_test(
    "diff.${name}" ${expected} STDOUT_REGEX "${T_STDOUT_REGEX}" STDERR_REGEX "${T_STDERR_REGEX}"
    ARGS diff --non-interactive --policy "${T_POLICY}" ${T_EXTRA} "${PG_CORPUS}/${old}"
         "${PG_CORPUS}/${new}")
  set_tests_properties("cli.diff.${name}" PROPERTIES REQUIRED_FILES "${PG_CORPUS}/.stamp")
endfunction()

set(PG_V1 upgrade-clean-v1.deb)
# v1 clean -> v2 clean (rebuilt binary, new relations, benign postinst change).
packguard_diff_test(clean 0 ${PG_V1} upgrade-clean-v2.deb STDOUT_REGEX "VERDICT: ALLOW")
packguard_diff_test(clean_upgrade 0 ${PG_V1} upgrade-clean-v2.deb
                    STDOUT_REGEX "packguard-fixture 2\\.0-1 \\(amd64\\)  \\[upgrade\\]")
packguard_diff_test(clean_relations 0 ${PG_V1} upgrade-clean-v2.deb
                    STDOUT_REGEX "~ depends +\\+libc6 \\(>= 2\\.36\\)")
packguard_diff_test(clean_no_findings 0 ${PG_V1} upgrade-clean-v2.deb
                    STDOUT_REGEX "No findings in either package")
# v1 clean -> v2 introducing a download, a setuid bit, an NX or PIE regression.
packguard_diff_test(download 30 ${PG_V1} upgrade-download-v2.deb
                    STDOUT_REGEX "AST-NET-001  script  confidence=high  score=\\+80  \\[ADDED\\]")
packguard_diff_test(setuid 20 ${PG_V1} upgrade-setuid-v2.deb
                    STDOUT_REGEX "\\+ privileged +data/usr/bin/hello: setuid root \\(mode 0755 -> 4755")
packguard_diff_test(setuid_finding 20 ${PG_V1} upgrade-setuid-v2.deb
                    STDOUT_REGEX "\\[HIGH\\] FS-PERM-001.*\\[ADDED\\]")
packguard_diff_test(execstack 20 ${PG_V1} upgrade-execstack-v2.deb
                    STDOUT_REGEX "\\[HIGH\\] DIFF-ELF-001  diff  confidence=high")
packguard_diff_test(execstack_surface 20 ${PG_V1} upgrade-execstack-v2.deb
                    STDOUT_REGEX "! ELF regression +data/usr/bin/hello lost NX \\(PT_GNU_STACK")
packguard_diff_test(nopie 20 ${PG_V1} upgrade-nopie-v2.deb
                    STDOUT_REGEX "lost PIE \\(now a fixed-address ET_EXEC executable\\)")
# A pre-existing finding stays unchanged (and does not count).
packguard_diff_test(unchanged 0 upgrade-unchanged-v1.deb upgrade-unchanged-v2.deb
                    STDOUT_REGEX "\\[HIGH\\] AST-NET-001.*\\[UNCHANGED\\]")
packguard_diff_test(unchanged_elf 0 upgrade-unchanged-v1.deb upgrade-unchanged-v2.deb
                    STDOUT_REGEX "\\[MEDIUM\\] ELF-HARD-001.*\\[UNCHANGED\\]")
packguard_diff_test(unchanged_counts 0 upgrade-unchanged-v1.deb upgrade-unchanged-v2.deb
                    STDOUT_REGEX "0 added, 0 escalated, 2 unchanged")
packguard_diff_test(escalated 30 upgrade-unchanged-v1.deb upgrade-escalated-v2.deb
                    STDOUT_REGEX "\\[HIGH\\] ELF-HARD-001.*\\[ESCALATED\\]")
packguard_diff_test(resolved 0 upgrade-unchanged-v1.deb upgrade-clean-v2.deb
                    STDOUT_REGEX "\\[RESOLVED\\]")
# Content no analyzer verifies, in either package, fails closed.
packguard_diff_test(python_gate 2 ${PG_V1} upgrade-python-v2.deb
                    STDERR_REGEX "candidate \\(new\\) package: control/postinst")
packguard_diff_test(baseline_gate 2 postinst-perl.deb upgrade-clean-v2.deb
                    STDERR_REGEX "baseline \\(old\\) package: control/postinst")
packguard_diff_test(python_gate_json 2 ${PG_V1} upgrade-python-v2.deb EXTRA --format json
                    STDOUT_REGEX "\"code\": \"internal_analyzer_unavailable\"")
packguard_diff_test(python_gate_sarif 2 ${PG_V1} upgrade-python-v2.deb EXTRA --format sarif
                    STDOUT_REGEX "\"executionSuccessful\": false")
# A container failure of either package fails closed and names the package.
packguard_diff_test(container_failure 2 ${PG_V1} bomb.deb
                    STDERR_REGEX "container_decompression_bomb")
packguard_diff_test(container_failure_side 2 bomb.deb ${PG_V1}
                    STDERR_REGEX "baseline \\(old\\) package")
# Interpreter change, new persistence, identity, downgrade, Arch, identical.
packguard_diff_test(perl_rewrite 0 ${PG_V1} upgrade-perl-v2.deb
                    STDOUT_REGEX "install-time script interpreter changed: control/postinst")
packguard_diff_test(persistence 10 ${PG_V1} upgrade-persistence-v2.deb
                    STDOUT_REGEX "\\[MEDIUM\\] DIFF-PERSIST-001")
packguard_diff_test(persistence_surface 10 ${PG_V1} upgrade-persistence-v2.deb
                    STDOUT_REGEX "\\+ persistence +data/etc/profile\\.d/packguard-fixture\\.sh \\(shell startup\\)")
packguard_diff_test(renamed 10 ${PG_V1} upgrade-renamed-v2.deb
                    STDOUT_REGEX "DIFF-META-001")
packguard_diff_test(downgrade 10 upgrade-clean-v2.deb ${PG_V1} STDOUT_REGEX "\\[DOWNGRADE\\]")
packguard_diff_test(arch 20 upgrade-clean-v1.pkg.tar.zst upgrade-install-v2.pkg.tar.zst
                    STDOUT_REGEX "\\+ world-writable +var/lib/packguard-fixture/")
packguard_diff_test(arch_install 20 upgrade-clean-v1.pkg.tar.zst upgrade-install-v2.pkg.tar.zst
                    STDOUT_REGEX "AST-PERSIST-003.*\\[ADDED\\]")
packguard_diff_test(identical 0 ${PG_V1} ${PG_V1} STDOUT_REGEX "both files are identical")
packguard_diff_test(mixed_kinds 1 ${PG_V1} upgrade-clean-v1.pkg.tar.zst
                    STDERR_REGEX "cannot diff a deb package against a arch package")
packguard_diff_test(strict 20 ${PG_V1} upgrade-execstack-v2.deb EXTRA --profile strict
                    STDOUT_REGEX "VERDICT: BLOCK")
# Allow-listing pins diff findings to the new member's digest.
packguard_diff_test(allowlisted 10 ${PG_V1} upgrade-execstack-v2.deb
                    POLICY "${PG_CORPUS}/policy-allow-diff-elf.toml"
                    STDOUT_REGEX "\\[SUPPRESSED HIGH\\] DIFF-ELF-001")
# JSON and SARIF.
packguard_diff_test(json 20 ${PG_V1} upgrade-execstack-v2.deb EXTRA --format json
                    STDOUT_REGEX "\"rule_id\": \"DIFF-ELF-001\"")
packguard_diff_test(json_delta 20 ${PG_V1} upgrade-execstack-v2.deb EXTRA --format json
                    STDOUT_REGEX "\"kind\": \"added\"")
packguard_diff_test(json_unchanged 0 upgrade-unchanged-v1.deb upgrade-unchanged-v2.deb
                    EXTRA --format json STDOUT_REGEX "\"kind\": \"unchanged\"")
packguard_diff_test(json_surface 20 ${PG_V1} upgrade-execstack-v2.deb EXTRA --format json
                    STDOUT_REGEX "\"version_order\": \"newer\"")
packguard_diff_test(sarif 20 ${PG_V1} upgrade-execstack-v2.deb EXTRA --format sarif
                    STDOUT_REGEX "\"baselineState\": \"new\"")
packguard_diff_test(sarif_unchanged 0 upgrade-unchanged-v1.deb upgrade-unchanged-v2.deb
                    EXTRA --format sarif STDOUT_REGEX "\"baselineState\": \"unchanged\"")
packguard_diff_test(sarif_updated 30 upgrade-unchanged-v1.deb upgrade-escalated-v2.deb
                    EXTRA --format sarif STDOUT_REGEX "\"baselineState\": \"updated\"")
packguard_diff_test(sarif_absent 0 upgrade-unchanged-v1.deb upgrade-clean-v2.deb
                    EXTRA --format sarif STDOUT_REGEX "\"baselineState\": \"absent\"")
packguard_cli_test(diff.missing_new 1 ARGS diff --policy "${PG_SANDBOX_POLICY}"
                                           "${PG_CORPUS}/${PG_V1}" "${PG_CORPUS}/absent_2.0_amd64.deb")
packguard_cli_test(verify_rules_diff_ids 0 STDOUT_REGEX "diff rules .*DIFF-ELF-001" ARGS verify-rules)
packguard_cli_test(verify_rules_diff_id_reused 1 STDERR_REGEX "DIFF-ELF-001"
                   ARGS verify-rules --rules-dir "${PG_RULES}/diff_id")

# --- Phase 3: the vendored grammar must stay byte-identical to upstream -----
add_test(NAME cli.vendored_grammar_integrity
         COMMAND ${CMAKE_COMMAND} "-DGRAMMAR_DIR=${PROJECT_SOURCE_DIR}/third_party/tree-sitter-bash"
                 -P "${CMAKE_CURRENT_SOURCE_DIR}/cli/vendored_grammar.cmake")

# --- Phase 5A: verdict-driven package-manager hooks ---------------------------------------
# Every hook test feeds a transaction on stdin exactly as APT (Pre-Install-Pkgs
# protocol 1/2/3) or pacman (NeedsTargets) writes it, and checks the exit code
# the package manager acts on: 0 proceed, 1/2 unverifiable, 10/20/30 refused.
set(PG_HOOK "${PG_CORPUS}/hook")
set(PG_TX "${CMAKE_CURRENT_BINARY_DIR}/hook-transactions")
file(MAKE_DIRECTORY "${PG_TX}")
set(PG_APT_V3 "VERSION 3\nAPT::Architecture=amd64\nDPkg::Tools::Options::/usr/bin/packguard::Version=3\n\n")
set(PG_APT_V2 "VERSION 2\nAPT::Architecture=amd64\n\n")
set(PG_UPGRADE_V3 "packguard-fixture 1.0-1 amd64 none < 2.0-1 amd64 none")
file(WRITE "${PG_TX}/apt-fresh-clean.txt"
     "${PG_APT_V3}packguard-fixture - - none < 2.0-1 amd64 none ${PG_CORPUS}/upgrade-clean-v2.deb\n")
file(WRITE "${PG_TX}/apt-fresh-malicious.txt"
     "${PG_APT_V3}packguard-fixture - - none < 2.0-1 amd64 none ${PG_CORPUS}/upgrade-download-v2.deb\n")
file(WRITE "${PG_TX}/apt-upgrade-preexisting.txt"
     "${PG_APT_V3}${PG_UPGRADE_V3} ${PG_CORPUS}/upgrade-unchanged-v2.deb\n"
     "oldpkg 1.0 amd64 none > - - none **REMOVE**\n"
     "packguard-fixture 1.0-1 amd64 none < 2.0-1 amd64 none **CONFIGURE**\n")
file(WRITE "${PG_TX}/apt-upgrade-new-risk.txt"
     "${PG_APT_V3}${PG_UPGRADE_V3} ${PG_CORPUS}/upgrade-escalated-v2.deb\n")
file(WRITE "${PG_TX}/apt-epoch.txt"
     "${PG_APT_V3}packguard-epoch 1:1.0-1 amd64 none < 1:2.0-1 amd64 none "
     "${PG_HOOK}/candidates/packguard-epoch_1%3a2.0-1_amd64.deb\n")
file(WRITE "${PG_TX}/apt-v2-upgrade.txt"
     "${PG_APT_V2}packguard-fixture 1.0-1 < 2.0-1 ${PG_CORPUS}/upgrade-unchanged-v2.deb\n")
file(WRITE "${PG_TX}/apt-v2-batch.txt"
     "${PG_APT_V2}packguard-fixture - < 2.0-1 ${PG_CORPUS}/upgrade-clean-v2.deb\n"
     "packguard-fixture - < 2.0-1 ${PG_CORPUS}/upgrade-download-v2.deb\n"
     "packguard-fixture - < 1.0-1 ${PG_CORPUS}/clean.deb\n")
file(WRITE "${PG_TX}/apt-v1-upgrade.txt" "${PG_CORPUS}/upgrade-unchanged-v2.deb\n")
file(WRITE "${PG_TX}/apt-warn.txt"
     "${PG_APT_V3}packguard-fixture - - none < 1.0-1 amd64 none ${PG_CORPUS}/elf-execstack.deb\n")
file(WRITE "${PG_TX}/apt-prompt.txt"
     "${PG_APT_V3}packguard-fixture - - none < 1.0-1 amd64 none ${PG_CORPUS}/setuid.deb\n")
file(WRITE "${PG_TX}/apt-configure-remove.txt"
     "${PG_APT_V3}oldpkg 1.0 amd64 none > - - none **REMOVE**\n"
     "libfoo - - none < 2.0 amd64 same **CONFIGURE**\n")
file(WRITE "${PG_TX}/apt-error.txt"
     "${PG_APT_V3}packguard-fixture - - none < 2.0-1 amd64 none **ERROR**\n")
file(WRITE "${PG_TX}/apt-identity.txt"
     "${PG_APT_V3}other-name - - none < 2.0-1 amd64 none ${PG_CORPUS}/upgrade-clean-v2.deb\n")
file(WRITE "${PG_TX}/apt-config-cache.txt"
     "VERSION 3\nAPT::Architecture=amd64\nDir=/\nDir::Cache=var/cache/apt/\n"
     "Dir::Cache::archives=${PG_HOOK}/apt-cache/\n\n"
     "${PG_UPGRADE_V3} ${PG_CORPUS}/upgrade-unchanged-v2.deb\n")
file(WRITE "${PG_TX}/pacman-clean.txt"
     "${PG_CORPUS}/clean.pkg.tar.zst\n${PG_CORPUS}/clean.pkg.tar.xz\n")
file(WRITE "${PG_TX}/pacman-malicious.txt"
     "${PG_CORPUS}/clean.pkg.tar.zst\n${PG_CORPUS}/capability.pkg.tar.zst\n")
file(WRITE "${PG_TX}/pacman-name.txt" "packguard-fixture\n")
file(WRITE "${PG_TX}/pacman-unknown.txt" "no-such-package\n")

# packguard_hook_test(<name> <expected-exit> <transaction> [STDERR_REGEX re]
#                     [FLAVOR apt|pacman] [EXTRA args...])
function(packguard_hook_test name expected transaction)
  cmake_parse_arguments(PARSE_ARGV 3 T "" "STDERR_REGEX;FLAVOR" "EXTRA")
  if(NOT T_FLAVOR)
    set(T_FLAVOR apt)
  endif()
  packguard_cli_test(
    "hook.${name}" ${expected} STDIN "${PG_TX}/${transaction}" STDERR_REGEX "${T_STDERR_REGEX}"
    ARGS scan-hook --${T_FLAVOR} --non-interactive --policy "${PG_SANDBOX_POLICY}" ${T_EXTRA}
         ${T_UNPARSED_ARGUMENTS})
  set_tests_properties("cli.hook.${name}" PROPERTIES REQUIRED_FILES "${PG_CORPUS}/.stamp")
endfunction()

set(PG_APT_CACHE --cache-dir "${PG_HOOK}/apt-cache")
# APT: fresh installs are scanned in full; verdict allow proceeds, block aborts.
packguard_hook_test(apt_fresh_clean 0 apt-fresh-clean.txt ${PG_APT_CACHE}
                    STDERR_REGEX "ALLOW  packguard-fixture 2\\.0-1: full scan \\(fresh install\\)")
packguard_hook_test(apt_fresh_malicious 30 apt-fresh-malicious.txt ${PG_APT_CACHE}
                    STDERR_REGEX "BLOCK  packguard-fixture 2\\.0-1.*decision: ABORT")
# APT: an upgrade is compared with the cached installed version, so the
# distribution's pre-existing findings do not block it ...
packguard_hook_test(apt_upgrade_preexisting 0 apt-upgrade-preexisting.txt ${PG_APT_CACHE}
                    STDERR_REGEX "compared with the installed version 1\\.0-1: no introduced findings, 2 pre-existing")
packguard_hook_test(apt_upgrade_counts 0 apt-upgrade-preexisting.txt ${PG_APT_CACHE}
                    STDERR_REGEX "1 package\\(s\\) to install, 1 to configure, 1 to remove")
# ... while a new risk in the upgrade still aborts the transaction.
packguard_hook_test(apt_upgrade_new_risk 30 apt-upgrade-new-risk.txt ${PG_APT_CACHE}
                    STDERR_REGEX "BLOCK  packguard-fixture 2\\.0-1: compared with the installed")
# Without a usable baseline the upgrade is scanned in full (never "clean").
packguard_hook_test(apt_missing_baseline 20 apt-upgrade-preexisting.txt
                    EXTRA --cache-dir "${PG_HOOK}/empty-cache"
                    STDERR_REGEX "full scan \\(no cached copy of the installed version 1\\.0-1")
packguard_hook_test(apt_mismatched_baseline 20 apt-upgrade-preexisting.txt
                    EXTRA --cache-dir "${PG_HOOK}/apt-cache-mismatch"
                    STDERR_REGEX "is version '9\\.9-1', not the installed version '1\\.0-1'")
packguard_hook_test(apt_insecure_baseline 20 apt-upgrade-preexisting.txt
                    EXTRA --cache-dir "${PG_HOOK}/apt-cache-insecure"
                    STDERR_REGEX "is not trusted: it is group- or world-writable")
packguard_hook_test(apt_no_baseline 20 apt-upgrade-preexisting.txt ${PG_APT_CACHE} --no-baseline
                    STDERR_REGEX "baseline comparison is disabled")
packguard_hook_test(apt_epoch 0 apt-epoch.txt ${PG_APT_CACHE}
                    STDERR_REGEX "packguard-epoch 1:2\\.0-1: compared with the installed version 1:1\\.0-1")
packguard_hook_test(apt_v2_upgrade 0 apt-v2-upgrade.txt ${PG_APT_CACHE}
                    STDERR_REGEX "protocol 2.*compared with the installed version 1\\.0-1")
packguard_hook_test(apt_v1_full_scan 20 apt-v1-upgrade.txt ${PG_APT_CACHE}
                    STDERR_REGEX "protocol version 1 names no installed version")
packguard_hook_test(apt_cache_from_config 0 apt-config-cache.txt
                    STDERR_REGEX "compared with the installed version 1\\.0-1")
# A batch with one malicious package: the whole transaction is aborted at once.
packguard_hook_test(apt_batch_abort 30 apt-v2-batch.txt ${PG_APT_CACHE}
                    STDERR_REGEX "1 not analysed after the abort; decision: ABORT")
# Verdicts, not severity exit codes: a MEDIUM finding with verdict warn (scan
# would exit 10) proceeds; prompt without a terminal blocks.
packguard_hook_test(apt_warn_proceeds 0 apt-warn.txt ${PG_APT_CACHE}
                    STDERR_REGEX "WARN  packguard-fixture 1\\.0-1.*decision: PROCEED")
packguard_hook_test(apt_prompt_noninteractive 20 apt-prompt.txt ${PG_APT_CACHE}
                    STDERR_REGEX "prompt escalated to block")
packguard_hook_test(apt_strict_profile 10 apt-warn.txt ${PG_APT_CACHE} --profile strict
                    STDERR_REGEX "BLOCK  packguard-fixture 1\\.0-1")
packguard_hook_test(apt_allowlist_file 0 apt-prompt.txt ${PG_APT_CACHE}
                    --allowlist "${PG_CORPUS}/allowlist-setuid.toml"
                    STDERR_REGEX "1 suppressed by the allowlist")
packguard_hook_test(apt_configure_remove_only 0 apt-configure-remove.txt
                    STDERR_REGEX "0 package\\(s\\) to install, 1 to configure, 1 to remove")
packguard_hook_test(apt_error_action 1 apt-error.txt STDERR_REGEX "\\*\\*ERROR\\*\\*")
packguard_hook_test(apt_identity_mismatch 2 apt-identity.txt
                    STDERR_REGEX "contains package 'packguard-fixture', not 'other-name'")
packguard_hook_test(apt_missing_allowlist 1 apt-fresh-clean.txt
                    --allowlist "${PG_DATA}/does-not-exist.toml")

# 1.0.2: APT runs the DPkg::Pre-Install-Pkgs commands in order with the same
# package files; PackGuard's must come first (dpkg-preconfigure executes
# debconf config scripts). The dumps follow APT's protocol-3 configuration
# lines; the order check refuses before any package is analysed.
set(PG_PRE_LISTCHANGES
    "DPkg::Pre-Install-Pkgs::=/usr/bin/apt-listchanges%20--apt%20||%20test%20$?%20-lt%2010\n")
set(PG_PRE_DEBCONF "DPkg::Pre-Install-Pkgs::=/usr/sbin/dpkg-preconfigure%20--apt%20||%20true\n")
set(PG_PRE_PACKGUARD "DPkg::Pre-Install-Pkgs::=/usr/bin/packguard%20scan-hook%20--apt\n")
set(PG_FRESH_CLEAN
    "packguard-fixture - - none < 2.0-1 amd64 none ${PG_CORPUS}/upgrade-clean-v2.deb\n")
file(WRITE "${PG_TX}/apt-order-last.txt"
     "VERSION 3\nAPT::Architecture=amd64\n${PG_PRE_LISTCHANGES}${PG_PRE_DEBCONF}${PG_PRE_PACKGUARD}"
     "DPkg::Tools::Options::/usr/bin/packguard::Version=3\n\n${PG_FRESH_CLEAN}")
file(WRITE "${PG_TX}/apt-order-first.txt"
     "VERSION 3\nAPT::Architecture=amd64\n${PG_PRE_PACKGUARD}${PG_PRE_LISTCHANGES}${PG_PRE_DEBCONF}"
     "DPkg::Tools::Options::/usr/bin/packguard::Version=3\n\n${PG_FRESH_CLEAN}")
file(WRITE "${PG_TX}/apt-order-unlisted.txt"
     "VERSION 3\nAPT::Architecture=amd64\n${PG_PRE_DEBCONF}"
     "DPkg::Pre-Install-Pkgs::=/usr/bin/nice%20/usr/bin/packguard%20scan-hook%20--apt\n\n"
     "${PG_FRESH_CLEAN}")
packguard_hook_test(apt_order_last 1 apt-order-last.txt ${PG_APT_CACHE}
                    STDERR_REGEX "policy_invalid_value.*APT runs 2 DPkg::Pre-Install-Pkgs command\\(s\\) before PackGuard.*dpkg-preconfigure")
packguard_hook_test(apt_order_last_not_analysed 1 apt-order-last.txt ${PG_APT_CACHE}
                    STDERR_REGEX "^[^\n]*policy_invalid_value[^\n]*\n?$")
packguard_hook_test(apt_order_first 0 apt-order-first.txt ${PG_APT_CACHE}
                    STDERR_REGEX "ALLOW  packguard-fixture 2\\.0-1: full scan \\(fresh install\\)")
packguard_hook_test(apt_order_unlisted 1 apt-order-unlisted.txt ${PG_APT_CACHE}
                    STDERR_REGEX "policy_invalid_value.*cannot verify")
file(WRITE "${PG_TX}/apt-order-last-remove.txt"
     "VERSION 3\nAPT::Architecture=amd64\n${PG_PRE_DEBCONF}${PG_PRE_PACKGUARD}\n"
     "packguard 1.0.2-1 amd64 none > - - none **REMOVE**\n")
packguard_hook_test(apt_order_last_remove_only 0 apt-order-last-remove.txt
                    STDERR_REGEX "0 package\\(s\\) to install, 0 to configure, 1 to remove")

# pacman: package files on stdin, names resolved through the cache and the
# local database, and names resolved from the parent `pacman -U`.
set(PG_PACMAN_DIRS --cache-dir "${PG_HOOK}/pacman-cache" --dbpath "${PG_HOOK}/pacman-db")
packguard_hook_test(pacman_clean_batch 0 pacman-clean.txt FLAVOR pacman
                    STDERR_REGEX "2 package file\\(s\\) analysed \\(2 allowed")
packguard_hook_test(pacman_malicious 30 pacman-malicious.txt FLAVOR pacman
                    STDERR_REGEX "FS-CAP-001.*decision: ABORT")
packguard_hook_test(pacman_name_from_cache 20 pacman-name.txt FLAVOR pacman ${PG_PACMAN_DIRS}
                    STDERR_REGEX "packguard-fixture 2\\.0-1: compared with the installed version 1\\.0-1")
packguard_hook_test(pacman_name_unresolvable 1 pacman-unknown.txt FLAVOR pacman ${PG_PACMAN_DIRS}
                    STDERR_REGEX "cannot locate the package file being installed")

# A stand-in for the pacman process that runs the hook (see tools/fake_pacman.cpp).
add_executable(packguard_fake_pacman tools/fake_pacman.cpp)
target_link_libraries(packguard_fake_pacman PRIVATE packguard_build_options)
set_target_properties(packguard_fake_pacman PROPERTIES OUTPUT_NAME pacman RUNTIME_OUTPUT_DIRECTORY
                                                       "${CMAKE_CURRENT_BINARY_DIR}/fake-pacman")
function(packguard_pacman_parent_test name expected package_file)
  cmake_parse_arguments(PARSE_ARGV 3 T "" "STDERR_REGEX" "")
  packguard_cli_test(
    "hook.${name}" ${expected} STDIN "${PG_TX}/pacman-name.txt" STDERR_REGEX "${T_STDERR_REGEX}"
    RUNNER "$<TARGET_FILE:packguard_fake_pacman>"
    ARGS -U "${package_file}" --hook-exec "$<TARGET_FILE:packguard>" scan-hook --pacman
         --non-interactive --policy "${PG_SANDBOX_POLICY}" ${PG_PACMAN_DIRS})
  set_tests_properties("cli.hook.${name}" PROPERTIES REQUIRED_FILES "${PG_CORPUS}/.stamp")
endfunction()
# `pacman -U` of a local build: the file on pacman's command line is analysed
# (not the malicious 2.0-1 in the cache) and compared with the installed 1.0-1.
packguard_pacman_parent_test(
  pacman_parent_upgrade 0 "${PG_HOOK}/pacman-local/packguard-fixture-3.0-1-x86_64.pkg.tar.zst"
  STDERR_REGEX "ALLOW  packguard-fixture 3\\.0-1: compared with the installed version 1\\.0-1")
# A local file whose name lies about the package it contains fails closed.
packguard_pacman_parent_test(
  pacman_parent_lying_name 2 "${PG_HOOK}/pacman-local/packguard-fixture-4.0-1-x86_64.pkg.tar.zst"
  STDERR_REGEX "contains package 'packguard-other', not 'packguard-fixture'")

packguard_cli_test(hook_help 0 STDOUT_REGEX "--no-baseline" ARGS scan-hook --help)

# --- Phase 5A: the administrator allowlist file -------------------------------------------
packguard_cli_test(verify_shipped_allowlist 0 STDOUT_REGEX "allowlist OK.*0 entries"
                   ARGS verify-allowlist "${PROJECT_SOURCE_DIR}/config/allowlist.toml")
packguard_cli_test(verify_allowlist_unknown_key 1 STDERR_REGEX "policy_unknown_key"
                   ARGS verify-allowlist "${PG_DATA}/allowlist_unknown_key.toml")
packguard_cli_test(verify_missing_allowlist 1 ARGS verify-allowlist "${PG_DATA}/does-not-exist.toml")
packguard_corpus_test(allowlist_file 0 setuid.deb
                      EXTRA --allowlist "${PG_CORPUS}/allowlist-setuid.toml"
                      STDOUT_REGEX "suppressed")
packguard_corpus_test(allowlist_file_missing 1 setuid.deb
                      EXTRA --allowlist "${PG_DATA}/does-not-exist.toml")

# --- Phase 5B: install layout, manual pages, completions, packaging, v1.0.0 ---------------
set(PG_INSTALL_CHECKS "${CMAKE_CURRENT_SOURCE_DIR}/install")
# Scripts print PACKGUARD_TEST_SKIPPED when the tools they need are missing.
set(PG_SKIPPED_REGEX "PACKGUARD_TEST_SKIPPED")

# `DESTDIR=<staging> cmake --install` lands every file at its exact path.
# It writes install_manifest.txt into the build tree, hence the lock.
add_test(
  NAME install.destdir_layout
  COMMAND
    ${CMAKE_COMMAND} "-DBUILD_DIR=${PROJECT_BINARY_DIR}"
    "-DSTAGING=${CMAKE_CURRENT_BINARY_DIR}/install-staging" "-DSOURCE_DIR=${PROJECT_SOURCE_DIR}"
    "-DCONFIGURED_DIR=${PACKGUARD_CONFIGURED_DIR}" "-DPREFIX=${CMAKE_INSTALL_PREFIX}"
    "-DBINDIR=${CMAKE_INSTALL_BINDIR}" "-DDATADIR=${CMAKE_INSTALL_DATADIR}"
    "-DMANDIR=${CMAKE_INSTALL_MANDIR}" "-DDOCDIR=${CMAKE_INSTALL_DOCDIR}"
    "-DFULL_CONFDIR=${PACKGUARD_INSTALL_FULL_CONFDIR}" "-DBASH_DIR=${PACKGUARD_BASH_COMPLETION_DIR}"
    "-DZSH_DIR=${PACKGUARD_ZSH_COMPLETION_DIR}" "-DFISH_DIR=${PACKGUARD_FISH_COMPLETION_DIR}"
    "-DPACMAN_HOOK=${PACKGUARD_INSTALL_PACMAN_HOOK}" "-DMANPAGES=${PACKGUARD_INSTALL_MANPAGES}"
    "-DCOMPLETIONS=${PACKGUARD_INSTALL_COMPLETIONS}" "-DDOCS=${PACKGUARD_INSTALL_DOCS}"
    "-DVERSION=${PROJECT_VERSION}" "-DBINARY_FULL=${PACKGUARD_INSTALLED_BINARY}"
    "-DPKGDATADIR_FULL=${PACKGUARD_INSTALL_FULL_PKGDATADIR}"
    "-DDEFAULT_POLICY=${PACKGUARD_DEFAULT_POLICY_PATH}"
    "-DDEFAULT_ALLOWLIST=${PACKGUARD_DEFAULT_ALLOWLIST_PATH}"
    "-DDEFAULT_RULES_DIR=${PACKGUARD_DEFAULT_RULES_DIR}" -P "${PG_INSTALL_CHECKS}/check_install.cmake")
set_tests_properties(install.destdir_layout PROPERTIES RESOURCE_LOCK packguard_install_manifest
                                                       TIMEOUT 300)

# The checked-in /usr renderings of the hook templates match configure_file().
add_test(NAME install.hook_templates_reference
         COMMAND ${CMAKE_COMMAND} "-DSOURCE_DIR=${PROJECT_SOURCE_DIR}"
                 "-DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/hook-template-check" -P
                 "${PG_INSTALL_CHECKS}/check_hook_reference.cmake")

# Manual pages: valid roff for mandoc and groff, sources and configured copies.
set(_pg_pages "")
foreach(_pg_page ${PACKGUARD_MANPAGES})
  get_filename_component(_pg_name "${_pg_page}" NAME)
  list(APPEND _pg_pages "${PROJECT_SOURCE_DIR}/man/${_pg_name}"
       "${PACKGUARD_CONFIGURED_DIR}/man/${_pg_page}")
endforeach()
string(REPLACE ";" "|" _pg_pages_arg "${_pg_pages}")
add_test(NAME install.manpages COMMAND ${CMAKE_COMMAND} "-DPAGES=${_pg_pages_arg}" -P
                                       "${PG_INSTALL_CHECKS}/check_man.cmake")
set_tests_properties(install.manpages PROPERTIES SKIP_REGULAR_EXPRESSION "${PG_SKIPPED_REGEX}")

# The manual pages and completions document exactly what the binary accepts.
add_test(NAME install.docs_cover_cli
         COMMAND ${CMAKE_COMMAND} "-DPACKGUARD=$<TARGET_FILE:packguard>"
                 "-DSOURCE_DIR=${PROJECT_SOURCE_DIR}" "-DRENDERED_MAN_DIR=${PACKGUARD_CONFIGURED_DIR}/man"
                 -P "${PG_INSTALL_CHECKS}/check_docs.cmake")
add_test(NAME install.completions
         COMMAND ${CMAKE_COMMAND} "-DPACKGUARD=$<TARGET_FILE:packguard>"
                 "-DSOURCE_DIR=${PROJECT_SOURCE_DIR}" -P "${PG_INSTALL_CHECKS}/check_completions.cmake")
set_tests_properties(install.completions PROPERTIES SKIP_REGULAR_EXPRESSION "${PG_SKIPPED_REGEX}"
                                                    TIMEOUT 300)

# Debian, Arch and RPM packaging files parse with the distributions' tools.
add_test(NAME install.packaging_scripts
         COMMAND ${CMAKE_COMMAND} "-DSOURCE_DIR=${PROJECT_SOURCE_DIR}"
                 "-DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/packaging-check" -P
                 "${PG_INSTALL_CHECKS}/check_packaging.cmake")
set_tests_properties(install.packaging_scripts PROPERTIES SKIP_REGULAR_EXPRESSION "${PG_SKIPPED_REGEX}")

# 1.0.2: APT reads PackGuard's hook before the other DPkg::Pre-Install-Pkgs
# entries Debian ships (10apt-listbugs, 20listchanges, 70debconf) ...
add_test(NAME install.apt_hook_order
         COMMAND ${CMAKE_COMMAND} "-DHOOK=${PACKGUARD_CONFIGURED_DIR}/hooks/00packguard"
                 "-DBINARY=${PACKGUARD_INSTALLED_BINARY}"
                 "-DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/apt-hook-order" -P
                 "${PG_INSTALL_CHECKS}/check_apt_hook_order.cmake")
set_tests_properties(install.apt_hook_order PROPERTIES SKIP_REGULAR_EXPRESSION "${PG_SKIPPED_REGEX}")
# ... and the maintainer scripts move a 1.0.x installation from 99packguard to
# 00packguard without a moment without an active hook.
find_program(PG_SH_PROGRAM sh REQUIRED)
add_test(NAME install.apt_hook_migration
         COMMAND "${PG_SH_PROGRAM}" "${PG_INSTALL_CHECKS}/check_apt_hook_migration.sh"
                 "${PROJECT_SOURCE_DIR}/packaging/debian"
                 "${CMAKE_CURRENT_BINARY_DIR}/apt-hook-migration")

# v1.0.0: --version and --help report the release and the configured paths.
packguard_cli_test(release_version 0 STDOUT_REGEX "^packguard ${PROJECT_VERSION}\n$" ARGS --version)
packguard_cli_test(help_files 0 STDOUT_REGEX "policy +${PACKGUARD_DEFAULT_POLICY_PATH} \\(--policy"
                   ARGS --help)
packguard_cli_test(help_data_dir 0 STDOUT_REGEX "data +${PACKGUARD_INSTALL_FULL_PKGDATADIR} "
                   ARGS --help)


# --- 1.0.1: calibration regression suite -------------------------------------------------
# tests/data/calibration/fixtures.toml declares 109 minimal .deb packages: the
# false positives of the QA week-2 sweep, of real Debian 13 security updates
# (from 1.0.3) and of the files the system runs after the installation (from
# 1.0.4) (fp-*), the hostile controls that every calibration must keep
# detecting (tp-*) and four fail-closed controls (gate-*).
# expected.tsv holds the required outcome of each of its 116 rows;
# CTest runs one test per row, calibration.<fixture>.<config>. The fixtures
# are built at test time with libarchive, without dpkg-deb, openssl or Python
# (none is available in Arch checkdepends or RPM %check), and the setuid
# payload is the tiny ELF built here. No third-party binary is committed.
set(PG_CALIBRATION_DATA "${PG_DATA}/calibration")
set(PG_CALIBRATION "${CMAKE_CURRENT_BINARY_DIR}/calibration-fixtures")

# The payload is always hardened and never instrumented, whatever the build
# type: like the /usr/bin/true of the original QA fixtures, it must give
# FS-PERM-001 nothing to report but its mode and location.
add_executable(packguard_calibration_payload calibration/payload.cpp)
target_compile_options(packguard_calibration_payload PRIVATE -O2 -fPIE -fno-sanitize=all)
target_link_options(packguard_calibration_payload PRIVATE -pie -fno-sanitize=all -Wl,-z,relro
                    -Wl,-z,now -Wl,-z,noexecstack)
set_target_properties(packguard_calibration_payload PROPERTIES SKIP_BUILD_RPATH ON)

# Fixtures that ship the payload declare the host's Debian architecture, so
# the ELF analyzer sees a native object ("all" for an unknown port, which the
# analyzer treats as architecture-independent).
string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" _pg_cpu)
if(_pg_cpu MATCHES "^(x86_64|amd64)$")
  set(PG_CALIBRATION_ARCH amd64)
elseif(_pg_cpu MATCHES "^(aarch64|arm64)$")
  set(PG_CALIBRATION_ARCH arm64)
elseif(_pg_cpu MATCHES "^i[3-6]86$")
  set(PG_CALIBRATION_ARCH i386)
elseif(_pg_cpu MATCHES "^armv7")
  set(PG_CALIBRATION_ARCH armhf)
elseif(_pg_cpu MATCHES "^(ppc64le|powerpc64le)$")
  set(PG_CALIBRATION_ARCH ppc64el)
elseif(_pg_cpu MATCHES "^(s390x|riscv64)$")
  set(PG_CALIBRATION_ARCH "${_pg_cpu}")
elseif(_pg_cpu MATCHES "^loongarch64$")
  set(PG_CALIBRATION_ARCH loong64)
else()
  set(PG_CALIBRATION_ARCH all)
endif()

add_executable(packguard_calibration_fixtures tools/calibration_fixtures.cpp)
target_link_libraries(packguard_calibration_fixtures PRIVATE packguard_corpus packguard_lib
                                                             packguard_build_options)
add_custom_command(
  OUTPUT "${PG_CALIBRATION}/SHA256SUMS"
  COMMAND packguard_calibration_fixtures --spec "${PG_CALIBRATION_DATA}/fixtures.toml" --elf
          "$<TARGET_FILE:packguard_calibration_payload>" --arch "${PG_CALIBRATION_ARCH}" --out
          "${PG_CALIBRATION}"
  DEPENDS packguard_calibration_fixtures packguard_calibration_payload
          "${PG_CALIBRATION_DATA}/fixtures.toml"
  COMMENT "Generating the calibration fixtures"
  VERBATIM)
add_custom_target(packguard_calibration_fixture_set ALL DEPENDS "${PG_CALIBRATION}/SHA256SUMS")

# Runs one row; the site rows load the shipped examples/rules.d packs from the
# source tree (no copies are kept under tests/).
add_executable(packguard_calibration_check tools/calibration_check.cpp)
target_link_libraries(packguard_calibration_check PRIVATE nlohmann_json::nlohmann_json
                                                          packguard_build_options)

set_property(
  DIRECTORY
  APPEND
  PROPERTY CMAKE_CONFIGURE_DEPENDS "${PG_CALIBRATION_DATA}/expected.tsv")
file(READ "${PG_CALIBRATION_DATA}/expected.tsv" _pg_tsv)
# Only the first two columns are read here; ';' (the checks separator) is
# CMake's list separator.
string(REPLACE ";" "," _pg_tsv "${_pg_tsv}")
string(REPLACE "\n" ";" _pg_rows "${_pg_tsv}")
set(_pg_calibration_tests 0)
foreach(_pg_row IN LISTS _pg_rows)
  if(_pg_row STREQUAL "" OR _pg_row MATCHES "^#" OR _pg_row MATCHES "^fixture\t")
    continue()
  endif()
  if(NOT _pg_row MATCHES "^([a-z0-9][a-z0-9.+-]*)\t([a-z-]+)\t")
    message(FATAL_ERROR "tests/data/calibration/expected.tsv: malformed row '${_pg_row}'")
  endif()
  set(_pg_name "calibration.${CMAKE_MATCH_1}.${CMAKE_MATCH_2}")
  add_test(
    NAME "${_pg_name}"
    COMMAND
      packguard_calibration_check --packguard "$<TARGET_FILE:packguard>" --expected
      "${PG_CALIBRATION_DATA}/expected.tsv" --fixtures "${PG_CALIBRATION}" --fixture
      "${CMAKE_MATCH_1}" --config "${CMAKE_MATCH_2}" --policy "${PG_SANDBOX_POLICY}" --site-rules
      "${PROJECT_SOURCE_DIR}/examples/rules.d")
  # 77: the host cannot provide the sandbox (reported as skipped, never passed).
  set_tests_properties(
    "${_pg_name}" PROPERTIES REQUIRED_FILES "${PG_CALIBRATION}/SHA256SUMS" SKIP_RETURN_CODE 77
                             TIMEOUT 300 LABELS calibration)
  math(EXPR _pg_calibration_tests "${_pg_calibration_tests} + 1")
endforeach()
if(_pg_calibration_tests EQUAL 0)
  message(FATAL_ERROR "tests/data/calibration/expected.tsv defines no calibration test")
endif()
message(STATUS "Calibration suite: ${_pg_calibration_tests} tests (tests/data/calibration)")

# The fixtures are reproducible: a second build gives byte-identical files.
add_test(
  NAME cli.calibration_fixtures_reproducible
  COMMAND
    ${CMAKE_COMMAND} "-DGENERATOR=$<TARGET_FILE:packguard_calibration_fixtures>"
    "-DSPEC=${PG_CALIBRATION_DATA}/fixtures.toml"
    "-DELF=$<TARGET_FILE:packguard_calibration_payload>" "-DARCH=${PG_CALIBRATION_ARCH}"
    "-DREFERENCE=${PG_CALIBRATION}/SHA256SUMS"
    "-DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/calibration-reproducible" -P
    "${CMAKE_CURRENT_SOURCE_DIR}/cli/calibration_reproducible.cmake")
set_tests_properties(cli.calibration_fixtures_reproducible
                     PROPERTIES REQUIRED_FILES "${PG_CALIBRATION}/SHA256SUMS" TIMEOUT 300)

# 1.0.1: every registered CLI test that runs a configuration-reading
# subcommand passes an explicit policy, allowlist and rules directory (see
# packguard_cli_test()). Reads the generated CTestTestfile.cmake, so a test
# added with a bare add_test() is caught too.
add_test(NAME cli.hermetic_configuration
         COMMAND ${CMAKE_COMMAND} "-DTEST_FILE=${CMAKE_CURRENT_BINARY_DIR}/CTestTestfile.cmake"
                 -P "${CMAKE_CURRENT_SOURCE_DIR}/cli/check_hermetic.cmake")
