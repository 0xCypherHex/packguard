# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# libFuzzer harnesses. Configure with Clang:
#   CXX=clang++ cmake -S . -B build-fuzz -DPACKGUARD_BUILD_FUZZERS=ON \
#       -DPACKGUARD_ENABLE_SANITIZERS=ON -DCMAKE_BUILD_TYPE=Debug
#   ./build-fuzz/fuzz/fuzz_policy_parser -max_total_time=60

foreach(target fuzz_policy_parser fuzz_terminal_sanitizer fuzz_hook_input fuzz_ipc_decoder)
  add_executable(${target} ${target}.cpp)
  target_link_libraries(${target} PRIVATE packguard_lib packguard_build_options)
  target_link_options(${target} PRIVATE -fsanitize=fuzzer)
endforeach()

# Phase 2: archive ingestion (magic bytes, libarchive, bomb guard, manifest,
# IPC round trip, container analyzer). The source lives with the corpus
# tests; seed it with the output of packguard_corpus_gen.
add_executable(fuzz_archive_ingestion "${PROJECT_SOURCE_DIR}/tests/fuzz/fuzz_archive_ingestion.cpp")
target_link_libraries(fuzz_archive_ingestion PRIVATE packguard_lib packguard_build_options)
target_link_options(fuzz_archive_ingestion PRIVATE -fsanitize=fuzzer)

# Phase 3: the script analyzer (tree-sitter parse, repair pass, script
# model, detectors) and the declarative rule-pack loader + IPC frame. Seed
# fuzz_bash_ast with real maintainer scripts prefixed by a kind byte
# (0 = Debian maintainer, 1 = .install, 2 = PKGBUILD), fuzz_toml_rules with
# rules/default/ast_rules.toml and tests/data/rules/*/*.toml.
foreach(target fuzz_bash_ast fuzz_toml_rules)
  add_executable(${target} ${target}.cpp)
  target_link_libraries(${target} PRIVATE packguard_lib packguard_build_options)
  target_link_options(${target} PRIVATE -fsanitize=fuzzer)
endforeach()

# Phase 4A: the ELF hardening analyzer (bounded header parser, libelf over
# in-place and condensed images, dynamic/note decoding, packer scans) and the
# security.capability decoder. The first byte selects condensed mode,
# privilege, architecture and install path; seed it with real binaries and
# the ELF members of the elf-*.deb corpus fixtures, prefixed by that byte.
add_executable(fuzz_elf_analyzer fuzz_elf_analyzer.cpp)
target_link_libraries(fuzz_elf_analyzer PRIVATE packguard_lib packguard_build_options)
target_link_options(fuzz_elf_analyzer PRIVATE -fsanitize=fuzzer)

# Phase 4B: the Perl maintainer script analyzer (bounded lexer, interpolation
# and nested code regions, constant folding, detectors, rendering of commands
# and file operations as shell for the Phase 3 analyzer). The first byte
# selects small limits and whether a Bash grammar is available. Seed it with
# Debian Perl maintainer scripts (debconf config scripts) and the Perl
# fixtures of tests/corpus, each prefixed by that byte.
add_executable(fuzz_perl_analyzer fuzz_perl_analyzer.cpp)
target_link_libraries(fuzz_perl_analyzer PRIVATE packguard_lib packguard_build_options)
target_link_options(fuzz_perl_analyzer PRIVATE -fsanitize=fuzzer)

# Phase 4C: the supervisor-side diff path. The first byte selects version
# ordering (0: dpkg/libalpm properties), relation extraction (1: control /
# .PKGINFO text) or the diff engine (2: two snapshots synthesised from the
# input through validate_snapshot, compare, assess_diff and the reporters;
# the JSON output is checked against schema/report-1.0.schema.json).
add_executable(fuzz_diff_engine fuzz_diff_engine.cpp)
target_include_directories(fuzz_diff_engine PRIVATE "${PROJECT_SOURCE_DIR}/tests/unit")
target_compile_definitions(fuzz_diff_engine PRIVATE PACKGUARD_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
target_link_libraries(fuzz_diff_engine PRIVATE packguard_lib packguard_build_options)
target_link_options(fuzz_diff_engine PRIVATE -fsanitize=fuzzer)

# 1.0.4: the files the system runs after the installation (readers of every
# configuration format, the shell text they yield, the scan of a small
# package). The first byte selects the location, the second one flags; the
# files of the package follow, separated by 0x1e. Seed it with units, udev
# rules, cron and logrotate jobs, each prefixed by those two bytes.
add_executable(fuzz_autorun fuzz_autorun.cpp)
target_link_libraries(fuzz_autorun PRIVATE packguard_lib packguard_build_options)
target_link_options(fuzz_autorun PRIVATE -fsanitize=fuzzer)

# 1.0.4: compares the script model with the commands of generated Bash
# scripts. The input is the sequence of choices of the generator, so no seeds
# are needed (-max_len=400 is a good start).
add_executable(fuzz_shell_reading fuzz_shell_reading.cpp)
target_include_directories(fuzz_shell_reading PRIVATE "${PROJECT_SOURCE_DIR}/tests/unit")
target_link_libraries(fuzz_shell_reading PRIVATE packguard_lib packguard_build_options)
target_link_options(fuzz_shell_reading PRIVATE -fsanitize=fuzzer)
