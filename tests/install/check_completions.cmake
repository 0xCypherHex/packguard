# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# Phase 5B: the shell completions (completions/) are syntactically valid and
# offer exactly what the binary accepts. For every installed shell (bash,
# with and without the bash-completion library, zsh and fish) the
# completion is driven for a set of command lines; the candidates must match
# the expected sets, and `packguard <command> --<Tab>` must offer exactly the
# long options that `packguard <command> --help` lists, so the completions
# cannot drift from the CLI.
#
#   cmake -DPACKGUARD=<binary> -DSOURCE_DIR=<repo> -P check_completions.cmake
#
# Prints PACKGUARD_TEST_SKIPPED when no supported shell is installed.

if(NOT PACKGUARD OR NOT SOURCE_DIR)
  message(FATAL_ERROR "PACKGUARD and SOURCE_DIR must be defined")
endif()

set(completions "${SOURCE_DIR}/completions")
set(probes "${SOURCE_DIR}/tests/install")
find_program(BASH_PROGRAM bash)
find_program(ZSH_PROGRAM zsh)
find_program(FISH_PROGRAM fish)
set(bash_completion_lib "")
foreach(candidate /usr/share/bash-completion/bash_completion /usr/local/share/bash-completion/bash_completion)
  if(EXISTS "${candidate}")
    set(bash_completion_lib "${candidate}")
    break()
  endif()
endforeach()
if(NOT BASH_PROGRAM AND NOT ZSH_PROGRAM AND NOT FISH_PROGRAM)
  message(STATUS "PACKGUARD_TEST_SKIPPED: no bash, zsh or fish installed")
  return()
endif()

set(failures "")
macro(fail_check text)
  list(APPEND failures "${text}")
endmacro()

# --- Expected candidates -------------------------------------------------------------------
set(commands scan scan-pkgbuild diff scan-hook verify-policy verify-allowlist verify-rules)
set(probe_lines "")
macro(expect line)
  list(APPEND probe_lines "${line}")
  string(MAKE_C_IDENTIFIER "${line}" _key)
  set(expected_${_key} ${ARGN})
  list(SORT expected_${_key})
endmacro()

expect("packguard " ${commands})
expect("packguard sc" scan scan-pkgbuild scan-hook)
expect("packguard verify-" verify-policy verify-allowlist verify-rules)
expect("packguard --" --help --version)
expect("packguard scan --format " terminal json sarif)
expect("packguard diff --profile " permissive balanced strict)
expect("packguard scan-hook --a" --apt --allowlist)
expect("packguard scan-hook --pacman --a" --allowlist)
expect("packguard scan-hook --apt --p" --policy --profile)

# `packguard <command> --` offers exactly the long options of `<command> --help`.
foreach(cmd ${commands})
  execute_process(
    COMMAND "${PACKGUARD}" ${cmd} --help
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE help)
  if(NOT rc EQUAL 0)
    message(FATAL_ERROR "packguard ${cmd} --help exited ${rc}")
  endif()
  # CLI11 2.4 prints "  -h,--help", CLI11 2.6 "  -h,     --help" and
  # "          --policy TEXT": option rows start with blanks and a dash.
  string(REGEX MATCHALL "\n +(-[a-z], *)?--[a-z][a-z-]*" option_lines "\n${help}")
  set(long_options "")
  foreach(option_line ${option_lines})
    string(REGEX MATCH "--[a-z][a-z-]*$" option "${option_line}")
    list(APPEND long_options "${option}")
  endforeach()
  list(REMOVE_DUPLICATES long_options)
  if(NOT long_options)
    message(FATAL_ERROR "no options found in 'packguard ${cmd} --help'")
  endif()
  expect("packguard ${cmd} --" ${long_options})
endforeach()

# --- Probe parsing ---------------------------------------------------------------------------
# Output: "== <line>" followed by one candidate per line.
macro(check_probe shell output)
  string(REPLACE "\r" "" _out "${output}")
  string(REPLACE ";" "\\;" _out "${_out}")
  string(REPLACE "\n" ";" _out_lines "${_out}")
  set(_current "")
  foreach(_l ${probe_lines})
    string(MAKE_C_IDENTIFIER "${_l}" _key)
    set(got_${_key} "")
    set(seen_${_key} FALSE)
  endforeach()
  foreach(_row ${_out_lines})
    if(_row MATCHES "^== (.*)$")
      string(MAKE_C_IDENTIFIER "${CMAKE_MATCH_1}" _current)
      set(seen_${_current} TRUE)
    elseif(NOT _row STREQUAL "" AND _current)
      # fish appends "<tab><description>"; files may carry a trailing '/'.
      string(REGEX REPLACE "\t.*$" "" _row "${_row}")
      list(APPEND got_${_current} "${_row}")
    endif()
  endforeach()
  foreach(_l ${probe_lines})
    string(MAKE_C_IDENTIFIER "${_l}" _key)
    if(NOT seen_${_key})
      fail_check("${shell}: no result for '${_l}'")
      continue()
    endif()
    set(_got ${got_${_key}})
    if(_got)
      list(REMOVE_DUPLICATES _got)
      list(SORT _got)
    endif()
    if(NOT "${_got}" STREQUAL "${expected_${_key}}")
      fail_check("${shell}: '${_l}<Tab>' offers [${_got}], expected [${expected_${_key}}]")
    endif()
  endforeach()
endmacro()

set(ran "")

# --- bash ------------------------------------------------------------------------------------
if(BASH_PROGRAM)
  execute_process(COMMAND "${BASH_PROGRAM}" -n "${completions}/packguard.bash" RESULT_VARIABLE rc
                  ERROR_VARIABLE err)
  if(NOT rc EQUAL 0)
    fail_check("bash -n completions/packguard.bash: ${err}")
  endif()
  execute_process(
    COMMAND "${BASH_PROGRAM}" --norc --noprofile "${probes}/bash_completion_probe.bash"
            "${completions}/packguard.bash" ${probe_lines}
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE out
    ERROR_VARIABLE err)
  if(NOT rc EQUAL 0 OR NOT err STREQUAL "")
    fail_check("bash probe failed (${rc}): ${err}")
  else()
    check_probe("bash" "${out}")
  endif()
  list(APPEND ran bash)
  if(bash_completion_lib)
    execute_process(
      COMMAND "${BASH_PROGRAM}" --norc --noprofile "${probes}/bash_completion_probe.bash"
              "${completions}/packguard.bash" --with-bash-completion "${bash_completion_lib}"
              ${probe_lines}
      RESULT_VARIABLE rc
      OUTPUT_VARIABLE out
      ERROR_VARIABLE err)
    if(NOT rc EQUAL 0 OR NOT err STREQUAL "")
      fail_check("bash (bash-completion) probe failed (${rc}): ${err}")
    else()
      check_probe("bash+bash-completion" "${out}")
    endif()
    list(APPEND ran bash-completion)
  endif()
endif()

# --- zsh -------------------------------------------------------------------------------------
if(ZSH_PROGRAM)
  execute_process(COMMAND "${ZSH_PROGRAM}" -n "${completions}/_packguard" RESULT_VARIABLE rc
                  ERROR_VARIABLE err)
  if(NOT rc EQUAL 0)
    fail_check("zsh -n completions/_packguard: ${err}")
  endif()
  execute_process(
    COMMAND "${ZSH_PROGRAM}" -f "${probes}/zsh_completion_probe.zsh" "${completions}" ${probe_lines}
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE out
    ERROR_VARIABLE err
    TIMEOUT 240)
  if(NOT rc EQUAL 0)
    fail_check("zsh probe failed (${rc}): ${err}")
  else()
    check_probe("zsh" "${out}")
  endif()
  list(APPEND ran zsh)
endif()

# --- fish ------------------------------------------------------------------------------------
if(FISH_PROGRAM)
  execute_process(COMMAND "${FISH_PROGRAM}" --no-execute "${completions}/packguard.fish"
                  RESULT_VARIABLE rc ERROR_VARIABLE err)
  if(NOT rc EQUAL 0)
    fail_check("fish --no-execute completions/packguard.fish: ${err}")
  endif()
  execute_process(
    COMMAND
      "${FISH_PROGRAM}" --no-config -c
      "source $argv[1]; for line in $argv[2..-1]; echo \"== $line\"; complete -C \"$line\"; end"
      "${completions}/packguard.fish" ${probe_lines}
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE out
    ERROR_VARIABLE err)
  if(NOT rc EQUAL 0 OR NOT err STREQUAL "")
    fail_check("fish probe failed (${rc}): ${err}")
  else()
    check_probe("fish" "${out}")
  endif()
  list(APPEND ran fish)
endif()

if(failures)
  string(REPLACE ";" "\n  " failures "${failures}")
  message(FATAL_ERROR "completion check failed:\n  ${failures}")
endif()
list(LENGTH probe_lines n)
message(STATUS "completions OK in ${ran} (${n} command lines each)")
