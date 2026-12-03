# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# Phase 5B: the manual pages document exactly the interface the binary has.
#   * packguard(1) names every subcommand of `packguard --help` and every
#     option of every `packguard <command> --help`, every exit status and
#     every frozen error code;
#   * the pages rendered for the configured prefix name the default paths
#     the binary prints in its --help (so path rewriting cannot go stale);
#   * packguard-rules(5) lists every frozen rule identifier;
#   * the completions name every subcommand.
#
#   cmake -DPACKGUARD=<binary> -DSOURCE_DIR=<repo> -DRENDERED_MAN_DIR=<dir>
#         -P check_docs.cmake

if(NOT PACKGUARD OR NOT SOURCE_DIR OR NOT RENDERED_MAN_DIR)
  message(FATAL_ERROR "PACKGUARD, SOURCE_DIR and RENDERED_MAN_DIR must be defined")
endif()

set(failures "")

# Reads a roff page and reduces it to searchable text: "\-" becomes "-",
# font and spacing escapes disappear.
function(read_roff path out_var)
  file(READ "${path}" text)
  string(REPLACE "\\-" "-" text "${text}")
  string(REPLACE "\\&" "" text "${text}")
  string(REPLACE "\\c" "" text "${text}")
  string(REPLACE "\\e" "\\" text "${text}")
  string(REGEX REPLACE "\\\\f[BIRP]" "" text "${text}")
  set(${out_var}
      "${text}"
      PARENT_SCOPE)
endfunction()

read_roff("${SOURCE_DIR}/man/packguard.1" man1)
read_roff("${SOURCE_DIR}/man/packguard-rules.5" rules5)
read_roff("${SOURCE_DIR}/man/packguard-policy.5" policy5)
read_roff("${RENDERED_MAN_DIR}/man1/packguard.1" man1_rendered)
foreach(completion packguard.bash _packguard packguard.fish)
  file(READ "${SOURCE_DIR}/completions/${completion}" completion_${completion})
endforeach()

execute_process(
  COMMAND "${PACKGUARD}" --help
  RESULT_VARIABLE rc
  OUTPUT_VARIABLE help)
if(NOT rc EQUAL 0)
  message(FATAL_ERROR "packguard --help exited ${rc}")
endif()

# --- Subcommands ---------------------------------------------------------------------------
# The "Subcommands:" section (CLI11 2.6: "SUBCOMMANDS:") ends at the first
# blank line.
string(REGEX MATCH "\n(Subcommands|SUBCOMMANDS):\n.*" section "${help}")
if(NOT section)
  message(FATAL_ERROR "packguard --help has no subcommand list:\n${help}")
endif()
string(FIND "${section}" "\n\n" end)
string(SUBSTRING "${section}" 0 ${end} section)
string(REGEX MATCHALL "\n  [a-z][a-z-]+" command_lines "${section}")
set(commands "")
foreach(line ${command_lines})
  string(STRIP "${line}" command)
  list(APPEND commands "${command}")
endforeach()
set(expected_commands scan scan-pkgbuild diff scan-hook verify-policy verify-allowlist verify-rules)
if(NOT "${commands}" STREQUAL "${expected_commands}")
  list(APPEND failures "packguard --help lists [${commands}], expected [${expected_commands}]")
endif()
foreach(command ${commands})
  string(FIND "${man1}" "\n.B packguard ${command}" pos)
  if(pos EQUAL -1)
    list(APPEND failures "packguard.1: SYNOPSIS lacks 'packguard ${command}'")
  endif()
  string(REGEX MATCH "\n\\.TP\n\\.BI? ${command}( |\n)" entry "${man1}")
  if(NOT entry)
    list(APPEND failures "packguard.1: COMMANDS lacks an entry for '${command}'")
  endif()
  foreach(completion packguard.bash _packguard packguard.fish)
    string(FIND "${completion_${completion}}" "${command}" pos)
    if(pos EQUAL -1)
      list(APPEND failures "completions/${completion} lacks '${command}'")
    endif()
  endforeach()

  # --- Options of the subcommand ---------------------------------------------------------
  execute_process(
    COMMAND "${PACKGUARD}" ${command} --help
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE command_help)
  if(NOT rc EQUAL 0)
    list(APPEND failures "packguard ${command} --help exited ${rc}")
    continue()
  endif()
  # Option rows: "  -h,--help" (CLI11 2.4), "  -h,     --help" and
  # "          --policy TEXT" (CLI11 2.6).
  string(REGEX MATCHALL "\n +-[a-z-]+(, *--[a-z][a-z-]*)?" option_lines "\n${command_help}")
  foreach(option_line ${option_lines})
    string(REGEX REPLACE "[ \n]" "" option_line "${option_line}")
    string(REPLACE "," ";" options "${option_line}")
    foreach(option ${options})
      # Options appear in roff as \fB--x\fP, ".B --x", ".BR --x" or ".BI --x".
      string(REGEX MATCH "(^|[^a-z-])${option}([^a-z-]|$)" found "${man1}")
      if(NOT found)
        list(APPEND failures "packguard.1 does not document '${command} ${option}'")
      endif()
    endforeach()
  endforeach()
endforeach()

# --- Exit statuses and error codes ---------------------------------------------------------
string(FIND "${man1}" "\n.SH EXIT STATUS\n" pos)
if(pos EQUAL -1)
  list(APPEND failures "packguard.1 has no EXIT STATUS section")
endif()
foreach(code 0 1 2 10 20 30)
  string(FIND "${man1}" "\n.TP\n.B ${code}\n" pos)
  if(pos EQUAL -1)
    list(APPEND failures "packguard.1: EXIT STATUS lacks ${code}")
  endif()
endforeach()
string(FIND "${man1}" " [role stderr (N bytes): excerpt]" pos)
if(pos EQUAL -1)
  list(APPEND failures "packguard.1 does not describe the '[<role> stderr (N bytes): ...]' suffix")
endif()
file(STRINGS "${SOURCE_DIR}/tests/data/frozen/error-codes-1.0.txt" error_rows REGEX "^[a-z]")
foreach(row ${error_rows})
  string(REGEX MATCH "^[a-z_]+" error_code "${row}")
  string(FIND "${man1}" "${error_code}" pos)
  if(pos EQUAL -1)
    list(APPEND failures "packguard.1: DIAGNOSTICS lacks the error code '${error_code}'")
  endif()
endforeach()

# --- Frozen rule identifiers ---------------------------------------------------------------
file(STRINGS "${SOURCE_DIR}/tests/data/frozen/rule-ids-1.0.txt" rule_rows REGEX "^[a-z]")
list(LENGTH rule_rows rule_count)
if(rule_count LESS 1)
  list(APPEND failures "tests/data/frozen/rule-ids-1.0.txt lists no rule")
endif()
foreach(row ${rule_rows})
  string(REGEX MATCH "[A-Z][A-Z0-9._-]+$" rule_id "${row}")
  string(FIND "${rules5}" "\n.B ${rule_id}\n" pos)
  if(pos EQUAL -1)
    list(APPEND failures "packguard-rules.5: RULE IDENTIFIERS lacks ${rule_id}")
  endif()
endforeach()

# --- Configured default paths --------------------------------------------------------------
string(REGEX MATCHALL "\n *(policy|allowlist|rule packs|data) +/[^ \n]+" path_lines "${help}")
list(LENGTH path_lines n)
if(NOT n EQUAL 4)
  list(APPEND failures "packguard --help does not list the four default locations")
endif()
foreach(line ${path_lines})
  string(REGEX MATCH "/[^ \n]+" path "${line}")
  string(REGEX REPLACE "/\\*\\.toml$" "" path "${path}")
  string(FIND "${man1_rendered}" "${path}" pos)
  if(pos EQUAL -1)
    list(APPEND failures "the installed packguard.1 does not mention ${path} (from --help)")
  endif()
endforeach()

if(failures)
  string(REPLACE ";" "\n  " failures "${failures}")
  message(FATAL_ERROR "documentation check failed:\n  ${failures}")
endif()
list(LENGTH commands ncommands)
message(STATUS "manual pages cover ${ncommands} subcommands, their options and ${rule_count} rule identifiers")
