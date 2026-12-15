# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# Phase 5B: the manual pages are valid roff. Each page given is checked with
# every available formatter:
#   mandoc -T lint -W style        no message at all, style level included;
#   groff -man -t -ww -z           no warning (all warning categories), with
#                                  the man macros' CHECKSTYLE diagnostics on;
#   1.0.1: typeset on both paper sizes and on a terminal, with no message:
#   groff -man -t -ww -Tps -dpaper=a4|letter, groff -man -t -ww -Tutf8,
#   mandoc -T ps -O paper=a4|letter -W warning.
# Both the source pages and the pages rendered for the configured prefix are
# passed, so the path rewriting cannot break the markup.
#
#   cmake "-DPAGES=<page|page|...>" -P check_man.cmake
#
# Prints PACKGUARD_TEST_SKIPPED when neither mandoc nor groff is installed.

if(NOT PAGES)
  message(FATAL_ERROR "PAGES must be defined")
endif()
string(REPLACE "|" ";" PAGES "${PAGES}")

find_program(MANDOC_PROGRAM mandoc)
find_program(GROFF_PROGRAM groff)
if(NOT MANDOC_PROGRAM AND NOT GROFF_PROGRAM)
  message(STATUS "PACKGUARD_TEST_SKIPPED: neither mandoc nor groff is installed")
  return()
endif()

set(failures "")
set(checked "")
foreach(page ${PAGES})
  if(NOT EXISTS "${page}")
    list(APPEND failures "${page}: missing")
    continue()
  endif()
  file(READ "${page}" text)
  # man(1) runs tbl only when the first line is the preprocessor comment
  # '\" t; the SPDX header follows it.
  if(NOT text MATCHES "^('\\\\\" t\n)?\\.\\\\\" SPDX-License-Identifier: GPL-3\\.0-or-later\n\\.\\\\\" Copyright \\(C\\) 2026 PackGuard Contributors\n")
    list(APPEND failures "${page}: missing SPDX header")
  endif()
  if(text MATCHES "\n\\.TS\n" AND NOT text MATCHES "^'\\\\\" t\n")
    list(APPEND failures "${page} uses tbl but does not start with '\\\" t")
  endif()
  if(NOT text MATCHES "\n\\.TH [A-Z-]+ [15] [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9] \"PackGuard ")
    list(APPEND failures "${page}: .TH must give the section, an ISO date and \"PackGuard <version>\"")
  endif()
  if(MANDOC_PROGRAM)
    execute_process(
      COMMAND "${MANDOC_PROGRAM}" -T lint -W style "${page}"
      RESULT_VARIABLE rc
      OUTPUT_VARIABLE out
      ERROR_VARIABLE err)
    if(NOT rc EQUAL 0 OR NOT "${out}${err}" STREQUAL "")
      list(APPEND failures "mandoc ${page} (exit ${rc}):\n${out}${err}")
    endif()
    foreach(paper a4 letter)
      execute_process(
        COMMAND "${MANDOC_PROGRAM}" -T ps -O "paper=${paper}" -W warning "${page}"
        RESULT_VARIABLE rc
        OUTPUT_QUIET
        ERROR_VARIABLE err)
      if(NOT rc EQUAL 0 OR NOT "${err}" STREQUAL "")
        list(APPEND failures "mandoc -T ps -O paper=${paper} ${page} (exit ${rc}):\n${err}")
      endif()
    endforeach()
    list(APPEND checked mandoc)
  endif()
  if(GROFF_PROGRAM)
    execute_process(
      COMMAND "${GROFF_PROGRAM}" -man -t -ww -z -rCHECKSTYLE=10 "${page}"
      RESULT_VARIABLE rc
      OUTPUT_VARIABLE out
      ERROR_VARIABLE err)
    if(NOT rc EQUAL 0 OR NOT "${out}${err}" STREQUAL "")
      list(APPEND failures "groff ${page} (exit ${rc}):\n${out}${err}")
    endif()
    foreach(device "-Tps;-dpaper=a4;-P-pa4" "-Tps;-dpaper=letter;-P-pletter" "-Tutf8")
      execute_process(
        COMMAND "${GROFF_PROGRAM}" -man -t -ww ${device} "${page}"
        RESULT_VARIABLE rc
        OUTPUT_QUIET
        ERROR_VARIABLE err)
      if(NOT rc EQUAL 0 OR NOT "${err}" STREQUAL "")
        list(APPEND failures "groff ${device} ${page} (exit ${rc}):\n${err}")
      endif()
    endforeach()
    list(APPEND checked groff)
  endif()
endforeach()

if(failures)
  string(REPLACE ";" "\n  " failures "${failures}")
  message(FATAL_ERROR "manual page check failed:\n  ${failures}")
endif()
list(REMOVE_DUPLICATES checked)
list(LENGTH PAGES n)
message(STATUS "${n} manual pages are clean (${checked})")
