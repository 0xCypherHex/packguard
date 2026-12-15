# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# 1.0.1: the calibration fixtures are reproducible. Builds them a second time
# into WORK_DIR and requires the same SHA256SUMS as the build tree's set.
#
#   cmake -DGENERATOR=<packguard_calibration_fixtures> -DSPEC=<fixtures.toml>
#         -DELF=<payload> -DARCH=<debian-arch> -DREFERENCE=<SHA256SUMS>
#         -DWORK_DIR=<scratch> -P calibration_reproducible.cmake

foreach(var GENERATOR SPEC ELF ARCH REFERENCE WORK_DIR)
  if(NOT DEFINED ${var} OR "${${var}}" STREQUAL "")
    message(FATAL_ERROR "${var} must be defined")
  endif()
endforeach()

file(REMOVE_RECURSE "${WORK_DIR}")
execute_process(
  COMMAND "${GENERATOR}" --spec "${SPEC}" --elf "${ELF}" --arch "${ARCH}" --out "${WORK_DIR}"
  RESULT_VARIABLE rc
  OUTPUT_VARIABLE out
  ERROR_VARIABLE err)
if(NOT rc EQUAL 0)
  message(FATAL_ERROR "fixture generator exited ${rc}:\n${out}${err}")
endif()
file(READ "${REFERENCE}" reference)
file(READ "${WORK_DIR}/SHA256SUMS" again)
file(REMOVE_RECURSE "${WORK_DIR}")
if(NOT reference STREQUAL again)
  message(FATAL_ERROR "the calibration fixtures differ between two builds:\n--- build tree\n"
                      "${reference}--- rebuilt\n${again}")
endif()
string(REGEX MATCHALL "\n" lines "${reference}")
list(LENGTH lines n)
message(STATUS "${n} calibration fixtures rebuilt byte-identically")
