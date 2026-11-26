# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# Runs PackGuard and asserts its exact exit code (CTest itself only
# distinguishes zero from non-zero).
#
#   -DPACKGUARD=<binary> -DEXPECTED=<code> -DARGS=<a|b|c>
#   [-DSTDIN=<file>] [-DSTDOUT_REGEX=<re>] [-DSTDERR_REGEX=<re>]

if(NOT DEFINED PACKGUARD OR NOT DEFINED EXPECTED)
  message(FATAL_ERROR "PACKGUARD and EXPECTED must be defined")
endif()

if(ARGS STREQUAL "")
  set(arg_list "")
else()
  string(REPLACE "|" ";" arg_list "${ARGS}")
endif()

if(STDIN)
  set(input_file "${STDIN}")
else()
  set(input_file "/dev/null")
endif()

execute_process(
  COMMAND "${PACKGUARD}" ${arg_list}
  INPUT_FILE "${input_file}"
  RESULT_VARIABLE rc
  OUTPUT_VARIABLE out
  ERROR_VARIABLE err)

message(STATUS "exit code: ${rc}")
message(STATUS "stdout:\n${out}")
message(STATUS "stderr:\n${err}")

if(NOT rc STREQUAL "${EXPECTED}")
  message(FATAL_ERROR "expected exit code ${EXPECTED}, got '${rc}'")
endif()
if(STDOUT_REGEX AND NOT out MATCHES "${STDOUT_REGEX}")
  message(FATAL_ERROR "stdout does not match: ${STDOUT_REGEX}")
endif()
if(STDERR_REGEX AND NOT err MATCHES "${STDERR_REGEX}")
  message(FATAL_ERROR "stderr does not match: ${STDERR_REGEX}")
endif()
# Sanitizer reports must never be ignored, whatever the exit code.
if(err MATCHES "ERROR: AddressSanitizer|runtime error:|ERROR: LeakSanitizer")
  message(FATAL_ERROR "sanitizer report detected")
endif()
