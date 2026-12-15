# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# 1.0.1: the CLI tests never read the system configuration. Every registered
# cli.* test whose command runs a configuration-reading subcommand (scan,
# scan-pkgbuild, diff, scan-hook; verify-rules) must pass --policy,
# --allowlist and --rules-dir (verify-rules: --rules-dir) after the
# subcommand, each with a value. Otherwise packguard falls back to
# <sysconfdir>/packguard, and the suite's results depend on whether, and how,
# PackGuard is installed on the build host: 1.0.0 failed 172 tests when
# built unprivileged on a host with the Debian package installed.
#
#   cmake -DTEST_FILE=<build>/tests/CTestTestfile.cmake -P check_hermetic.cmake

if(NOT DEFINED TEST_FILE OR NOT EXISTS "${TEST_FILE}")
  message(FATAL_ERROR "TEST_FILE must name the generated CTestTestfile.cmake")
endif()

set(subcommands scan scan-pkgbuild diff scan-hook verify-rules)
# Read the file as text, not as a CMake list: test regexes contain ';' and
# unbalanced '[' or ']', which would merge lines into one list element.
file(READ "${TEST_FILE}" content)
string(REPLACE ";" "@PG_SEMICOLON@" content "${content}")
string(REPLACE "[" "@PG_LB@" content "${content}")
string(REPLACE "]" "@PG_RB@" content "${content}")
string(REPLACE "\n" ";" lines "${content}")
set(checked 0)
set(failures "")
foreach(line IN LISTS lines)
  if(NOT line MATCHES "^add_test\\(@PG_LB@=@PG_LB@(cli\\.[^@]+)@PG_RB@=@PG_RB@")
    continue()
  endif()
  set(name "${CMAKE_MATCH_1}")
  if(NOT line MATCHES "\"-DARGS=([^\"]*)\"")
    continue()  # not a packguard_cli_test() command
  endif()
  string(REPLACE "|" ";" args "${CMAKE_MATCH_1}")
  list(FIND args "--help" help_at)
  set(at -1)
  set(i 0)
  foreach(arg IN LISTS args)
    list(FIND subcommands "${arg}" known)
    if(NOT known EQUAL -1)
      set(at ${i})
      break()
    endif()
    math(EXPR i "${i} + 1")
  endforeach()
  if(at EQUAL -1 OR NOT help_at EQUAL -1)
    continue()
  endif()
  list(GET args ${at} subcommand)
  if(subcommand STREQUAL "verify-rules")
    set(required --rules-dir)
  else()
    set(required --policy --allowlist --rules-dir)
  endif()
  list(LENGTH args n)
  foreach(option IN LISTS required)
    list(FIND args "${option}" option_at)
    math(EXPR value_at "${option_at} + 1")
    if(option_at LESS_EQUAL at OR value_at GREATER_EQUAL n)
      list(APPEND failures "${name}: ${subcommand} without an explicit ${option}")
    else()
      list(GET args ${value_at} value)
      if(value STREQUAL "" OR value MATCHES "^--")
        list(APPEND failures "${name}: ${option} has no value")
      endif()
    endif()
  endforeach()
  math(EXPR checked "${checked} + 1")
endforeach()

if(checked LESS 100)
  message(FATAL_ERROR "only ${checked} configuration-reading CLI tests found in ${TEST_FILE}; "
                      "the CTestTestfile format is not understood")
endif()
if(failures)
  list(LENGTH failures count)
  string(REPLACE ";" "\n  " failures "${failures}")
  message(FATAL_ERROR "${count} CLI test(s) would read the system configuration:\n  ${failures}")
endif()
message(STATUS "${checked} configuration-reading CLI tests pass an explicit policy, allowlist "
               "and rules directory")
