# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# 1.0.2: with the hook installed under its packaged name, APT lists
# PackGuard's DPkg::Pre-Install-Pkgs command before the commands that
# Debian's apt-listbugs (10apt-listbugs), apt-listchanges (20listchanges) and
# debconf (70debconf) register, so APT runs PackGuard first. apt-config reads
# a private configuration directory (APT_CONFIG names a file that points
# Dir::Etc::parts there and Dir::Etc::main at nothing), so the host's
# /etc/apt never matters. The same check with the pre-1.0.2 name 99packguard
# must put PackGuard last: that proves the check can fail.
#
#   cmake -DHOOK=<configured hooks/00packguard> -DBINARY=<installed binary path>
#         -DWORK_DIR=<scratch> -P check_apt_hook_order.cmake

if(NOT HOOK OR NOT BINARY OR NOT WORK_DIR)
  message(FATAL_ERROR "HOOK, BINARY and WORK_DIR must be defined")
endif()

find_program(APT_CONFIG_PROGRAM apt-config)
if(NOT APT_CONFIG_PROGRAM)
  message(STATUS "PACKGUARD_TEST_SKIPPED: apt-config is not installed")
  return()
endif()

get_filename_component(hook_name "${HOOK}" NAME)
if(NOT hook_name STREQUAL "00packguard")
  message(FATAL_ERROR "the packaged APT hook is ${hook_name}, expected 00packguard")
endif()

# The entries Debian ships, as their packages write them. (Written one by
# one: their text contains ';', which would split a CMake list.)
function(write_debian_entries parts)
  file(WRITE "${parts}/10apt-listbugs" "DPkg::Pre-Install-Pkgs {\"/usr/bin/apt-listbugs apt\";};\n")
  file(WRITE "${parts}/20listchanges"
       "DPkg::Pre-Install-Pkgs { \"/usr/bin/apt-listchanges --apt || test $? -lt 10\"; };\n"
       "DPkg::Tools::Options::/usr/bin/apt-listchanges::Version \"2\";\n")
  file(WRITE "${parts}/70debconf"
       "DPkg::Pre-Install-Pkgs {\"/usr/sbin/dpkg-preconfigure --apt || true\";};\n")
endfunction()

# first_command(<link name> <first> <count>): the first DPkg::Pre-Install-Pkgs
# command apt-config reports when PackGuard's hook is installed as <link name>,
# and how many it lists.
function(first_command link out_first out_count)
  set(dir "${WORK_DIR}/${link}")
  file(REMOVE_RECURSE "${dir}")
  file(MAKE_DIRECTORY "${dir}/parts")
  write_debian_entries("${dir}/parts")
  configure_file("${HOOK}" "${dir}/parts/${link}" COPYONLY)
  file(WRITE "${dir}/apt.conf"
       "Dir::Etc::parts \"${dir}/parts/\";\nDir::Etc::main \"${dir}/no-main.conf\";\n")
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -E env "APT_CONFIG=${dir}/apt.conf" "${APT_CONFIG_PROGRAM}" dump
            DPkg::Pre-Install-Pkgs
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE dump
    ERROR_VARIABLE err)
  if(NOT rc EQUAL 0 OR NOT err STREQUAL "")
    message(FATAL_ERROR "apt-config failed for ${link} (${rc}): ${err}")
  endif()
  # Without the trailing semicolon, which would split the CMake list.
  string(REGEX MATCHALL "DPkg::Pre-Install-Pkgs:: \"[^\n]*\"" entries "${dump}")
  list(LENGTH entries count)
  if(count EQUAL 0)
    message(FATAL_ERROR "apt-config lists no DPkg::Pre-Install-Pkgs command for ${link}:\n${dump}")
  endif()
  list(GET entries 0 first)
  set(${out_first} "${first}" PARENT_SCOPE)
  set(${out_count} ${count} PARENT_SCOPE)
endfunction()

set(packguard_entry "DPkg::Pre-Install-Pkgs:: \"${BINARY} scan-hook --apt\"")

first_command(00packguard first count)
if(NOT count EQUAL 4)
  message(FATAL_ERROR "expected 4 DPkg::Pre-Install-Pkgs commands, apt-config lists ${count}")
endif()
if(NOT first STREQUAL packguard_entry)
  message(FATAL_ERROR "with the hook installed as 00packguard, APT runs first: ${first}")
endif()

first_command(99packguard old_first old_count)
if(old_first STREQUAL packguard_entry)
  message(FATAL_ERROR "the check cannot fail: the pre-1.0.2 name 99packguard also runs first")
endif()

message(STATUS "APT runs PackGuard's hook first (00packguard); as 99packguard it ran after: ${old_first}")
