# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# Phase 5B: the distribution packaging parses with the distributions' own
# tools when they are installed (each check is skipped otherwise):
#   * Debian maintainer scripts: `sh -n` (and dash -n), shellcheck -s sh;
#     debian/rules: make -n; debian/changelog: dpkg-parsechangelog;
#     (the whole debian/ directory is exercised by dpkg-buildpackage and
#     lintian, see claude/phase5-design-notes.md);
#   * Arch PKGBUILD and install scriptlet: bash -n, shellcheck -s bash;
#   * RPM spec: rpmspec -P;
#   * sysusers.d files: systemd-sysusers --dry-run when available.
#
#   cmake -DSOURCE_DIR=<repo> -DWORK_DIR=<scratch> -P check_packaging.cmake

if(NOT SOURCE_DIR OR NOT WORK_DIR)
  message(FATAL_ERROR "SOURCE_DIR and WORK_DIR must be defined")
endif()

set(pkg "${SOURCE_DIR}/packaging")
set(failures "")
set(ran "")
macro(run_check label)
  execute_process(
    COMMAND ${ARGN}
    RESULT_VARIABLE _rc
    OUTPUT_VARIABLE _out
    ERROR_VARIABLE _err)
  if(NOT _rc EQUAL 0)
    list(APPEND failures "${label} (exit ${_rc}):\n${_out}${_err}")
  endif()
  list(APPEND ran "${label}")
endmacro()

find_program(SH_PROGRAM sh)
find_program(DASH_PROGRAM dash)
find_program(BASH_PROGRAM bash)
find_program(SHELLCHECK_PROGRAM shellcheck)
find_program(MAKE_PROGRAM make)
find_program(DPKG_PARSECHANGELOG_PROGRAM dpkg-parsechangelog)
find_program(RPMSPEC_PROGRAM rpmspec)
find_program(SYSUSERS_PROGRAM systemd-sysusers)

set(maintainer_scripts "${pkg}/debian/postinst" "${pkg}/debian/postrm")
foreach(script ${maintainer_scripts})
  get_filename_component(name "${script}" NAME)
  file(READ "${script}" text)
  if(NOT text MATCHES "^#!/bin/sh\n")
    list(APPEND failures "debian/${name} must start with #!/bin/sh")
  endif()
  if(SH_PROGRAM)
    run_check("sh -n debian/${name}" "${SH_PROGRAM}" -n "${script}")
  endif()
  if(DASH_PROGRAM)
    run_check("dash -n debian/${name}" "${DASH_PROGRAM}" -n "${script}")
  endif()
endforeach()
if(SHELLCHECK_PROGRAM)
  run_check("shellcheck debian maintainer scripts" "${SHELLCHECK_PROGRAM}" -s sh ${maintainer_scripts})
endif()

if(MAKE_PROGRAM)
  # Parses debian/rules and expands its overrides without running them.
  run_check("make -n -f debian/rules" "${MAKE_PROGRAM}" -n -s -f "${pkg}/debian/rules"
            override_dh_auto_configure override_dh_auto_install override_dh_auto_test)
endif()
if(DPKG_PARSECHANGELOG_PROGRAM)
  run_check("dpkg-parsechangelog debian/changelog" "${DPKG_PARSECHANGELOG_PROGRAM}" -l
            "${pkg}/debian/changelog")
endif()

foreach(script "${pkg}/arch/PKGBUILD" "${pkg}/arch/packguard.install")
  get_filename_component(name "${script}" NAME)
  if(BASH_PROGRAM)
    run_check("bash -n arch/${name}" "${BASH_PROGRAM}" -n "${script}")
  endif()
endforeach()
if(SHELLCHECK_PROGRAM)
  # PKGBUILD variables are read by makepkg (SC2034); makepkg provides
  # $startdir, $pkgdir and error() (SC2154).
  run_check("shellcheck arch/PKGBUILD" "${SHELLCHECK_PROGRAM}" -s bash -e SC2034,SC2154
            "${pkg}/arch/PKGBUILD")
  run_check("shellcheck arch/packguard.install" "${SHELLCHECK_PROGRAM}" -s bash
            "${pkg}/arch/packguard.install")
endif()

if(RPMSPEC_PROGRAM)
  file(MAKE_DIRECTORY "${WORK_DIR}")
  run_check("rpmspec -P rpm/packguard.spec" "${RPMSPEC_PROGRAM}" -P --define "_topdir ${WORK_DIR}"
            "${pkg}/rpm/packguard.spec")
  execute_process(
    COMMAND "${RPMSPEC_PROGRAM}" -q --srpm --qf "%{NAME} %{VERSION}" --define "_topdir ${WORK_DIR}"
            "${pkg}/rpm/packguard.spec"
    OUTPUT_VARIABLE nv
    ERROR_QUIET)
  if(NOT nv MATCHES "^packguard [0-9]+\\.[0-9]+\\.[0-9]+$")
    list(APPEND failures "rpmspec reports '${nv}' for rpm/packguard.spec")
  endif()
endif()

if(SYSUSERS_PROGRAM)
  file(MAKE_DIRECTORY "${WORK_DIR}/sysusers-root/etc")
  run_check("systemd-sysusers --dry-run" "${SYSUSERS_PROGRAM}" --dry-run "--root=${WORK_DIR}/sysusers-root"
            "${pkg}/debian/sysusers.d/packguard.conf")
endif()

if(failures)
  string(REPLACE ";" "\n  " failures "${failures}")
  message(FATAL_ERROR "packaging check failed:\n  ${failures}")
endif()
if(NOT ran)
  message(STATUS "PACKGUARD_TEST_SKIPPED: no shell, make, dpkg or rpm tool installed")
  return()
endif()
list(LENGTH ran n)
message(STATUS "packaging OK (${n} checks)")
