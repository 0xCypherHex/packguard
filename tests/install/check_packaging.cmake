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

set(maintainer_scripts "${pkg}/debian/preinst" "${pkg}/debian/postinst" "${pkg}/debian/postrm")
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

# 1.0.1: the documentation lists name exactly what the install rules install
# into DOCDIR (README.md, SECURITY.md, CHANGELOG.md, docs/, examples/), and
# every listed path exists. Debian and RPM build with PACKGUARD_INSTALL_DOCS=OFF
# and install these files through debian/docs, debian/examples,
# dh_installchangelogs and %doc; Arch installs them with cmake --install.
macro(read_list path out)
  file(STRINGS "${path}" _lines)
  set(${out} "")
  foreach(_line ${_lines})
    if(NOT _line MATCHES "^#" AND NOT _line STREQUAL "")
      list(APPEND ${out} "${_line}")
    endif()
  endforeach()
endmacro()
foreach(list_file docs examples)
  file(READ "${pkg}/debian/${list_file}" text)
  if(NOT text MATCHES "^# SPDX-License-Identifier: GPL-3\\.0-or-later\n# Copyright \\(C\\) 2026 PackGuard Contributors\n")
    list(APPEND failures "debian/${list_file} must start with the SPDX header")
  endif()
  read_list("${pkg}/debian/${list_file}" entries)
  foreach(entry ${entries})
    if(NOT EXISTS "${SOURCE_DIR}/${entry}")
      list(APPEND failures "debian/${list_file} names ${entry}, which does not exist")
    endif()
  endforeach()
  set(debian_${list_file} "${entries}")
endforeach()
foreach(want README.md SECURITY.md docs)
  list(FIND debian_docs "${want}" at)
  if(at EQUAL -1)
    list(APPEND failures "debian/docs does not list ${want}")
  endif()
endforeach()
foreach(want examples/allowlist.toml examples/rules.d)
  list(FIND debian_examples "${want}" at)
  if(at EQUAL -1)
    list(APPEND failures "debian/examples does not list ${want}")
  endif()
endforeach()
# 1.0.3: the lintian overrides cover only the GCC 14 spelling-error-in-binary
# false positives, each one word, for the installed binary.
file(READ "${pkg}/debian/packguard.lintian-overrides" overrides_text)
if(NOT overrides_text MATCHES "^# SPDX-License-Identifier: GPL-3\\.0-or-later\n# Copyright \\(C\\) 2026 PackGuard Contributors\n")
  list(APPEND failures "debian/packguard.lintian-overrides must start with the SPDX header")
endif()
read_list("${pkg}/debian/packguard.lintian-overrides" overrides)
foreach(entry ${overrides})
  if(NOT entry MATCHES "^packguard: spelling-error-in-binary [a-z]+ \\* \\[usr/bin/packguard\\]$")
    list(APPEND failures "debian/packguard.lintian-overrides: unexpected override '${entry}'")
  endif()
endforeach()
list(LENGTH overrides overrides_count)
if(NOT overrides_count EQUAL 4)
  list(APPEND failures "debian/packguard.lintian-overrides: expected 4 overrides, found ${overrides_count}")
endif()

file(READ "${pkg}/debian/rules" debian_rules)
if(NOT debian_rules MATCHES "\noverride_dh_installchangelogs:\n\tdh_installchangelogs CHANGELOG\\.md\n")
  list(APPEND failures "debian/rules does not install CHANGELOG.md as the upstream changelog")
endif()
file(READ "${pkg}/rpm/packguard.spec" spec_text)
if(NOT spec_text MATCHES "\n%doc README\\.md SECURITY\\.md CHANGELOG\\.md docs examples\n")
  list(APPEND failures "rpm/packguard.spec: %doc must list README.md SECURITY.md CHANGELOG.md docs examples")
endif()
file(READ "${pkg}/arch/PKGBUILD" pkgbuild_text)
if(pkgbuild_text MATCHES "PACKGUARD_INSTALL_DOCS=OFF")
  list(APPEND failures "arch/PKGBUILD must install the documentation and examples (PACKGUARD_INSTALL_DOCS)")
endif()
foreach(path CHANGELOG.md docs examples/allowlist.toml examples/rules.d)
  if(NOT EXISTS "${SOURCE_DIR}/${path}")
    list(APPEND failures "${path} is missing from the source tree")
  endif()
endforeach()
list(APPEND ran "documentation lists")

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
