# SPDX-License-Identifier: GPL-3.0-or-later
set(ENV{LC_ALL} "C")
# Copyright (C) 2026 PackGuard Contributors
#
# Phase 5B: `DESTDIR=<staging> cmake --install <build>` produces exactly the
# documented layout (cmake/PackGuardInstall.cmake):
#   * every file lands at its GNUInstallDirs path, with the expected mode,
#     owned by the installing user, never group- or world-writable, and
#     nothing else is installed (the staged tree is compared entry by entry);
#   * for CMAKE_INSTALL_PREFIX=/usr the paths are the literal FHS ones
#     (/usr/bin/packguard, /etc/packguard/policy.toml, ...);
#   * installed data is byte-identical to its source (rule pack, schema,
#     completions, documentation) or to the configured copy (hook templates
#     with the configured binary path, manual pages and configuration
#     templates with the configured paths);
#   * the installed binary reports the release version, prints the
#     configured default paths, and accepts the installed configuration;
#   * the installed APT hook parses with apt-config when APT is present;
#   * `cmake --install --prefix <other>` is refused.
#
#   cmake -D... -P check_install.cmake   (see tests/CMakeLists.txt)

foreach(var BUILD_DIR STAGING SOURCE_DIR CONFIGURED_DIR PREFIX BINDIR DATADIR MANDIR DOCDIR
            FULL_CONFDIR BASH_DIR ZSH_DIR FISH_DIR VERSION BINARY_FULL PKGDATADIR_FULL
            DEFAULT_POLICY DEFAULT_ALLOWLIST DEFAULT_RULES_DIR)
  if(NOT DEFINED ${var} OR "${${var}}" STREQUAL "")
    message(FATAL_ERROR "${var} must be defined")
  endif()
endforeach()

set(failures "")
macro(fail_check text)
  list(APPEND failures "${text}")
endmacro()

# Absolute install location of a GNUInstallDirs-style (relative) directory.
function(absolute out rel)
  if(IS_ABSOLUTE "${rel}")
    set(${out}
        "${rel}"
        PARENT_SCOPE)
  else()
    set(${out}
        "${PREFIX}/${rel}"
        PARENT_SCOPE)
  endif()
endfunction()
absolute(bindir "${BINDIR}")
absolute(datadir "${DATADIR}")
absolute(mandir "${MANDIR}")
absolute(docdir "${DOCDIR}")
absolute(bashdir "${BASH_DIR}")
absolute(zshdir "${ZSH_DIR}")
absolute(fishdir "${FISH_DIR}")

if(PREFIX STREQUAL "/usr")
  # The distribution layout, spelled out.
  foreach(pair "bindir;/usr/bin" "datadir;/usr/share" "mandir;/usr/share/man" "FULL_CONFDIR;/etc/packguard"
               "docdir;/usr/share/doc/packguard" "BINARY_FULL;/usr/bin/packguard"
               "PKGDATADIR_FULL;/usr/share/packguard" "DEFAULT_POLICY;/etc/packguard/policy.toml"
               "DEFAULT_ALLOWLIST;/etc/packguard/allowlist.toml" "DEFAULT_RULES_DIR;/etc/packguard/rules.d")
    list(GET pair 0 var)
    list(GET pair 1 want)
    if(NOT "${${var}}" STREQUAL "${want}")
      fail_check("prefix /usr: ${var} is '${${var}}', expected '${want}'")
    endif()
  endforeach()
endif()

# --- Expected manifest: <absolute path>|<mode>|<reference file or "-"> -------------------
set(expected "")
macro(expect_file path mode reference)
  list(APPEND expected "${path}|${mode}|${reference}")
endmacro()
expect_file("${bindir}/packguard" 755 -)
expect_file("${datadir}/packguard/rules/default/ast_rules.toml" 644 "${SOURCE_DIR}/rules/default/ast_rules.toml")
expect_file("${datadir}/packguard/schema/report-1.0.schema.json" 644 "${SOURCE_DIR}/schema/report-1.0.schema.json")
expect_file("${datadir}/packguard/hooks/00packguard" 644 "${CONFIGURED_DIR}/hooks/00packguard")
expect_file("${datadir}/packguard/hooks/99-packguard.hook" 644 "${CONFIGURED_DIR}/hooks/99-packguard.hook")
if(PACMAN_HOOK)
  expect_file("${datadir}/libalpm/hooks/99-packguard.hook" 644 "${CONFIGURED_DIR}/hooks/99-packguard.hook")
endif()
expect_file("${FULL_CONFDIR}/policy.toml" 644 "${CONFIGURED_DIR}/config/policy.toml")
expect_file("${FULL_CONFDIR}/allowlist.toml" 644 "${CONFIGURED_DIR}/config/allowlist.toml")
if(MANPAGES)
  expect_file("${mandir}/man1/packguard.1" 644 "${CONFIGURED_DIR}/man/man1/packguard.1")
  expect_file("${mandir}/man5/packguard-policy.5" 644 "${CONFIGURED_DIR}/man/man5/packguard-policy.5")
  expect_file("${mandir}/man5/packguard-rules.5" 644 "${CONFIGURED_DIR}/man/man5/packguard-rules.5")
endif()
if(COMPLETIONS)
  expect_file("${bashdir}/packguard" 644 "${SOURCE_DIR}/completions/packguard.bash")
  expect_file("${zshdir}/_packguard" 644 "${SOURCE_DIR}/completions/_packguard")
  expect_file("${fishdir}/packguard.fish" 644 "${SOURCE_DIR}/completions/packguard.fish")
endif()
if(DOCS)
  foreach(doc COPYING README.md SECURITY.md CHANGELOG.md)
    expect_file("${docdir}/${doc}" 644 "${SOURCE_DIR}/${doc}")
  endforeach()
  # 1.0.1: operational guides and site examples (documentation, never in FULL_CONFDIR).
  # 1.0.2: upgrade notes for the APT hook order fix.
  # 1.0.4: the guide for servers.
  foreach(doc docs/allowlist.md docs/servers.md docs/site-rule-packs.md
              docs/upgrading-to-1.0.1.md docs/upgrading-to-1.0.2.md
              docs/upgrading-to-1.0.4.md examples/allowlist.toml examples/rules.d/50-site-ssh-key-exfil.toml
              examples/rules.d/51-site-statoverride-setuid.toml)
    expect_file("${docdir}/${doc}" 644 "${SOURCE_DIR}/${doc}")
  endforeach()
endif()
set(empty_dirs "${FULL_CONFDIR}/rules.d")

# Every parent directory of an expected entry, up to the root.
set(expected_paths "")
set(expected_dirs "")
foreach(entry ${expected})
  string(REPLACE "|" ";" fields "${entry}")
  list(GET fields 0 path)
  list(APPEND expected_paths "${path}")
endforeach()
foreach(path ${expected_paths} ${empty_dirs})
  get_filename_component(dir "${path}" DIRECTORY)
  while(NOT dir STREQUAL "/" AND NOT dir STREQUAL "")
    list(APPEND expected_dirs "${dir}")
    get_filename_component(dir "${dir}" DIRECTORY)
  endwhile()
endforeach()
list(APPEND expected_dirs ${empty_dirs})
list(REMOVE_DUPLICATES expected_dirs)

# --- Install -------------------------------------------------------------------------------
file(REMOVE_RECURSE "${STAGING}")
execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env "DESTDIR=${STAGING}" "${CMAKE_COMMAND}" --install "${BUILD_DIR}"
  RESULT_VARIABLE rc
  OUTPUT_VARIABLE out
  ERROR_VARIABLE err)
if(NOT rc EQUAL 0)
  message(FATAL_ERROR "cmake --install failed (${rc}):\n${out}${err}")
endif()

execute_process(COMMAND id -u OUTPUT_VARIABLE euid OUTPUT_STRIP_TRAILING_WHITESPACE)

# --- The staged tree, entry by entry -------------------------------------------------------
file(
  GLOB_RECURSE staged
  LIST_DIRECTORIES true
  RELATIVE "${STAGING}"
  "${STAGING}/*")
set(staged_abs "")
foreach(rel ${staged})
  list(APPEND staged_abs "/${rel}")
endforeach()
foreach(path ${staged_abs})
  list(FIND expected_paths "${path}" in_files)
  list(FIND expected_dirs "${path}" in_dirs)
  if(in_files EQUAL -1 AND in_dirs EQUAL -1)
    fail_check("unexpected installed entry ${path}")
  endif()
endforeach()

# stat_entry(<path> <mode> <type>)
macro(check_stat path want_mode want_type)
  execute_process(
    COMMAND stat -c "%a|%u|%F" -- "${STAGING}${path}"
    RESULT_VARIABLE _rc
    OUTPUT_VARIABLE _st
    OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
  if(NOT _rc EQUAL 0)
    fail_check("missing ${path}")
  else()
    string(REPLACE "|" ";" _st "${_st}")
    list(GET _st 0 _mode)
    list(GET _st 1 _uid)
    list(GET _st 2 _type)
    if(NOT _mode STREQUAL "${want_mode}")
      fail_check("${path}: mode ${_mode}, expected ${want_mode}")
    endif()
    if(NOT _uid STREQUAL "${euid}")
      fail_check("${path}: owned by uid ${_uid}, expected ${euid}")
    endif()
    if(NOT _type MATCHES "^${want_type}$")
      fail_check("${path}: ${_type}, expected ${want_type}")
    endif()
  endif()
endmacro()

foreach(dir ${expected_dirs})
  check_stat("${dir}" 755 "directory")
endforeach()
foreach(dir ${empty_dirs})
  file(GLOB contents "${STAGING}${dir}/*")
  if(contents)
    fail_check("${dir} must be empty")
  endif()
endforeach()
foreach(entry ${expected})
  string(REPLACE "|" ";" fields "${entry}")
  list(GET fields 0 path)
  list(GET fields 1 mode)
  list(GET fields 2 reference)
  check_stat("${path}" ${mode} "regular file")
  if(NOT reference STREQUAL "-" AND EXISTS "${STAGING}${path}")
    file(SHA256 "${STAGING}${path}" got)
    file(SHA256 "${reference}" want)
    if(NOT got STREQUAL want)
      fail_check("${path} differs from ${reference}")
    endif()
  endif()
endforeach()

# The checks below read the installed files: report a broken layout first.
macro(report_failures)
  if(failures)
    string(REPLACE ";" "\n  " failures "${failures}")
    message(FATAL_ERROR "install layout check failed:\n  ${failures}")
  endif()
endmacro()
report_failures()

# --- Configured content --------------------------------------------------------------------
set(staged_binary "${STAGING}${bindir}/packguard")
file(READ "${staged_binary}" magic LIMIT 4 HEX)
if(NOT magic STREQUAL "7f454c46")
  fail_check("${bindir}/packguard is not an ELF file")
endif()
file(READ "${STAGING}${datadir}/packguard/hooks/00packguard" apt_hook)
file(READ "${STAGING}${datadir}/packguard/hooks/99-packguard.hook" pacman_hook)
foreach(text_var apt_hook pacman_hook)
  if("${${text_var}}" MATCHES "@[A-Z_]+@")
    fail_check("${text_var}: unexpanded @VARIABLE@")
  endif()
endforeach()
string(FIND "${apt_hook}" "\nDPkg::Pre-Install-Pkgs {\n  \"${BINARY_FULL} scan-hook --apt\";\n};\n" pos)
if(pos EQUAL -1)
  fail_check("the installed APT hook does not run ${BINARY_FULL} scan-hook --apt")
endif()
string(FIND "${apt_hook}" "\nDPkg::Tools::Options::${BINARY_FULL}::Version \"3\";\n" pos)
if(pos EQUAL -1)
  fail_check("the installed APT hook does not select protocol 3 for ${BINARY_FULL}")
endif()
string(FIND "${pacman_hook}" "\nExec = ${BINARY_FULL} scan-hook --pacman\n" pos)
if(pos EQUAL -1)
  fail_check("the installed pacman hook does not run ${BINARY_FULL} scan-hook --pacman")
endif()
if(NOT BINARY_FULL STREQUAL "/usr/bin/packguard")
  foreach(text_var apt_hook pacman_hook)
    string(FIND "${${text_var}}" "/usr/bin/packguard" pos)
    if(NOT pos EQUAL -1)
      fail_check("${text_var} hard-codes /usr/bin/packguard although the binary is ${BINARY_FULL}")
    endif()
  endforeach()
endif()
if(MANPAGES)
  file(READ "${STAGING}${mandir}/man1/packguard.1" man1)
  foreach(path "${DEFAULT_POLICY}" "${DEFAULT_ALLOWLIST}" "${DEFAULT_RULES_DIR}" "${PKGDATADIR_FULL}/hooks/00packguard")
    string(REPLACE "-" "\\-" roff_path "${path}")
    string(FIND "${man1}" "${roff_path}" pos)
    if(pos EQUAL -1)
      fail_check("the installed packguard.1 does not name ${path}")
    endif()
  endforeach()
endif()

find_program(APT_CONFIG_PROGRAM apt-config)
if(APT_CONFIG_PROGRAM)
  execute_process(
    COMMAND "${APT_CONFIG_PROGRAM}" -c "${STAGING}${datadir}/packguard/hooks/00packguard" dump
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE dump
    ERROR_VARIABLE err)
  if(NOT rc EQUAL 0 OR NOT err STREQUAL "")
    fail_check("apt-config rejects the installed APT hook (${rc}): ${err}")
  else()
    foreach(line "DPkg::Pre-Install-Pkgs:: \"${BINARY_FULL} scan-hook --apt\";"
                 "DPkg::Tools::Options::${BINARY_FULL}::Version \"3\";")
      string(FIND "${dump}" "${line}" pos)
      if(pos EQUAL -1)
        fail_check("apt-config dump of the installed hook lacks: ${line}")
      endif()
    endforeach()
  endif()
endif()

# --- The installed binary --------------------------------------------------------------------
execute_process(
  COMMAND "${staged_binary}" --version
  RESULT_VARIABLE rc
  OUTPUT_VARIABLE out)
if(NOT rc EQUAL 0 OR NOT out STREQUAL "packguard ${VERSION}\n")
  fail_check("installed packguard --version: exit ${rc}, '${out}' (expected 'packguard ${VERSION}')")
endif()
execute_process(
  COMMAND "${staged_binary}" --help
  RESULT_VARIABLE rc
  OUTPUT_VARIABLE help)
foreach(pair "policy;${DEFAULT_POLICY}" "allowlist;${DEFAULT_ALLOWLIST}"
             "rule packs;${DEFAULT_RULES_DIR}/*.toml" "data;${PKGDATADIR_FULL}")
  list(GET pair 0 label)
  list(GET pair 1 path)
  # Whatever the CLI11 version's alignment: "<label> <blanks> <path> ".
  string(REGEX REPLACE "([.+*])" "\\\\\\1" path_re "${path}")
  if(NOT rc EQUAL 0 OR NOT help MATCHES "\n *${label} +${path_re} ")
    fail_check("installed packguard --help lacks '${label} ${path}'")
  endif()
endforeach()
foreach(check "verify-policy;${STAGING}${FULL_CONFDIR}/policy.toml;policy OK"
              "verify-allowlist;${STAGING}${FULL_CONFDIR}/allowlist.toml;allowlist OK"
              "verify-rules;--rules-dir;${STAGING}${FULL_CONFDIR}/rules.d;rules OK")
  list(POP_BACK check want)
  execute_process(
    COMMAND "${staged_binary}" ${check}
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE out
    ERROR_VARIABLE err)
  if(NOT rc EQUAL 0 OR NOT out MATCHES "${want}")
    fail_check("installed packguard ${check}: exit ${rc}\n${out}${err}")
  endif()
endforeach()
# 1.0.1: the installed site examples are valid for the installed binary and
# inactive: the example allowlist has no active entry, and nothing of them is
# in the configuration directory (the manifest above is exact).
if(DOCS)
  foreach(check "verify-rules;--rules-dir;${STAGING}${docdir}/examples/rules.d;SITE-SUID-002"
                "verify-rules;--rules-dir;${STAGING}${docdir}/examples/rules.d;SITE-EXFIL-002"
                "verify-allowlist;${STAGING}${docdir}/examples/allowlist.toml;0 entries")
    list(POP_BACK check want)
    execute_process(
      COMMAND "${staged_binary}" ${check}
      RESULT_VARIABLE rc
      OUTPUT_VARIABLE out
      ERROR_VARIABLE err)
    if(NOT rc EQUAL 0 OR NOT out MATCHES "${want}")
      fail_check("installed packguard ${check}: exit ${rc}\n${out}${err}")
    endif()
  endforeach()
endif()

# --- cmake --install --prefix <other> is refused ---------------------------------------------
set(guard "${STAGING}-prefix-guard")
file(REMOVE_RECURSE "${guard}")
execute_process(
  COMMAND "${CMAKE_COMMAND}" -E env "DESTDIR=${guard}" "${CMAKE_COMMAND}" --install "${BUILD_DIR}"
          --prefix /opt/packguard-relocated
  RESULT_VARIABLE rc
  OUTPUT_VARIABLE out
  ERROR_VARIABLE err)
if(rc EQUAL 0 OR NOT "${out}${err}" MATCHES "was configured for the prefix")
  fail_check("cmake --install --prefix was not refused (exit ${rc}):\n${out}${err}")
endif()
if(EXISTS "${guard}/opt/packguard-relocated/bin/packguard")
  fail_check("cmake --install --prefix installed the binary before refusing")
endif()
file(REMOVE_RECURSE "${guard}")

report_failures()
list(LENGTH expected nfiles)
list(LENGTH expected_dirs ndirs)
message(STATUS "DESTDIR install OK: ${nfiles} files and ${ndirs} directories under ${STAGING}${PREFIX} "
               "and ${STAGING}${FULL_CONFDIR}")
