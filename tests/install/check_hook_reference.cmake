# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# Phase 5B: packaging/hooks/00packguard and 99-packguard.hook are the
# configure_file() templates packaging/hooks/*.in rendered for the
# distribution layout (prefix /usr). The Phase 5A lint tests read the
# rendered files; this check keeps them byte-identical to the templates, so
# the two can never drift apart.
#
#   cmake -DSOURCE_DIR=<repo> -DWORK_DIR=<scratch> -P check_hook_reference.cmake
#   cmake -DSOURCE_DIR=<repo> -DWORK_DIR=<scratch> -DUPDATE=ON -P check_hook_reference.cmake
#         (rewrites the rendered files after a template change)

if(NOT SOURCE_DIR OR NOT WORK_DIR)
  message(FATAL_ERROR "SOURCE_DIR and WORK_DIR must be defined")
endif()

# The distribution layout: CMAKE_INSTALL_PREFIX=/usr.
set(PACKGUARD_INSTALLED_BINARY "/usr/bin/packguard")
set(PACKGUARD_INSTALL_FULL_PKGDATADIR "/usr/share/packguard")
set(PACKGUARD_DEFAULT_POLICY_PATH "/etc/packguard/policy.toml")

set(failures "")
foreach(hook 00packguard 99-packguard.hook)
  set(template "${SOURCE_DIR}/packaging/hooks/${hook}.in")
  set(reference "${SOURCE_DIR}/packaging/hooks/${hook}")
  set(rendered "${WORK_DIR}/${hook}")
  configure_file("${template}" "${rendered}" @ONLY)
  file(READ "${template}" template_text)
  if(template_text MATCHES "/usr/bin/packguard")
    list(APPEND failures "${template} hard-codes /usr/bin/packguard; use @PACKGUARD_INSTALLED_BINARY@")
  endif()
  file(READ "${rendered}" rendered_text)
  if(rendered_text MATCHES "@[A-Z_]+@")
    list(APPEND failures "${template} uses an undefined @VARIABLE@")
  endif()
  if(UPDATE)
    file(WRITE "${reference}" "${rendered_text}")
    message(STATUS "updated ${reference}")
    continue()
  endif()
  file(READ "${reference}" reference_text)
  if(NOT reference_text STREQUAL rendered_text)
    list(APPEND failures "${reference} differs from ${template} rendered for prefix /usr "
                         "(re-render with -DUPDATE=ON)")
  endif()
endforeach()

if(failures)
  string(REPLACE ";" "\n  " failures "${failures}")
  message(FATAL_ERROR "hook template check failed:\n  ${failures}")
endif()
message(STATUS "hook templates and their /usr renderings agree")
