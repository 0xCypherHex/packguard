# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# Phase 5B: install rules (GNUInstallDirs). Distribution packages configure
# with -DCMAKE_INSTALL_PREFIX=/usr and install with
# `DESTDIR=<staging> cmake --install <build>`, which gives the FHS layout:
#
#   /usr/bin/packguard
#   /usr/share/packguard/rules/default/ast_rules.toml  reference copy (the pack
#                                                     is compiled into the binary)
#   /usr/share/packguard/schema/report-1.0.schema.json
#   /usr/share/packguard/hooks/00packguard            APT hook, configured; enabled
#                                                     by the package as a symlink
#                                                     /etc/apt/apt.conf.d/00packguard
#   /usr/share/packguard/hooks/99-packguard.hook      pacman hook, configured
#   /usr/share/libalpm/hooks/99-packguard.hook        PACKGUARD_INSTALL_PACMAN_HOOK=ON
#   /etc/packguard/policy.toml                        0644 (packages: root:_packguard 0640)
#   /etc/packguard/allowlist.toml                     0644 (packages: root:_packguard 0640)
#   /etc/packguard/rules.d/                           0755 (packages: root:_packguard 0750)
#   /usr/share/man/man1/packguard.1
#   /usr/share/man/man5/packguard-policy.5, packguard-rules.5
#   /usr/share/bash-completion/completions/packguard
#   /usr/share/zsh/site-functions/_packguard          (Debian: zsh/vendor-completions)
#   /usr/share/fish/vendor_completions.d/packguard.fish
#   /usr/share/doc/packguard/{README.md,SECURITY.md,CHANGELOG.md,COPYING}
#   /usr/share/doc/packguard/docs/*.md               operational guides
#   /usr/share/doc/packguard/examples/               site examples, never active:
#       allowlist.toml, rules.d/50-site-ssh-key-exfil.toml,
#       rules.d/51-site-statoverride-setuid.toml     (docs: PACKGUARD_INSTALL_DOCS=ON;
#                                                     Debian and RPM install the same
#                                                     files through debian/docs,
#                                                     debian/examples and %doc)
#
# Configuration files are installed root:root 0644 / 0755 (when installed as
# root): CMake cannot know whether the _packguard group exists yet. The
# distribution packages narrow them to root:_packguard 0640 / 0750 once the
# account exists (dpkg-statoverride, %attr, tmpfiles.d). Both layouts are
# accepted by PackGuard: owned by root and never group- or world-writable.
#
# The CTest `install.destdir_layout` (tests/install/check_install.cmake)
# installs into a staging DESTDIR and checks this exact manifest.

option(PACKGUARD_INSTALL_PACMAN_HOOK
       "Also install the pacman hook into <DATADIR>/libalpm/hooks (Arch Linux packages)" OFF)
option(PACKGUARD_INSTALL_MANPAGES "Install the manual pages" ON)
option(PACKGUARD_INSTALL_COMPLETIONS "Install the bash, zsh and fish completions" ON)
option(PACKGUARD_INSTALL_DOCS
       "Install README.md, SECURITY.md, CHANGELOG.md, COPYING, docs/ and the site examples into DOCDIR"
       ON)
set(PACKGUARD_BASH_COMPLETION_DIR
    "${CMAKE_INSTALL_DATADIR}/bash-completion/completions"
    CACHE STRING "bash completion directory (relative to the prefix, or absolute)")
set(PACKGUARD_ZSH_COMPLETION_DIR
    "${CMAKE_INSTALL_DATADIR}/zsh/site-functions"
    CACHE STRING "zsh completion directory (Debian: share/zsh/vendor-completions)")
set(PACKGUARD_FISH_COMPLETION_DIR
    "${CMAKE_INSTALL_DATADIR}/fish/vendor_completions.d"
    CACHE STRING "fish completion directory (relative to the prefix, or absolute)")

# Directories created implicitly by the install are never group- or
# world-writable, whatever the installing user's umask (PackGuard refuses
# configuration in a world-writable directory without the sticky bit).
if(NOT DEFINED CMAKE_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS)
  set(CMAKE_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS
      OWNER_READ
      OWNER_WRITE
      OWNER_EXECUTE
      GROUP_READ
      GROUP_EXECUTE
      WORLD_READ
      WORLD_EXECUTE)
endif()

# The binary, the hook templates and the manual pages carry the configured
# paths. `cmake --install --prefix <other>` would move the files but not
# those paths (and /etc is absolute anyway), giving an installation whose
# hooks and defaults point elsewhere: refuse it.
install(
  CODE "if(NOT CMAKE_INSTALL_PREFIX STREQUAL \"${CMAKE_INSTALL_PREFIX}\")
  message(FATAL_ERROR \"packguard was configured for the prefix ${CMAKE_INSTALL_PREFIX}, whose paths are \"
                      \"compiled into the binary and written into its hooks; reconfigure with \"
                      \"-DCMAKE_INSTALL_PREFIX=\${CMAKE_INSTALL_PREFIX} instead of 'cmake --install --prefix'\")
endif()")

# --- Configured files ----------------------------------------------------------------------
# Hook templates: the binary path is the configured install location, never
# a hard-coded /usr/bin. The checked-in packaging/hooks/00packguard and
# 99-packguard.hook are these templates rendered for the distribution layout
# (prefix /usr); CTest install.hook_templates_reference keeps them identical.
set(PACKGUARD_CONFIGURED_DIR "${PROJECT_BINARY_DIR}/configured")
foreach(_pg_hook 00packguard 99-packguard.hook)
  configure_file("${PROJECT_SOURCE_DIR}/packaging/hooks/${_pg_hook}.in"
                 "${PACKGUARD_CONFIGURED_DIR}/hooks/${_pg_hook}" @ONLY)
endforeach()

# Manual pages and configuration templates are written for the distribution
# layout; for any other prefix their paths are rewritten to the configured
# ones. They are regenerated whenever their source changes.
function(packguard_render_installed_paths input output)
  set_property(
    DIRECTORY
    APPEND
    PROPERTY CMAKE_CONFIGURE_DEPENDS "${input}")
  file(READ "${input}" _text)
  string(REPLACE "/usr/bin/packguard" "${PACKGUARD_INSTALLED_BINARY}" _text "${_text}")
  string(REPLACE "/usr/share/packguard" "${PACKGUARD_INSTALL_FULL_PKGDATADIR}" _text "${_text}")
  string(REPLACE "/etc/packguard" "${PACKGUARD_INSTALL_FULL_CONFDIR}" _text "${_text}")
  set(_old "")
  if(EXISTS "${output}")
    file(READ "${output}" _old)
  endif()
  if(NOT _old STREQUAL _text)
    file(WRITE "${output}" "${_text}")
  endif()
endfunction()

set(PACKGUARD_MANPAGES man1/packguard.1 man5/packguard-policy.5 man5/packguard-rules.5)
foreach(_pg_page ${PACKGUARD_MANPAGES})
  get_filename_component(_pg_name "${_pg_page}" NAME)
  packguard_render_installed_paths("${PROJECT_SOURCE_DIR}/man/${_pg_name}"
                                   "${PACKGUARD_CONFIGURED_DIR}/man/${_pg_page}")
endforeach()
foreach(_pg_conf policy.toml allowlist.toml)
  packguard_render_installed_paths("${PROJECT_SOURCE_DIR}/config/${_pg_conf}"
                                   "${PACKGUARD_CONFIGURED_DIR}/config/${_pg_conf}")
endforeach()

# --- Binary and architecture-independent data ---------------------------------------------
install(TARGETS packguard RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES rules/default/ast_rules.toml DESTINATION ${CMAKE_INSTALL_DATADIR}/packguard/rules/default)
install(FILES schema/report-1.0.schema.json DESTINATION ${CMAKE_INSTALL_DATADIR}/packguard/schema)
install(FILES "${PACKGUARD_CONFIGURED_DIR}/hooks/00packguard"
              "${PACKGUARD_CONFIGURED_DIR}/hooks/99-packguard.hook"
        DESTINATION ${CMAKE_INSTALL_DATADIR}/packguard/hooks)
if(PACKGUARD_INSTALL_PACMAN_HOOK)
  install(FILES "${PACKGUARD_CONFIGURED_DIR}/hooks/99-packguard.hook"
          DESTINATION ${CMAKE_INSTALL_DATADIR}/libalpm/hooks)
endif()

# --- Configuration (absolute: GNUInstallDirs maps the prefix /usr to /etc) ----------------
install(
  FILES "${PACKGUARD_CONFIGURED_DIR}/config/policy.toml"
        "${PACKGUARD_CONFIGURED_DIR}/config/allowlist.toml"
  DESTINATION "${PACKGUARD_INSTALL_FULL_CONFDIR}"
  PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ WORLD_READ)
install(
  DIRECTORY
  DESTINATION "${PACKGUARD_INSTALL_FULL_CONFDIR}/rules.d"
  DIRECTORY_PERMISSIONS
    OWNER_READ
    OWNER_WRITE
    OWNER_EXECUTE
    GROUP_READ
    GROUP_EXECUTE
    WORLD_READ
    WORLD_EXECUTE)

# --- Manual pages, completions, documentation ----------------------------------------------
if(PACKGUARD_INSTALL_MANPAGES)
  install(FILES "${PACKGUARD_CONFIGURED_DIR}/man/man1/packguard.1" DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)
  install(FILES "${PACKGUARD_CONFIGURED_DIR}/man/man5/packguard-policy.5"
                "${PACKGUARD_CONFIGURED_DIR}/man/man5/packguard-rules.5"
          DESTINATION ${CMAKE_INSTALL_MANDIR}/man5)
endif()
if(PACKGUARD_INSTALL_COMPLETIONS)
  install(
    FILES completions/packguard.bash
    DESTINATION "${PACKGUARD_BASH_COMPLETION_DIR}"
    RENAME packguard)
  install(FILES completions/_packguard DESTINATION "${PACKGUARD_ZSH_COMPLETION_DIR}")
  install(FILES completions/packguard.fish DESTINATION "${PACKGUARD_FISH_COMPLETION_DIR}")
endif()
# 1.0.1: the operational guides and the site examples. The examples are
# documentation: they go to DOCDIR/examples, never into the configuration
# directory, so none of them is active until an administrator copies it.
# 1.0.2: the upgrade notes for the APT hook order fix.
set(PACKGUARD_DOC_GUIDES docs/allowlist.md docs/servers.md docs/site-rule-packs.md
                         docs/upgrading-to-1.0.1.md docs/upgrading-to-1.0.2.md
                         docs/upgrading-to-1.0.4.md)
set(PACKGUARD_EXAMPLE_RULE_PACKS examples/rules.d/50-site-ssh-key-exfil.toml
                                 examples/rules.d/51-site-statoverride-setuid.toml)
if(PACKGUARD_INSTALL_DOCS)
  install(FILES COPYING README.md SECURITY.md CHANGELOG.md DESTINATION ${CMAKE_INSTALL_DOCDIR})
  install(FILES ${PACKGUARD_DOC_GUIDES} DESTINATION ${CMAKE_INSTALL_DOCDIR}/docs)
  install(FILES examples/allowlist.toml DESTINATION ${CMAKE_INSTALL_DOCDIR}/examples)
  install(FILES ${PACKGUARD_EXAMPLE_RULE_PACKS} DESTINATION ${CMAKE_INSTALL_DOCDIR}/examples/rules.d)
endif()
