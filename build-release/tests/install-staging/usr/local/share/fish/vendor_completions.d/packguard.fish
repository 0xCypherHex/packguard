# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# fish completion for packguard(1). Installed as
# /usr/share/fish/vendor_completions.d/packguard.fish.

set -l commands scan scan-pkgbuild diff scan-hook verify-policy verify-allowlist verify-rules

# No file names unless a command or option takes one.
complete -c packguard -f

# Global options and subcommands.
complete -c packguard -n "not __fish_seen_subcommand_from $commands" -s h -l help -d 'Print help and exit'
complete -c packguard -n "not __fish_seen_subcommand_from $commands" -l version -d 'Print the version and exit'
complete -c packguard -n "not __fish_seen_subcommand_from $commands" -a scan -d 'Audit a .deb or .pkg.tar.* package file'
complete -c packguard -n "not __fish_seen_subcommand_from $commands" -a scan-pkgbuild -d 'Audit an Arch build directory or PKGBUILD'
complete -c packguard -n "not __fish_seen_subcommand_from $commands" -a diff -d 'Audit what changed between two package versions'
complete -c packguard -n "not __fish_seen_subcommand_from $commands" -a scan-hook -d 'Package-manager hook mode (transaction on stdin)'
complete -c packguard -n "not __fish_seen_subcommand_from $commands" -a verify-policy -d 'Validate a policy file'
complete -c packguard -n "not __fish_seen_subcommand_from $commands" -a verify-allowlist -d 'Validate an allowlist file'
complete -c packguard -n "not __fish_seen_subcommand_from $commands" -a verify-rules -d 'Validate the default and administrator rule packs'

# Every subcommand takes --help.
complete -c packguard -n "__fish_seen_subcommand_from $commands" -s h -l help -d 'Print help and exit'

# Configuration options: scan, scan-pkgbuild, diff, scan-hook.
set -l configured scan scan-pkgbuild diff scan-hook
complete -c packguard -n "__fish_seen_subcommand_from $configured" -l policy -r -F -d 'Policy file'
complete -c packguard -n "__fish_seen_subcommand_from $configured" -l profile -x -a 'permissive balanced strict' -d 'Override the policy profile'
complete -c packguard -n "__fish_seen_subcommand_from $configured verify-rules" -l rules-dir -x -a '(__fish_complete_directories)' -d 'Directory of TOML rule packs'
complete -c packguard -n "__fish_seen_subcommand_from $configured" -l allowlist -r -F -d 'Allowlist file of hash-pinned exceptions'

# Report options: scan, scan-pkgbuild, diff.
set -l reporting scan scan-pkgbuild diff
complete -c packguard -n "__fish_seen_subcommand_from $reporting" -l format -x -a 'terminal json sarif' -d 'Report format'
complete -c packguard -n "__fish_seen_subcommand_from $reporting" -s o -l output -r -F -d 'Write the report to this file'
complete -c packguard -n "__fish_seen_subcommand_from $reporting scan-hook" -l non-interactive -d "Never prompt: 'prompt' becomes 'block'"

# Hook options.
complete -c packguard -n "__fish_seen_subcommand_from scan-hook; and not __fish_contains_opt apt pacman" -l apt -d "APT DPkg::Pre-Install-Pkgs protocol"
complete -c packguard -n "__fish_seen_subcommand_from scan-hook; and not __fish_contains_opt apt pacman" -l pacman -d "pacman NeedsTargets protocol"
complete -c packguard -n "__fish_seen_subcommand_from scan-hook" -l no-baseline -d 'Scan every package in full'
complete -c packguard -n "__fish_seen_subcommand_from scan-hook" -l cache-dir -x -a '(__fish_complete_directories)' -d 'Package cache to search (repeatable)'
complete -c packguard -n "__fish_seen_subcommand_from scan-hook" -l dbpath -x -a '(__fish_complete_directories)' -d 'pacman database directory'
complete -c packguard -n "__fish_seen_subcommand_from scan-hook" -l only-third-party -d 'Skip packages known to come from the distribution'

# Positional arguments.
complete -c packguard -n "__fish_seen_subcommand_from scan diff" -k -a '(__fish_complete_suffix .deb; __fish_complete_suffix .pkg.tar; __fish_complete_suffix .pkg.tar.zst; __fish_complete_suffix .pkg.tar.xz; __fish_complete_suffix .pkg.tar.gz)'
complete -c packguard -n "__fish_seen_subcommand_from scan-pkgbuild" -F
complete -c packguard -n "__fish_seen_subcommand_from verify-policy verify-allowlist" -k -a '(__fish_complete_suffix .toml)'
