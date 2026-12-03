# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# bash completion for packguard(1). Installed as
# /usr/share/bash-completion/completions/packguard, which bash-completion
# loads on demand. Works without bash-completion too (source this file).

_packguard_files() {
    # $1: optional extended-glob extension pattern (e.g. 'toml')
    if declare -F _filedir >/dev/null 2>&1; then
        _filedir "$@"
        return
    fi
    compopt -o filenames 2>/dev/null
    local IFS=$'\n'
    COMPREPLY=($(compgen -f -- "$cur"))
}

_packguard_dirs() {
    if declare -F _filedir >/dev/null 2>&1; then
        _filedir -d
        return
    fi
    compopt -o filenames 2>/dev/null
    local IFS=$'\n'
    COMPREPLY=($(compgen -d -- "$cur"))
}

_packguard() {
    local cur prev words cword
    if declare -F _init_completion >/dev/null 2>&1; then
        _init_completion || return
    else
        COMPREPLY=()
        words=("${COMP_WORDS[@]}")
        cword=$COMP_CWORD
        cur=${COMP_WORDS[COMP_CWORD]}
        prev=
        ((cword > 0)) && prev=${COMP_WORDS[COMP_CWORD - 1]}
    fi

    local commands="scan scan-pkgbuild diff scan-hook verify-policy verify-allowlist verify-rules"
    local config_opts="--policy --profile --rules-dir --allowlist"
    local report_opts="--format -o --output --non-interactive"
    local hook_opts="--apt --pacman --non-interactive --no-baseline --cache-dir --dbpath --only-third-party"

    # Values of options.
    case $prev in
        --policy | --allowlist)
            _packguard_files toml
            return
            ;;
        --rules-dir | --cache-dir | --dbpath)
            _packguard_dirs
            return
            ;;
        --profile)
            COMPREPLY=($(compgen -W "permissive balanced strict" -- "$cur"))
            return
            ;;
        --format)
            COMPREPLY=($(compgen -W "terminal json sarif" -- "$cur"))
            return
            ;;
        -o | --output)
            _packguard_files
            return
            ;;
    esac

    # The subcommand is the first word that is not an option.
    local i cmd=
    for ((i = 1; i < cword; i++)); do
        case ${words[i]} in
            -*) ;;
            *)
                cmd=${words[i]}
                break
                ;;
        esac
    done

    if [[ -z $cmd ]]; then
        if [[ $cur == -* ]]; then
            COMPREPLY=($(compgen -W "--help --version" -- "$cur"))
        else
            COMPREPLY=($(compgen -W "$commands" -- "$cur"))
        fi
        return
    fi

    local opts
    case $cmd in
        scan | scan-pkgbuild | diff)
            opts="--help $config_opts $report_opts"
            ;;
        scan-hook)
            opts="--help $hook_opts $config_opts"
            # --apt and --pacman exclude each other.
            local w
            for w in "${words[@]:1:cword-1}"; do
                case $w in
                    --apt) opts=${opts/--pacman /} ;;
                    --pacman) opts=${opts/--apt /} ;;
                esac
            done
            ;;
        verify-policy | verify-allowlist)
            opts="--help"
            ;;
        verify-rules)
            opts="--help --rules-dir"
            ;;
        *)
            return
            ;;
    esac

    if [[ $cur == -* ]]; then
        COMPREPLY=($(compgen -W "$opts" -- "$cur"))
        return
    fi

    case $cmd in
        scan | diff)
            _packguard_files '@(deb|pkg.tar|pkg.tar.@(zst|xz|gz|bz2|lz4|lzo|lrz|lz|Z))'
            ;;
        scan-pkgbuild)
            _packguard_files
            ;;
        verify-policy | verify-allowlist)
            _packguard_files toml
            ;;
    esac
}

complete -F _packguard packguard
