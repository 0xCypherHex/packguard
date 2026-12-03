# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# Phase 5B: runs the bash completion function of completions/packguard.bash
# for every command line given and prints the candidates:
#
#   bash --norc --noprofile bash_completion_probe.bash <completion-file> \
#        [--with-bash-completion <bash_completion>] 'packguard sc' ...
#
#   == packguard sc
#   scan
#   ...
#
# With --with-bash-completion the bash-completion library is loaded first,
# so _init_completion and _filedir are used; without it the completion's
# own fallbacks are.

completion_file=$1
shift
if [[ $1 == --with-bash-completion ]]; then
    # shellcheck disable=SC1090
    source "$2" || exit 1
    shift 2
fi
# shellcheck disable=SC1090
source "$completion_file" || exit 1

for line in "$@"; do
    read -r -a COMP_WORDS <<<"$line"
    if [[ $line == *' ' ]]; then
        COMP_WORDS+=("")
    fi
    COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
    COMP_LINE=$line
    COMP_POINT=${#line}
    COMPREPLY=()
    _packguard packguard "${COMP_WORDS[COMP_CWORD]}" "${COMP_WORDS[COMP_CWORD - 1]}"
    printf '== %s\n' "$line"
    if ((${#COMPREPLY[@]})); then
        printf '%s\n' "${COMPREPLY[@]}"
    fi
done
