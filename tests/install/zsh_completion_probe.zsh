# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# Phase 5B: drives zsh's completion system for completions/_packguard in a
# pseudo-terminal (zsh/zpty) and prints, for every command line given, the
# candidates zsh offers after <Tab>:
#
#   zsh -f zsh_completion_probe.zsh <completions-dir> 'packguard sc' ...
#
#   == packguard sc
#   scan
#   scan-hook
#   ...
#
# compadd is wrapped so that every match the completion functions add is
# also printed (prefixed with PGMATCH:) to the terminal.

setopt extendedglob
zmodload zsh/zpty || exit 1

local dir=$1
shift

zpty probe zsh -f -i
zpty -w probe "PS1='> ' RPROMPT=''"
zpty -w probe "fpath=(${(q)dir} \$fpath); autoload -Uz compinit; compinit -u -D"
zpty -w probe 'compadd() { local -a __pg; builtin compadd -O __pg "$@"; (( $#__pg )) && print -rl -- PGMATCH:${^__pg} >/dev/tty; builtin compadd "$@"; }'

local out chunk
integer deadline
# Reads the terminal until the line "PG<word>" is printed (the word is typed
# as PG""<word>, so the echo of the command itself never matches).
await() {
  out=''
  deadline=$(( SECONDS + 20 ))
  while (( SECONDS < deadline )); do
    if zpty -r -t probe chunk; then
      out+=$chunk
    else
      sleep 0.05
    fi
    [[ $out == *$'\n'(|$'\e'\[J)PG$1$'\r'* ]] && return 0
  done
  print -r -- "timeout waiting for zsh ($2)" >&2
  zpty -d probe
  exit 1
}

zpty -w probe 'print PG""READY'
await READY 'compinit'

local line part
local -a hits
for line in "$@"; do
  zpty -w -n probe "$line"$'\t'
  # Ctrl-U clears the line; the sentinel is printed once the completion ran.
  zpty -w probe $'\x15print PG""END'
  await END "completing '$line'"
  hits=()
  for part in "${(@)${(@s.PGMATCH:.)out}[2,-1]}"; do
    [[ $part == (#b)([^$'\r\n\e ']##)* && $match[1] != '$'* ]] && hits+=("$match[1]")
  done
  print -r -- "== $line"
  print -rl -- "${(@u)hits}"
done
zpty -d probe
