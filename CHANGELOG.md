<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# Changelog

All notable changes to PackGuard. Every 1.x release keeps the interfaces frozen in 1.0.0:
report schema 1.0, rule identifiers, exit codes, error codes and the version-1 policy,
allowlist and rule-pack formats (see "Compatibility (v1.x)" in `README.md`).

## 1.0.4 (2026-12-30)

**Security release.** Upgrading is recommended for every user. PackGuard now reads the files that
the system runs *after* the installation, the most important gap of the 1.0 series, and it closes
ways to hide commands from the analyzer in install scripts ("Fixed vulnerabilities" in
`SECURITY.md`). `docs/upgrading-to-1.0.4.md` lists what to expect after the upgrade.

**Unchanged.** Exit codes, error codes, rule identifiers, report schema 1.0, configuration formats,
policy keys, the default rule pack, the APT and pacman hooks and their lifecycle, and
`/etc/packguard/policy.toml` (byte-for-byte). There are no new dependencies.

### Files that the system runs after the installation

* **F1** systemd units and drop-ins, D-Bus services, udev, modprobe and sysctl rules, cron,
  logrotate and init jobs, login and network hooks, generators, kernel and initramfs hooks and more
  (`README.md` has the list) are read with the rules of the program that uses them, and what they
  run is analysed with the shell and Perl analyzers. A command is followed to the script of the
  same package it runs, at any depth. Findings have the existing rule FS-PATH-001: CRITICAL for
  code that is downloaded or decoded and then executed and for remote shells, HIGH for changes that
  install scripts are already blocked for (sudo rules, accounts, SSH keys, PAM, `ld.so.preload`,
  setuid programs, ...), MEDIUM for shell code that cannot be analysed next to signs of a download.
  Files in other languages are listed in one INFO finding. The finding is bound to the file that
  holds the code, not to the unit that runs it. A payload file never causes exit code 2.
* **F2** The scripts of the package that an install script runs are analysed the same way. Until
  1.0.3 a clean `postinst` that called `/usr/lib/x/setup` was all PackGuard saw.
* **F3** Data flow. What a script downloads or decodes is followed through pipes, substitutions,
  variables, here-documents, files, archives, descriptors, functions and nested code to the command
  that executes it. AST-NET-001 and AST-OBF-001 are CRITICAL for all of them, no longer only for a
  direct pipe, `$(...)` or a file with a literal path. A shell on a network connection through a
  named pipe and `/dev/tcp` on a compound command are reported too.
* **F4** `packguard diff` and the hooks: DIFF-PERSIST-001 also covers boot-loader, kernel,
  initramfs, sleep and shutdown hooks (MEDIUM), power event hooks and user units in every directory
  (LOW), and reports other content in an existing file that the system runs (LOW, no effect on the
  verdict in the `balanced` profile). Findings are matched without line numbers and without the
  unit that leads to a script, so a harmless change of a file does not turn old findings into new
  ones.
* **F5** What the scripts of a package write, copy, link or move counts as a file of the package: in
  one of those places (`cat > /etc/cron.d/x <<EOF`, `systemctl enable FILE`), and anywhere else when
  another script or a service runs it. Until 1.0.3 it was enough to split the work between two files:
  the `preinst` writes a script and the `postinst` runs it, or the `postinst` copies a harmless-looking
  data file to the path that a service starts. Of 154 places where the system looks for files to run,
  an install script could write to 107 without any finding. A finding about a file that a script writes
  is bound to the script.
* **F6** What cannot be reviewed does not pass in silence. A script of the package that stores a
  download, or data that it decodes (`base64 -d /usr/share/x/data > ...`), where the system or another
  file of the package runs it is CRITICAL, one that unpacks an archive or a compressed file there is
  HIGH. When an install script copies files there in a way that is not followed (`find ... -exec cp`,
  `tar | tar`, a line of Perl), the files of the package that it names are read, and one that downloads
  and runs code is HIGH.

### Shell analyzer

* **A1** Syntax that used to fail closed (exit 2) is read: `[ \( ... \) -o ... ]`, `case` patterns
  without blanks, `( ... ) then`, `for x do`, `<<EOF;`, nested backquotes and more. On Ubuntu
  24.04, 60 of the 61 maintainer scripts that 1.0.3 refused because of their syntax are analysed,
  among them those of samba, cryptsetup, libvirt-daemon-system, spamassassin, etckeeper and
  popularity-contest. The script is read in up to three ways, each verified completely; a tree with
  an error node is never accepted.
* **A2** Constructs that hid a command are seen or refused: a group after `!`, `time` or `coproc`,
  `$(...)` at the start of an indented here-document line or in `${x#...}`, nested backquotes,
  redirections in front of operands (`sh >/dev/null -c ...`) or alone (`> file`), reserved words as
  arguments, code given to `trap`, `find -exec sh -c`, `flock -c`, `setpriv`, `systemd-run`,
  `start-stop-daemon`, `script`, `at`, and code in the subscript of a variable
  (`unset 'a[$(...)]'`). Text that Bash does not run (`\$(...)` on an indented here-document line) is
  no longer reported.
* **A3** A variable is analysed with every value it can have, not only that of the last assignment
  in the text (`c=curl; if false; then c=true; fi; $c ...`), including values from functions,
  loops, `read`, `printf -v` and `declare -n`. Aliases are expanded, and a function named like
  `echo` or `cat` no longer makes PackGuard predict the wrong output.
* **A4** Code with unknown values (`sh -c "curl $URL | sh"`) is still reported as computed code
  (AST-OBF-002), and what is written in it is analysed too.
* **A5** `git clone` and its like count as downloads (AST-NET-001). A script with more than 64
  findings of one rule keeps the most severe ones.
* **A6** Text that becomes code. A file that the script writes and runs (`cat > "$f" <<EOF ... EOF;
  sh "$f"`) is analysed with every rule, like the argument of `sh -c`; until 1.0.3 nothing in it was
  seen. Text that `sed` or another program changes before it runs, and text from the script's own
  comments that it runs, is AST-OBF-002 (HIGH). Text that downloads code and runs it, in one line or
  in several, is AST-NET-001 (HIGH) when it is written to a file or given to another program (`make`,
  `vim -c`, `sed '1e ...'`), unless it is only printed. `su user`, `chroot dir` and `sudo -s` that read
  a here-document count as shells. AST-OBF-001 also follows what decoders write to a file by themselves
  (`openssl enc -d -out x`, `xxd -r in out`, `gpg -d -o x`) and, in install scripts, every compressed
  file.
* **A7** Commands whose words are somewhere else. Until 1.0.3 `CMD='curl -s URL'; $CMD | sh` had no
  finding, and neither had the same command in the arguments of a function (`run() { "$@"; }`), of the
  script (`set --`) or of `sh -c`, in an array, a loop, a here-document that is read line by line, the
  input of `xargs` or the arguments of `find -exec`. Values are now split into words as the shell does
  it, and these commands are found, also when only a part of a value is known, and analysed with every
  rule. So are a program under another name (`ln -s /usr/bin/curl x`), one that a pattern names
  (`/usr/bin/cur?`), and what `systemd-run`, `start-stop-daemon` and similar programs start. The
  evidence says where the command comes from (`[inside function run]`). A script that combines its
  values in too many ways is AST-OBF-002 (HIGH). What a function does with a path or a mode that it is
  given is not looked at ("Residual risks" in `SECURITY.md`).
* **A8** Details of the shells. `echo` and `printf` of dash, the `/bin/sh` of Debian, decode escapes
  that those of Bash leave alone (`echo 'c\165rl ...' | sh`), so such a script is read in both ways.
  The pipe behind the here-document of a compound command (`{ cat; } <<E | sh`) and the blank between
  two variables in quotes (`"$a $b"`) are no longer lost.

### Results on real packages

* 36 901 maintainer scripts, all of Ubuntu 24.04 `main` and `universe`: besides the 60 scripts
  above, three that had no finding get a HIGH one: man-db (its `postinst` makes `man` setuid when the
  administrator asks for it), inn2 and mailman3-web (`su -c` with values that are computed at run
  time).
* 2 905 packages of the same release with files that the system runs or scripts that `postinst` runs:
  ten that 1.0.3 allowed are now blocked, man-db among them, all for what they do by design
  (`docs/upgrading-to-1.0.4.md`); three get a warning; 24 that failed closed are allowed.
* The same for Ubuntu 22.04, 25.04 and 26.04, with another 122 719 scripts and 9 951 packages: 8 to 12
  packages of each release are newly blocked, nearly always the same ones, and 19 to 25 that failed
  closed are allowed. In none of the four does a maintainer script run a hidden download.
* 662 real updates: no finding of 1.0.3 is lost; 38 updates get the LOW notice of F4.

### Documentation

* **D2** `docs/servers.md`: setup for servers with unattended upgrades, with the first filling of
  APT's cache, backups, and updates of PackGuard itself. `docs/upgrading-to-1.0.4.md`.
* **Calibration.** 70 new fixtures; 116 calibration tests.

## 1.0.3 (2026-12-27)

Analyzer release from the field test with real Debian 13 security updates (QA week 4). Two shell
analyzer limits made legitimate packages fail closed or block when nobody can answer a prompt:
`unattended-upgrades` could not be installed through the APT hook at all (exit 2), and every
kernel security update was blocked in unattended mode (AST-OBF-002 HIGH). Upgrading is
recommended for every user, above all servers with unattended upgrades.

**Unchanged.** Exit codes, error codes, rule identifiers, report schema 1.0, configuration formats,
policy keys, the APT and pacman hooks and their lifecycle, and `/etc/packguard/policy.toml`
(byte-for-byte). There are no new dependencies. No rule changed; the shell model and the parser
did.

* **P1** A glob inside a plain word of a `[ ... ]` test, such as
  `[ -f /etc/rc0.d/K[0-9][0-9]unattended-upgrades ]` (`unattended-upgrades` 2.12 `postinst`), is
  one word for bash: `[` is an ordinary command. The Bash grammar ended the test at the `]` of the
  bracket expression, the parse failed, and the script was reported as not analysable
  (`internal_analyzer_unavailable`, exit 2). The verifier now repairs it in the private parse
  buffer, like the existing repairs: when the closing `]` of a test is glued to other word
  characters, the `[` and `]` of that word become `_` (same length, still one word, the same
  boundaries for bash); node text and offsets stay those of the original script. Only plain
  words are repaired: a quote, `$`, `` ` ``, `\` or a brace in the word keeps the parse failing
  closed, as before.
* **L1** `eval` inside a `for` loop over literal words, such as the purge step of the Debian
  kernel image's `postrm`
  (`for extra_file in modules.dep ... modules.\*.bin; do eval rm -f /lib/modules/$version/$extra_file; done`),
  runs one of a few static texts. The shell model now binds the loop variable to the words while
  it models the body, recomputes the eval's arguments for each value (at most 64 combinations,
  within the nested-code budget) and analyses each text as nested code with every rule
  (`Origin::how` is `eval (static loop values)`), instead of reporting the eval as computed text
  (AST-OBF-002 HIGH). A Debian kernel security update installs a new package
  (`linux-image-<version>+deb13-<flavour>`), so the hook always scans it in full; with 1.0.2 each
  one was a `prompt`, and a `block` for `unattended-upgrades`. The binding is used only when it
  can be proved:
  * the list words are literal (no expansion, no unquoted glob, brace or tilde);
  * the eval arguments are literal text, strings and parameter expansions that neither assign,
    nor read indirectly, nor index (no command, process or arithmetic substitution);
  * nothing in the loop body before the eval can write the variable: no assignment to it, no
    `read`, `printf -v`, `mapfile`, `getopts`, `declare`/`local`/`export`, `unset`, `eval`,
    `source`, no call to a function of the script, no arithmetic command, coprocess or assigning
    `${...}`;
  * the script, nested code included, has no `trap`, no nameref or attribute declaration and no
    assignment of `IFS`. Facts found only in nested code revoke the binding after the model is
    complete (`eval (loop values not provable)`), and the eval is reported as before.

  A value that does not parse is opaque code (AST-OBF-002), and a download among the values is
  reported like any download (`for c in 'curl ... | sh'; do eval "$c"; done`: AST-NET-001
  CRITICAL).
* **D1** Debian packaging: `debian/packguard.lintian-overrides` for the four
  `spelling-error-in-binary` tags that GCC 14 triggers on Debian 13 (it stores some strings as
  16-byte inline immediates, and `strings` sees fragments such as `invalid user nam`). The
  packaging check allows only these four overrides.
* **Calibration.** Five fixtures from the week-4 cases (`fp-loop-eval-kernel`, `fp-glob-test`,
  `tp-loop-eval-download`, `tp-loop-eval-trap`, `gate-glob-test-quoted`); 46 calibration tests.
* **Known limitation (unchanged from 1.0.0).** When `eval` gets an unquoted glob, bash expands it
  to file names before `eval` parses them, so a file name that is shell code would run. The model
  analyses the glob pattern, for static `eval` text as for loop values. Checking the names a
  package ships or creates against such globs is planned for 1.1.

## 1.0.2 (2026-12-15)

Security release for the Debian package's APT integration. Every 1.0.1 user on Debian or
Ubuntu should upgrade. The Arch Linux and RPM packages are unaffected; they get the version bump
only.

**The problem.** APT reads `/etc/apt/apt.conf.d` in alphabetical order and runs the
`DPkg::Pre-Install-Pkgs` commands one after the other, in the order it read them, each with the
same package files. Up to 1.0.1 PackGuard's link was `/etc/apt/apt.conf.d/99packguard`, so it ran
**last**. `dpkg-preconfigure` (`70debconf`) runs before it and executes, as root, the debconf
`config` script of every package in the transaction. `apt-listchanges` (`20listchanges`) and
`apt-listbugs` (`10apt-listbugs`) also parse the archives before PackGuard sees them. A hostile
package's `config` script therefore ran before the audit, whatever PackGuard decided afterwards.
This was found on the Debian 13.8 QA host on 2026-12-15. A test package's `config` script wrote a
marker as uid 0, and PackGuard then blocked the same package with exit 30. APT stopped and dpkg
never installed the package, but the script had already run.

**Unchanged.** Exit codes, error codes (none added), rule identifiers, report schema 1.0,
configuration formats and policy keys. `/etc/packguard/policy.toml` stays byte-for-byte identical,
so the upgrade raises no conffile prompt. Its comment still names the old link. There are no new
dependencies, and no analyzer or rule changed: the calibration suite and the 1.0.1 field results
still apply.

* **H1** The APT hook is `/etc/apt/apt.conf.d/00packguard`, a link to
  `/usr/share/packguard/hooks/00packguard`. That name is read before `10apt-listbugs`,
  `20listchanges` and `70debconf`. When PackGuard refuses a transaction, APT stops before the
  later commands run.
* **H2** Migration in the Debian maintainer scripts:
  * `preinst upgrade` creates the new link before the unpack, while the old link still works.
    Unpacking removes the old template, so without this the old link would dangle and no hook
    would be active until `postinst` ran (for example after an interrupted dpkg run).
  * `postinst` removes the 1.x link `99packguard`. An empty file at that name, which is how an
    administrator disabled the hook, moves to `00packguard`, so the hook stays disabled. An
    administrator's own file there that runs `scan-hook` is renamed to `99packguard.dpkg-bak`,
    with a warning. Anything else is left alone.
  * `postrm` handles both names. On `abort-upgrade` it removes a new link left dangling by a
    failed unpack.
* **H3** `scan-hook --apt` reads the `DPkg::Pre-Install-Pkgs` list from APT's protocol 2/3
  configuration dump, which the shipped hook requests (`Version "3"`). It refuses the
  transaction with `policy_invalid_value`, exit 1, in two cases: another command comes before
  its own, or no listed command starts with the absolute path of `packguard` and runs
  `scan-hook`. The message names the commands that came first; they have already run by then.
  Without a dump (protocol 1), or with a dump that lists no commands (not a real APT run),
  nothing can be checked and the hook behaves as before. A transaction that only configures or
  removes packages hands no package content to any command, so it passes; `apt remove packguard`
  keeps working on a misordered system.

Upgrade notes: `docs/upgrading-to-1.0.2.md`.

## 1.0.1 (2026-12-15)

This release calibrates 1.0.0 against a field sweep of 239 official packages: 179 Debian 13.8
`.deb` and 60 Arch Linux `.pkg.tar.zst`. Run unattended, 1.0.0 blocked 12 of them and warned
on 2. Six of those 14 packages were false positives or noise, and Debian's dbus passed with
exit 0 although its `postinst` makes a helper setuid root. 1.0.1 removes the false positives at
their source and closes the gap. No hostile control loses severity.

**Unchanged.** Exit codes, error codes, rule identifiers (none added, removed or renamed), report
schema 1.0, configuration formats and policy keys. There are no new runtime or build
dependencies.

**Behaviour changes.** 1.0.1 reports fewer findings (C1, R3) and lowers some severities (C2–C5).
It raises one severity (C6), reports new matches (R1, R2) and scores repeated findings of one
rule differently (S1). See `docs/upgrading-to-1.0.1.md`.

### Analyzers

* **C1** AST-OBF-004 (high-entropy literal) is reported at most once per literal or
  here-document. Before splitting a literal into tokens, PackGuard joins consecutive lines of
  base64 or base32 text wrapped at 60, 64 or 76 columns. The single finding reads
  `N lines, M encoded chars, H bits/char`, plus `, gzip header` (or xz, zstd, bzip2) when the
  decoded data starts with a compression header. In 1.0.0, apache2's `preinst`, which embeds its
  `fixup_conffiles` tarball (Debian #794933), produced 64 findings and a block. It now produces
  one MEDIUM finding (`warn`). Severity and confidence are unchanged. AST-OBF-001 (decoded data
  piped into an interpreter, for example `base64 -d <<EOF | sh`) is still CRITICAL and does not
  depend on this check.
* **C2** A `mv` or `cp` between `NAME` and `NAME.EXT` in the same directory, in either
  direction, is no longer reported when `NAME` names the package and the suffix is a single
  `.[A-Za-z0-9]+`. Such a rename writes no new content. Example: procps' `postrm` restores
  `/etc/init.d/procps` as `procps.sh` on `abort-upgrade`. New content written to an init
  script, renames from another directory (`/var/tmp` → `/etc/init.d`) and renames between
  unrelated names are still HIGH.
* **C3** Enabling an instance of a template unit (`getty@tty1.service`) no longer counts as
  enabling a unit the package does not ship when the payload contains the template
  (`getty@.service`) in a systemd unit directory. This is decided from the payload's files,
  never from the package name.
* **C4** A drop-in (`<unit>.d/*.conf`) for a unit the same package ships (template units
  included) is INFO under `/run/systemd/` and LOW under `/etc/systemd/`. A unit the package
  ships counts as its own even when it is a core unit: dbus-broker's runtime `Type=notify`
  override is now INFO. Drop-ins for units the package does not ship, core or not, keep their
  severity (HIGH for another package's `ssh.service`).
* **C5** CONT-MAGIC-001 is INFO for a regular payload file under `etc/` (`data/etc/…` in a
  `.deb`, `etc/…` in an Arch package) whose `#!` line names a declarative configuration loader.
  The loader is the basename of the first token, which must be an absolute path, and the list
  of loaders is closed: `nft`. The evidence names the loader. This covers nftables'
  `/etc/nftables.conf`, which starts with `#!/usr/sbin/nft -f`. ELF content, shells, `env`
  shebangs and every other interpreter are still HIGH.
* **C6** A setuid or setgid file under `/usr/local` is CRITICAL ("unusual location for a
  privileged program"); 1.0.0 reported it as HIGH. Distribution packages never install into
  `/usr/local` (Debian Policy 9.1.2). `/opt` is still a standard location (HIGH), because
  third-party packages ship setuid sandboxes there.

### Default rule pack

* **R1** AST-SEC-013 (setuid, HIGH) also matches `dpkg-statoverride … --add USER GROUP MODE`
  with a setuid mode (`0*[4-7][0-7]{3}`). A package could ship a plain 0755 helper and make it
  setuid root at configure time without any finding (exit 0). Debian's dbus
  (`dbus-daemon-launch-helper`, 4754) is now reported like the other standard setuid programs.
* **R2** AST-SEC-022 (setgid, LOW) matches the same command with a setgid-only mode
  (`0*[23][0-7]{3}`), for example cron's `crontab` (2755). The finding is visible but still
  exit 0.
* **R3** AST-SEC-015 (file capability, LOW) no longer matches an argument that already carries
  an AST-SEC-014 capability. In 1.0.0, iproute2's `setcap cap_dac_override,cap_bpf,
  cap_net_admin=ep` counted twice (30 + 2). Benign grants (`cap_net_raw+p`, as in
  iputils-ping) are still LOW.

### Scoring

* **S1** Repetitions of one rule now have diminishing returns. Within each `rule_id`, the
  contributions of the findings that count are ranked from largest to smallest; ties keep
  report order. The k-th contribution is multiplied by 0.5^(k−1) and rounded (`lround`). Each
  counted finding's `score_contribution` holds its decayed value, so the contributions add up
  to `risk_score`. Suppressed findings, and unchanged or resolved findings of a diff or an
  upgrade, are not ranked and do not count. The thresholds (10/40/120 in `balanced`),
  severities, maximum severity, exit code and `prompt` → `block` escalation are unchanged.
  Findings of different rules still add up in full. passwd (six setuid/setgid programs) now
  scores 60 instead of 180 (prompt, not block, interactively), mount 45 instead of 60, and
  base-passwd 150 instead of 320 (still block: CRITICAL). The same scoring applies to `scan`,
  `diff` and the hooks, in terminal, JSON and SARIF output.

### Site examples

* Example files are installed under `<docdir>/examples/` (Debian, Arch:
  `/usr/share/doc/packguard/examples/`) and are never active by default:
  * `rules.d/50-site-ssh-key-exfil.toml` is unchanged from the QA bundle. SITE-EXFIL-001 and
    -002 make sending an SSH private key with a network tool CRITICAL.
  * `rules.d/51-site-statoverride-setuid.toml` is revised for 1.0.1. It keeps only SITE-SUID-002
    (CRITICAL for setuid granted with `dpkg-statoverride` outside the standard program
    directories). SITE-SUID-001 and SITE-SGID-001 were removed because R1 and R2 now cover
    them, and keeping them would count the same command twice.
  * `allowlist.toml` holds the permanent base-passwd entries, commented out. Their digests are
    valid only for base-passwd 3.6.7 in Debian 13.8.
* The installed `/etc/packguard/allowlist.toml` still has no active entry.

### Tests

* New calibration regression suite (`tests/data/calibration/`). A declarative spec
  (`fixtures.toml`) of 34 minimal `.deb` packages, built at test time with libarchive (no
  `dpkg-deb`, `openssl` or Python) around a tiny hardened ELF built by CMake. The oracle is
  `expected.tsv`, with one CTest per row, `calibration.<fixture>.<config>`: 41 tests. They
  cover every false positive of the sweep, the hostile controls and three fail-closed
  controls, and the site rows load the shipped example rule packs. A host without the sandbox
  reports these tests as skipped, never as passed.
* The CLI tests no longer depend on the build host's PackGuard installation. A test that left
  out `--policy`, `--allowlist` or `--rules-dir` read the system configuration, which is
  `/etc/packguard` in a distribution build. When an earlier PackGuard package was installed,
  unprivileged builds could not read its `rules.d` (`root:_packguard` 0750), and 172 tests
  failed. 1.0.0 has the same defect. Root builds would instead have loaded the site's rule
  packs and allowlist into the tests. `packguard_cli_test()` now passes every left-out option
  explicitly: the built-in defaults as a file, an empty allowlist and an empty rules directory.
  The new test `cli.hermetic_configuration` checks every registered command.
* New unit tests for C1–C6, R1–R3, S1, the site examples and these release notes. The
  1.0.0 test "Cumulative score raises verdicts but never the exit code" now builds its findings
  under distinct rule identifiers. Under S1 only repetitions of one rule decay, so the test
  keeps checking what its name says.

### Documentation

* This `CHANGELOG.md` and the guides in `docs/`: allowlist operations (`docs/allowlist.md`),
  site rule packs (`docs/site-rule-packs.md`) and the 1.0.0 → 1.0.1 upgrade
  (`docs/upgrading-to-1.0.1.md`). They are installed with the packages. The upgrade guide
  explains the AST-PERSIST-008 finding (PackGuard's own APT hook link) that the installed 1.0.0
  hook reports when it audits the 1.0.1 Debian package.
* README: build each distribution package on the release it is installed on, because the
  binary package's library dependencies come from the build host.
* `packguard-policy(5)` documents S1. `packguard-rules(5)` documents R1–R3 and the C1–C6
  behaviour.

## 1.0.0 (2026-11-29)

* Interface freeze: report schema 1.0, 74 rule identifiers, error and exit codes, version-1
  policy, allowlist and rule-pack formats.
* Distribution packaging for Debian 12/13, Arch Linux and RPM-based systems. The APT and pacman
  hooks follow a lifecycle that never outlives the binary. The `_packguard` account is created,
  and the configuration is narrowed to `root:_packguard`.
* Manual pages `packguard(1)`, `packguard-policy(5)` and `packguard-rules(5)`, plus bash, zsh
  and fish completions.
