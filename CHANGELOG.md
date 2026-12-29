<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# Changelog

All notable changes to PackGuard. Every 1.x release keeps the interfaces frozen in 1.0.0:
report schema 1.0, rule identifiers, exit codes, error codes and the version-1 policy,
allowlist and rule-pack formats (see "Compatibility (v1.x)" in `README.md`).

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
