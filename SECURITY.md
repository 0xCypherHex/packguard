<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# Security Policy

PackGuard is a security tool that processes hostile input, often while started as root by a package manager. We take vulnerabilities in it seriously.

## Reporting a vulnerability

**Do not open a public issue for security problems.**

Report vulnerabilities privately through the project's private vulnerability-reporting channel (for example, GitHub Security Advisories on the canonical repository). Please include:

* the affected version or commit, and the distribution (Debian 12/13 or Arch Linux);
* a description of the issue and its impact;
* a minimal reproducer (package, PKGBUILD, policy file or command line);
* whether the issue is already public.

We aim to acknowledge reports within 3 working days and to agree on a coordinated disclosure date, normally within 90 days. Reporters are credited unless they ask not to be.

## Scope

Treat the following as security vulnerabilities:

* any way for a crafted artifact (`.deb`, `.pkg.tar.*`, `PKGBUILD`, maintainer script, ELF binary) to cause **exit code 0** without being fully analysed. This is a fail-open, the most serious class of bug;
* memory-safety bugs, crashes or hangs triggered by untrusted input;
* bypasses of the hash-pinned allowlist, such as suppressing a finding without an exact `rule_id` + SHA-256 match;
* privilege-drop or sandbox escapes, or analysis of untrusted content while running as UID 0;
* terminal escape-sequence or bidi injection that gets through the reporters;
* policy-loading flaws that let an unprivileged user weaken a policy that root uses;
* temporary files left behind, or files written outside their intended location;
* a worker that escapes its namespaces, Landlock domain or seccomp filter, or outlives its supervisor;
* a decompression bomb or oversized input that exhausts memory, disk or time instead of failing closed;
* a script construct that bash executes differently from how PackGuard models it (a parser differential) without the script being reported as unanalysable, or a static evasion of a documented detector (quote splitting, ANSI-C strings, variables, aliases, wrappers, nested `eval`/`sh -c`/here-documents, or a way from a download to its execution that the data flow analysis does not follow);
* a file that the system runs by itself after the installation, in one of the locations listed in `README.md`, whose shell or Perl code downloads and executes something without a finding;
* rule-pack loading flaws: a malformed or unbounded rule that is accepted, a rule pack an unprivileged user can plant for root, or a regular expression whose cost is not bounded;
* `packguard diff` flaws: a diff that exits 0 although either package was not fully analysed, a finding the candidate introduces that is classified as unchanged or resolved without a matching baseline finding, or supervisor code that reads artifact bytes instead of the workers' validated results;
* hook flaws: `scan-hook` exiting 0 for a transaction in which a package was blocked, could not be located or could not be analysed; a package file that the package manager installs but the hook did not analyse; a baseline used for comparison that is not the trusted cached copy of the installed version; a confirmation prompt answered by anything other than the user typing on the terminal; worker output reaching the terminal unsanitised.
* packaging flaws: a package that installs configuration an unprivileged user can modify, a hook that keeps running after the package is removed or that names a binary other than the installed one, maintainer scripts that follow attacker-controlled links or weaken file modes.

Out of scope: findings that need an attacker who already has root, and misconfigurations the documentation explicitly warns against (for example `allow_nobody_fallback = true`).

## Security invariants (by design)

1. **Fail closed.** Worker crashes, signals, timeouts, decompression bombs, malformed archives, IPC/protocol errors, an unavailable analysis backend and install-time content that the build cannot analyse (the coverage gate) all exit with `1` or `2`, never `0`. For scripts this includes interpreters other than a Bourne shell or perl, parse trees that disagree with bash, Perl that cannot be verified statically (obfuscated, eval-packed, source-filtered, ambiguous or symbolically dispatched code), exceeded parse or model limits and regular expressions that exhaust their match budget.
2. **No untrusted parsing as root or in the parent process.** The parent only classifies targets by name, hashes them and passes descriptors to workers. Workers drop privileges with `drop_privileges_if_root()` before they read anything. That function verifies the drop and aborts the process if root can be regained. Workers then enter user, network, IPC and UTS namespaces, drop all capabilities, apply rlimits, Landlock and a seccomp allowlist. The `strict` profile refuses to run when namespaces or Landlock are unavailable.
3. **Validated boundary.** Everything an analyzer returns is checked again before scoring: rule ids, enum ranges, weights, lengths and package names.
4. **Strict policy and rules.** Unknown keys, wrong types and out-of-range values are errors. As root, the policy file, the allowlist file and every rule-pack file (and its directory) must be owned by root and must not be group- or world-writable; symlinked rule files are refused. All of them are validated before any worker is started. Rule packs are validated by the supervisor and validated again by the analysis worker after they cross the IPC boundary. Patterns run in PCRE2 byte mode without JIT, under match, depth and heap limits.
5. **Safe output.** Untrusted text is sanitised before it reaches a terminal. JSON output replaces invalid UTF-8 instead of aborting the report.
6. **No shell.** PackGuard never calls `system()` or `popen()`. Subprocesses use `fork()`/`execve()` with explicit argument vectors.
7. **Member names never touch the filesystem.** The ingestion worker stores regular-file payloads as flat blobs named by entry index, and only records links and special files. Traversal attempts are reported, never followed. Workspaces are private (0700), worker-owned, and removed without following symlinks.
8. **Findings are bound to bytes.** Workers hash exactly the bytes they parse. A mismatch with the supervisor's digest (a file swapped between hashing and analysis) fails closed. Container findings reference the artifact's digest. Script findings reference the digest of the script member they were found in; the analysis worker re-hashes every script blob before parsing it, and the supervisor rejects a script finding whose digest is not that of the script entry it names.
9. **Bounded output.** Worker B caps findings per rule and per script, the supervisor enforces its own per-rule (256) and total (8192) caps, and findings cross IPC in frames of at most 4 MiB, so hostile input cannot turn volume into a protocol failure or memory exhaustion.
10. **Diffs compare validated results only.** `packguard diff` runs the complete sandboxed analysis for both packages; a failure or a coverage gap in either fails the diff closed. The supervisor's diff engine reads only the two validated results (manifests, findings, coverage records, ELF summaries); workers may not report diff findings themselves.
11. **Hooks decide from verdicts and fail closed.** `scan-hook` aborts the whole transaction at the first package that is blocked, cannot be located or cannot be analysed, and asks for confirmation only on the controlling terminal, in the foreground, after discarding type-ahead; without one, `prompt` is `block`. An upgrade is compared with a baseline only when it is the trusted, completely analysed cached copy of exactly the installed version; every other case is a full scan of the new package.
12. **Worker output is contained.** A worker's stderr is a non-blocking pipe: the worker can never block on it and the supervisor never waits for it. At most 1 KiB of its head and 1 KiB of its tail are kept, reduced to printable ASCII and attached to the error of a failed worker. Production builds never let a worker write to the terminal.
13. **Hooks never outlive the binary.** The Debian package enables the APT hook as a link to a package file and removes the link on `remove` and `purge` (APT skips a dangling link); the pacman hook is a package file. Administrator copies that still run PackGuard are renamed to names the package managers ignore when the package is removed. Every installed hook names the configured binary path, never a hard-coded one.
14. **The configuration belongs to root.** The packages install `/etc/packguard` as `root:_packguard` (files 0640, `rules.d` 0750); as root PackGuard refuses configuration that is not owned by root or is group- or world-writable. An unprivileged user who cannot read the policy or rule packs gets an error (exit 1), never a silent fallback to other settings; only the optional allowlist is skipped with a warning, which can only reveal more findings.

### What a diff verdict means

The exit code and verdict of `packguard diff` answer "what does the new version add to the version I already trust?", not "is the new version safe?". A risk present in both versions is reported as *unchanged* and does not count, so an attacker who controls both versions, or a baseline that was never reviewed, can carry a finding through a diff. The diff report still lists every finding of the candidate. Use `packguard scan` for an absolute verdict on a package you have not reviewed before, and only use a baseline you trust (for example the version that is installed and was scanned when it was installed).

The package-manager hooks apply this rule themselves: they compare an upgrade only with the copy of the installed version that the package manager downloaded and verified into its root-owned cache, and only after checking that the file is root-owned and not writable by others and that its analysed metadata is exactly the installed package, version and architecture. A fresh install, a reinstall, a missing or doubtful baseline, or `--no-baseline` gets a full scan.

## Threat model

PackGuard decides, often as root and unattended, whether software may be installed. The threat model below is the one the v1.0.0 design and its tests are built against.

### Assets

* **The installation decision.** A package that could not be analysed completely, or that the policy blocks, must never be installed through a hooked transaction or reported clean (exit 0). This is the primary asset; fail-open is the most serious bug class.
* **The host and the process running as root.** Analysing hostile content must not give that content any of root's power, nor the power of the invoking user.
* **The integrity of the configuration** (policy, allowlist, rule packs): whoever controls it controls the decision.
* **The integrity of the operator's view**: reports, terminal output and prompts must say what PackGuard actually found.

### Adversaries

| Adversary | Controls | Goal |
|---|---|---|
| Malicious or compromised package author, upstream, build service or repository | every byte of a `.deb`, `.pkg.tar.*`, PKGBUILD and its local sources: archive structure, member names and modes, maintainer scripts, ELF files, metadata | get a package installed without the finding that would have stopped it; compromise the auditor itself (memory corruption, resource exhaustion, escape from a worker) |
| AUR / third-party maintainer | a PKGBUILD and files handed to `pacman -U` | the same, through build directories and local package files |
| Local unprivileged user | their own files and processes, the terminal they type on, environment variables of processes they start | plant configuration, rule packs or a baseline that root then trusts; answer root's prompt; swap a file between analysis and installation |
| Network attacker | traffic between the host and its mirrors | out of scope: APT and pacman verify signatures before the hook runs, and PackGuard never accesses the network |

Root, and anyone who can write root-owned configuration or caches, is trusted: such an attacker can bypass any hook (for example `dpkg -i`, which runs no APT hook).

### Trust boundaries

```text
 package bytes ──▶ ingestion worker ──▶ manifest + blobs ──▶ static-analysis worker ──▶ findings
 (hostile)        (unprivileged, namespaces, Landlock,     (re-hashed, read-only)   (bounded batches)
                   seccomp, rlimits, wall-clock deadline)
                                │ IPC: bounded binary frames, validated by the supervisor │
                                ▼                                                         ▼
 configuration ─▶ supervisor (may be root; parses no artifact byte) ─▶ coverage gate ─▶ scorer ─▶ verdict
 (root-owned)       ▲                ▲                     ▲
                    │                │                     └── /dev/tty prompt (controlling terminal, foreground)
                    │                └── baseline: root-owned cached copy of exactly the installed version
                    └── transaction on stdin from APT / pacman (strictly parsed, never a terminal)
```

### Assumptions

* The kernel enforces user namespaces, Landlock, seccomp and resource limits correctly; where it lacks them, the `strict` profile refuses to run and the other profiles say "sandbox degraded".
* The `_packguard` account is dedicated to PackGuard: no human and no other service shares it.
* `/etc/packguard`, the package caches and the pacman database are writable by root only (PackGuard checks the configuration and baselines itself, but cannot protect against root).
* APT and pacman verify package signatures before running their hooks; PackGuard complements, and never replaces, that verification.

### Attack surface and mitigations

| Attack | Mitigation (invariants above) |
|---|---|
| Archive tricks: traversal, links, devices, shadowing, polyglots, disguised files, decompression bombs | findings or a fail-closed abort in the ingestion worker; member names never touch the filesystem (2, 7) |
| Malicious install scripts, obfuscated or nested; parser differentials against bash | static deobfuscation and nested analysis; parse trees verified against the source; anything unverifiable trips the coverage gate (1) |
| Malicious code in a unit, hook, job or script that the system runs after the installation, behind a clean install script, or placed there by it (1.0.4) | those files and the package's scripts they call are analysed; a finding is bound to the file that holds the code (8) |
| Malicious or weakly hardened ELF files, setuid bits, capabilities, persistence drops, takeover metadata | dedicated analyzers; findings bound to member digests (8) |
| Exploiting a parser (libarchive, tree-sitter, libelf, PCRE2, the Perl lexer) | parsing only in unprivileged, namespaced, Landlocked, seccomp-filtered workers with rlimits and a deadline; supervisor validates all output (2, 3, 9) |
| Making the auditor say "clean": crashes, hangs, oversized output, protocol tricks, unanalysable content | every such case exits 1 or 2; bounded output; coverage gate (1, 9) |
| Terminal injection through package text or worker stderr | sanitiser on every untrusted string; bounded, ASCII-only stderr excerpts (5, 12) |
| Weakening root's configuration or planting rule packs or baselines | ownership and permission checks before any worker starts; packaged root:_packguard modes; baselines only from root-owned, non-writable caches and only when they are exactly the installed version (4, 11, 14) |
| Carrying a finding through an upgrade with a forged or stale baseline | full scan whenever the baseline is missing, untrusted, unanalysable or not exactly the installed version; see "What a diff verdict means" (10, 11) |
| Answering root's prompt from another session, a pipe or type-ahead | controlling terminal in the foreground only, type-ahead discarded, timeout; no terminal means `block` (11) |
| Leaving a hook that bricks the package manager | hook lifecycle tied to the package (13) |

### Residual risks and non-goals

* **Static analysis is not proof of safety.** PackGuard judges install-time content, the files the system runs by itself, and well-defined properties of the other installed files. It does not execute packages, does not analyse what an ELF program does at run time, and cannot detect malicious behaviour that only a program's later execution reveals. A clean verdict means "no rule matched in content that was completely analysed".
* **Code that runs after the installation (1.0.4).** For install scripts PackGuard refuses what it cannot analyse. For the files of the payload it does not, because almost every daemon would be refused. A package can therefore be allowed although it contains:
  * malicious ELF programs, or scripts in Python, Ruby, JavaScript, Tcl, csh, fish and other languages, that a service or job starts. Scripts are listed in an INFO finding, programs are not. Only a line such as `curl … | sh` is found in them;
  * shell commands whose text is only known when they run (`eval "$X"` with data from a configuration file or the network), and a service that sends data out or listens on a port;
  * a download that a file of another package runs, or a program in another language;
  * code in an archive or a compressed file of the package that a script unpacks: these are not opened. PackGuard reports the unpacking when the result goes where the system, a script or a service runs it;
  * a file that a script copies in a way that is not followed (`find … -exec cp`, a line of Perl) and that does something else than download and run code, such as adding a sudo rule. A compiled program can copy files without being seen;
  * files that the first boot or another program creates or runs: `tmpfiles.d`, `binfmt.d`, `.pth` files of Python, shell completions, plugins, and the configuration of other daemons (rsyslog, fail2ban, xinetd);
  * a script in `/usr/bin` that nothing in the package runs. It runs when a user calls it.
* **Programs that an install script runs.** A shell or Perl script of the package that `postinst` runs is analysed like the files above (1.0.4). A compiled program, or a script in another language, is not; such a script is listed in the INFO finding.
* **Commands that other programs run for an install script** (an editor, `make`, `gdb`, `ssh`): only a line such as `curl … | sh` in their text is found.
* **Values that a script passes to its own functions (1.0.4).** A command among them is found, and so is a download that they lead to. A path, a mode or the name of an account is not: when the function has the `chmod` or `cp` and the call has the path, the rules for setuid bits and for files of the system do not see the two together. The same holds for a path or a mode that the script reads from text. Official packages use such functions for ordinary directories, base-files among them, and would be blocked.
* **Time of check to time of use.** dpkg and pacman read a package file again after the hook. For files in the root-owned caches this is a race only root can win; a file a user hands to `pacman -U` from their own directory can be replaced by that user between the hook and the extraction.
* **Hook coverage.** The hooks live in libapt-pkg (`DPkg::Pre-Install-Pkgs`) and libalpm, so every front end built on them is audited; a libalpm front end that installs a file PackGuard cannot locate in the cache is refused (exit 1). `dpkg -i` and manual extraction run no hook. This is a gate for the package managers, not a boundary against root.
* **Degraded sandboxes.** On hosts that restrict unprivileged user namespaces (for example Ubuntu's `kernel.apparmor_restrict_unprivileged_userns=1`) or lack Landlock, `balanced` and `permissive` run with privilege drop, seccomp and rlimits only. Use `strict` where that is unacceptable, and treat "sandbox degraded" warnings as findings about the host.
* **Denial of service is accepted.** A hostile or broken package, or a broken configuration, blocks the transaction (fail closed); updates stop until an operator acts. Recovery is documented in `packguard(1)`.
* **Administrative exceptions.** Allowlist entries and administrator rule packs are trusted; a careless entry suppresses a real finding, though only for the exact bytes it pins. An entry is pinned by `rule_id`, `sha256` and (always set it) `package_name`. There is no way to approve a package by name, because the name is metadata whoever builds the package chooses. Rule packs in `rules.d` can only add detections; they cannot relax or suppress a default or built-in rule.
* **Scoring of repeated findings (1.0.1).** Within one rule, the k-th counted finding contributes 0.5^(k−1) of its points, so many findings of the same rule raise the score less than distinct rules do. Severities are not affected: one HIGH finding still means `prompt` (`block` unattended), and one CRITICAL still means `block`.
* **Kernel and compiler bugs** that break the sandbox primitives or the hardening are out of scope, as are side channels.

### Deployment checklist

1. Install from the distribution package, so the account, the modes and the hook lifecycle are set up; check `packguard --version` and `ls -l /etc/apt/apt.conf.d/00packguard` (Debian; `apt-config dump DPkg::Pre-Install-Pkgs` must list PackGuard first) or `/usr/share/libalpm/hooks/99-packguard.hook` (Arch).
2. Keep `/etc/packguard` root-owned and validate every change with `packguard verify-policy`, `verify-allowlist` and `verify-rules` before the next transaction.
3. Choose the profile deliberately: `balanced` for workstations, `strict` for servers, build hosts and CI; leave `allow_nobody_fallback = false`.
4. Make sure the sandbox is complete: run `packguard scan` on any package and confirm that no "sandbox degraded" warning appears.
5. Review allowlist entries like code: each one pins one rule to one digest and one package name with a reason, never a package name alone (`docs/allowlist.md`). Regenerate the digests of entries that pre-approve setuid programs for fresh installs after **every** security update or rebuild of those packages; until then the findings return and unattended fresh installs block (fail closed). Upgrades through the hooks do not need such entries as long as the package manager keeps the installed version's package file (APT: `Binary::apt::APT::Keep-Downloaded-Packages "true";`, no periodic `autoclean`; pacman's cache keeps installed versions): findings present in both versions are unchanged and do not block.
6. Deploy site rule packs from the shipped examples (`/usr/share/doc/packguard/examples/rules.d/`, see `docs/site-rule-packs.md`) only after `packguard verify-rules`. When upgrading from 1.0.0, replace a deployed `51-site-statoverride-setuid.toml` with the 1.0.1 example, which no longer duplicates AST-SEC-013/AST-SEC-022. Also remove the 1.0.0 allowlist bridge entries for procps, systemd, dbus-broker and nftables, which 1.0.1 makes obsolete. Keep base-passwd; keep apache2 only if it must exit 0 rather than warn (`docs/upgrading-to-1.0.1.md`).
7. Keep unattended upgrades non-interactive: a `prompt` verdict then blocks, and the log shows why. On a server with unattended upgrades, follow [`docs/servers.md`](docs/servers.md): without the installed version's package file in APT's cache, the upgrades of packages with setuid programs, and of many others, block.

## Supported versions

| Version | Security fixes |
|---|---|
| 1.0.4 (latest 1.0.x) | yes |
| 1.0.3 | no: upgrade to 1.0.4, which fixes ways to hide commands in install scripts (see "Fixed vulnerabilities"; `docs/upgrading-to-1.0.4.md`) |
| 1.0.2 | no: upgrade to 1.0.4 (`docs/upgrading-to-1.0.4.md`) |
| 1.0.1 | no: upgrade to 1.0.4, which includes the 1.0.2 APT hook order fix (`docs/upgrading-to-1.0.2.md`, then `docs/upgrading-to-1.0.4.md`) |
| 1.0.0 | no: upgrade to 1.0.4 (`docs/upgrading-to-1.0.1.md`, `docs/upgrading-to-1.0.2.md`, `docs/upgrading-to-1.0.4.md`) |
| earlier development snapshots (phases 1 to 5A) | no: upgrade to 1.0.4 |

Fixes are released as 1.0.x updates that keep the frozen 1.x interfaces (report schema 1.0, rule identifiers, exit and error codes, configuration format 1; see "Compatibility" in `README.md`). Only the latest 1.0.x release receives fixes. 1.0.1 changed detection and scoring without changing an interface; 1.0.2 changed the APT hook's link name and added its order check; 1.0.3 changed the shell analyzer (globs in tests, `eval` in loops over literal words) without changing an interface; 1.0.4 added the analysis of the files that the system runs and fixed evasions of the shell analyzer, also without changing an interface; `CHANGELOG.md` lists what changed.

## Fixed vulnerabilities

### 1.0.4: install scripts could hide commands from the shell analyzer

* **Affected:** 1.0.0 to 1.0.3, on every distribution: the APT and pacman hooks and the CLI, for `.deb` maintainer scripts, `.INSTALL` files and PKGBUILDs.
* **Impact:** a script written for the purpose could run any command, such as a download piped to a shell, and be reported as clean (exit 0). The kinds of construct:
  * syntax that the Bash grammar reads as text or as an argument, and that the checks of the parse tree did not cover: a group after `!`, `time` or `coproc`; a substitution at the start of an indented here-document line or inside `${x#…}`; nested backquotes; a redirection in front of the operands of `sh -c`, or on its own;
  * code that other commands run: `trap`, `find -exec sh -c`, `flock -c`, `setpriv`, `systemd-run`, `start-stop-daemon`; a shell that `su user`, `chroot dir` or `sudo -s` starts and that reads a here-document;
  * a file that the script writes and then runs, `cat > /tmp/x <<EOF … EOF; sh /tmp/x`, or that another file of the package runs: a script written by the `preinst` and run by the `postinst`, or a data file that the `postinst` copies to the path that a service starts;
  * variables whose value the model took from the last assignment in the text, although that assignment is in a branch that does not run, in a function or in a loop; `read` and `printf -v`;
  * a command whose words are not in one place: in an unquoted variable (`CMD='curl …'; $CMD | sh`), an array, the arguments of a function or of the script, a loop, or text that `read`, `xargs` or `find -exec` turns into a command; and a program under another name or named by a pattern;
  * differences between the shells: `echo` and `printf` of dash decode escapes that those of Bash do not; and what a compound command with a here-document writes to a pipe;
  * aliases, and functions with the name of a command whose output the model predicts (`echo`, `cat`, `tr`).
* **Found:** 2026-12-29 and 2026-12-30, in a review of the shell analyzer for 1.0.4: by hand, with a generator of random valid scripts whose commands are known, and by writing every known way to run a download in 17 other ways. There is no sign of use. In the maintainer scripts of Ubuntu 22.04, 24.04, 25.04 and 26.04, 159 620 in all, the fixed analyzer finds no hidden download.
* **Fix:** each construct is read, or the script is refused (exit 2). Variables are analysed with every value they can have, and files that the script writes and runs with every rule. `CHANGELOG.md`, A2 to A8, F5 and F6.
* **Check a system:** scan again, with 1.0.4, the packages you installed from outside your distribution: `packguard scan FILE`.

### 1.0.2: the APT hook ran after other `DPkg::Pre-Install-Pkgs` commands

* **Affected:** the Debian package of 1.0.0 and 1.0.1, and any APT setup that links the hook under a name that sorts after another `DPkg::Pre-Install-Pkgs` entry. The pacman hook and the CLI are not affected.
* **Impact:** APT runs the `DPkg::Pre-Install-Pkgs` commands in the order it reads `/etc/apt/apt.conf.d` (alphabetical), each with the same package files. With the hook linked as `99packguard`, `dpkg-preconfigure` (`70debconf`) ran first and executed, as root, the debconf `config` script of every package in the transaction before PackGuard audited it. PackGuard's later verdict stopped dpkg, but could not undo what the script had done. `apt-listchanges` and `apt-listbugs` also parsed the unaudited archives as root. This is a bypass of the pre-installation guarantee for any package that ships debconf templates and a `config` script.
* **Found:** 2026-12-15, on the Debian 13.8 QA host, with a test package whose `config` script wrote a marker as uid 0; PackGuard then blocked the package with exit 30.
* **Fix:** the hook is linked as `00packguard`; the maintainer scripts migrate existing installations; `scan-hook --apt` refuses a transaction (exit 1) in which another command runs before its own (`CHANGELOG.md`, H1–H3).
* **Check a system:** `apt-config dump DPkg::Pre-Install-Pkgs`. PackGuard's command must be the first entry.
