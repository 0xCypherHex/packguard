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
* a script construct that bash executes differently from how PackGuard models it (a parser differential) without the script being reported as unanalysable, or a static evasion of a documented detector (quote splitting, ANSI-C strings, variables, wrappers, nested `eval`/`sh -c`/here-documents);
* rule-pack loading flaws: a malformed or unbounded rule that is accepted, a rule pack an unprivileged user can plant for root, or a regular expression whose cost is not bounded;
* `packguard diff` flaws: a diff that exits 0 although either package was not fully analysed, a finding the candidate introduces that is classified as unchanged or resolved without a matching baseline finding, or supervisor code that reads artifact bytes instead of the workers' validated results;
* hook flaws: `scan-hook` exiting 0 for a transaction in which a package was blocked, could not be located or could not be analysed; a package file that the package manager installs but the hook did not analyse; a baseline used for comparison that is not the trusted cached copy of the installed version; a confirmation prompt answered by anything other than the user typing on the terminal; worker output reaching the terminal unsanitised.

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

### What a diff verdict means

The exit code and verdict of `packguard diff` answer "what does the new version add to the version I already trust?", not "is the new version safe?". A risk present in both versions is reported as *unchanged* and does not count, so an attacker who controls both versions, or a baseline that was never reviewed, can carry a finding through a diff. The diff report still lists every finding of the candidate. Use `packguard scan` for an absolute verdict on a package you have not reviewed before, and only use a baseline you trust (for example the version that is installed and was scanned when it was installed).

The package-manager hooks apply this rule themselves: they compare an upgrade only with the copy of the installed version that the package manager downloaded and verified into its root-owned cache, and only after checking that the file is root-owned and not writable by others and that its analysed metadata is exactly the installed package, version and architecture. A fresh install, a reinstall, a missing or doubtful baseline, or `--no-baseline` gets a full scan.

## Supported versions

Until the first stable release, only the latest commit on the main branch receives security fixes.
