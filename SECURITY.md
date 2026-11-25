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
* temporary files left behind, or files written outside their intended location.

Out of scope: findings that need an attacker who already has root, and misconfigurations the documentation explicitly warns against (for example `allow_nobody_fallback = true`).

## Security invariants (by design)

1. **Fail closed.** Worker crashes, signals, timeouts, decompression bombs, malformed archives, IPC/protocol errors and an unavailable analysis backend all exit with `1` or `2`, never `0`.
2. **No untrusted parsing as root or in the parent process.** The parent only classifies targets by name and hashes them. Analysis runs in unprivileged workers, which drop privileges with `drop_privileges_if_root()`. That function verifies the drop and aborts the process if root can be regained.
3. **Validated boundary.** Everything an analyzer returns is checked again before scoring: rule ids, enum ranges, weights, lengths and package names.
4. **Strict policy.** Unknown keys, wrong types and out-of-range values are errors. As root, the policy file must be owned by root and must not be group- or world-writable.
5. **Safe output.** Untrusted text is sanitised before it reaches a terminal. JSON output replaces invalid UTF-8 instead of aborting the report.
6. **No shell.** PackGuard never calls `system()` or `popen()`. Subprocesses use `fork()`/`execve()` with explicit argument vectors.

## Supported versions

Until the first stable release, only the latest commit on the main branch receives security fixes.
