<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# PackGuard

PackGuard (`packguard`) audits packages for security problems **before they are installed**. It targets Debian 12/13 (`.deb`) and Arch Linux (`.pkg.tar.*`, `PKGBUILD`), is written in ISO C++20, and is licensed under GPL-3.0-or-later.

It treats every package, maintainer script, PKGBUILD and ELF binary as hostile. When it is unsure, it fails closed: if an artifact could not be fully analysed, PackGuard never reports it as clean.

## Status: Phase 2 (sandbox and safe archive ingestion)

| Component | State |
|---|---|
| Build system (CMake ≥ 3.22, hardening, sanitizers, fuzzers) | ✅ Phase 1 |
| Core types: `Result<T, E>`, `Finding`, exit codes, streaming SHA-256 | ✅ Phase 1 |
| Policy loader (TOML), profiles, limits, hash-pinned allowlist | ✅ Phase 1 |
| Scoring and verdict engine; terminal, JSON (schema 1.0) and SARIF 2.1.0 reporters | ✅ Phase 1 |
| CLI: `scan`, `scan-pkgbuild`, `diff`, `scan-hook`, `verify-policy` | ✅ Phase 1 |
| Privilege-separated worker sandbox: fork supervisor, wall-clock timeout, binary IPC | ✅ Phase 2 |
| Kernel isolation: privilege drop, user/net/IPC/UTS namespaces, Landlock, seccomp-BPF, rlimits | ✅ Phase 2 |
| Magic-byte format detection and libarchive ingestion (`.deb`, `.pkg.tar.*`, PKGBUILD) | ✅ Phase 2 |
| Decompression-bomb guard, container integrity analyzer (zip-slip, shadowing, devices, polyglots, disguised files) | ✅ Phase 2 |
| Script (maintainer scripts, `.INSTALL`, PKGBUILD), ELF, supply-chain and diff analyzers | Phase 3+ |

Every scan now runs end to end: two sandboxed workers ingest and analyse the artifact. A package that ships no install-time scripts gets a full verdict (exit 0/10/20/30).

**Coverage gate.** Phase 2 analyses containers but not script *content*. An artifact that carries maintainer scripts, an `.INSTALL` scriptlet or a PKGBUILD, and every `diff`, still goes through the complete sandboxed container analysis. It then fails closed with **exit code 2** (`internal_analyzer_unavailable`). The error message lists exactly what was not analysed and summarises the container findings. PackGuard never reports an artifact as clean without analysing it. The gate lifts per content class as Phase 3 adds the corresponding analyzers.

## Sandbox architecture

```text
packguard (supervisor; may run as root; never parses artifact content)
 │  hashes the artifact, opens it, creates a private workspace (0700)
 │
 ├─ Worker A: ingestion                 fd 4: artifact (read-only)   fd 5: workspace (read-write)
 │    magic bytes → libarchive (ar/tar, in-process decompressors only)
 │    → real-time bomb guard → flat payload blobs + SHA-256 → PackageManifest
 │
 ├─ supervisor validates the manifest (bounds, invariants, digest binding)
 │
 └─ Worker B: static analysis           fd 4: workspace (read-only)
      container integrity analyzer → findings → supervisor re-validates → scorer
```

Each worker is a `fork()` of the single-threaded supervisor. Before it reads any untrusted byte, it:

1. resets signals, joins its own process group and sets `PR_SET_PDEATHSIG=SIGKILL`; keeps only stdio (`/dev/null`), the IPC socket and its descriptors;
2. calls `drop_privileges_if_root()` to switch to `_packguard` (or nobody, if `allow_nobody_fallback = true`) and verifies the identity the workspace was prepared for; sets `NO_NEW_PRIVS`;
3. enters new user, network, IPC and UTS namespaces (`uid_map`/`gid_map`, `setgroups` "deny"), then drops every capability;
4. applies `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_CORE=0` and `RLIMIT_NPROC=0`;
5. applies Landlock over its descriptors only. All other filesystem access, TCP (ABI ≥ 4), abstract UNIX sockets and cross-domain signals (ABI ≥ 6) are denied;
6. loads a per-role seccomp-BPF allowlist (`SCMP_ACT_KILL_PROCESS`): no exec, fork, sockets, ptrace or mounts, and no `PROT_EXEC` mappings. The analysis worker can only open files read-only;
7. sends a `SandboxReport` to the supervisor, then processes its request.

The supervisor bounds every IPC operation by the worker's wall-clock deadline (`worker_timeout_sec`). When the deadline passes, it sends `SIGKILL` and reaps the worker. Any crash, signal, non-zero exit, timeout or IPC protocol violation fails closed with exit code 2. Workspaces are removed on every path, without following symlinks. SIGINT, SIGTERM and SIGHUP cancel the scan cleanly (exit 2).

If the host restricts unprivileged user namespaces (`kernel.unprivileged_userns_clone=0`, `user.max_user_namespaces=0`, `kernel.apparmor_restrict_unprivileged_userns=1`) or lacks Landlock, the `strict` profile fails closed. `balanced` and `permissive` continue and print an explicit `packguard: warning: sandbox degraded: …` on stderr.

IPC uses an `AF_UNIX` `SOCK_SEQPACKET` socketpair. Messages are length-prefixed binary frames of at most 16 MiB, split into packets of at most 32 KiB. Every message and every manifest is decoded with bounds and enum checks, and anything malformed is an `internal_protocol` error (exit 2).

### Container findings

| Rule | Severity | Detects |
|---|---|---|
| `CONT-ZIPSLIP-001` | critical | absolute member names, `..` traversal, relative symlinks escaping the package root, members extracted *through* an earlier symlink, PKGBUILD-directory symlinks leaving the build directory |
| `CONT-SHADOW-001` | critical | the same normalised path twice in one tar stream (tar shadowing) |
| `CONT-DEV-001` | critical | character/block devices, FIFOs, sockets; hardlinks that are absolute, escape, or do not point at an earlier member |
| `CONT-POLYGLOT-001` | high | ELF/scripts hidden in data-only trees (`usr/share/{icons,man,locale,…}`), images/PDFs that embed an ELF header |
| `CONT-MAGIC-001` | high | an extension that contradicts the magic bytes (ELF named `.txt`/`.png`/`.conf`, an xz package named `.zst`) |
| `CONT-BOMB-001` | — | decompression bomb (`max_extracted_bytes` or `max_compression_ratio` exceeded, the ratio enforced after the first 1 MiB): the scan aborts with exit code 2 |

All container findings are bound to the SHA-256 of the scanned artifact, so `[[allowlist]]` entries pin them to exact bytes.

## Building

Every dependency is an ordinary distribution package; nothing is downloaded at build time.

```sh
# Debian 12/13
sudo apt install build-essential cmake ninja-build pkg-config \
    libssl-dev nlohmann-json3-dev libtomlplusplus-dev libcli11-dev catch2 \
    libarchive-dev libseccomp-dev linux-libc-dev

# Arch Linux
sudo pacman -S --needed base-devel cmake ninja pkgconf \
    openssl nlohmann-json tomlplusplus cli11 catch2 \
    libarchive libseccomp linux-api-headers
```

```sh
# Hardened release build (default build type)
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure

# Debug build with AddressSanitizer + UndefinedBehaviorSanitizer
cmake -S . -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=Debug -DPACKGUARD_ENABLE_SANITIZERS=ON
cmake --build build-asan
ctest --test-dir build-asan --output-on-failure
```

| CMake option | Default | Effect |
|---|---|---|
| `PACKGUARD_ENABLE_SANITIZERS` | `OFF` | `-fsanitize=address,undefined -fno-sanitize-recover=all` |
| `PACKGUARD_ENABLE_HARDENING` | `ON` for `Release` | `_FORTIFY_SOURCE=3`, `-fstack-protector-strong`, `-fstack-clash-protection`, `-fcf-protection=full`, `_GLIBCXX_ASSERTIONS`, PIE, full RELRO, `noexecstack` |
| `PACKGUARD_BUILD_TESTS` | `ON` | Catch2 unit tests plus CLI exit-code tests |
| `PACKGUARD_BUILD_FUZZERS` | `OFF` | libFuzzer harnesses in `fuzz/` (requires Clang) |
| `PACKGUARD_WARNINGS_AS_ERRORS` | `ON` | `-Werror` |
| `PACKGUARD_DEFAULT_POLICY_PATH` | `/etc/packguard/policy.toml` | Policy file read when `--policy` is not given |

When PackGuard runs as root it hands the analysis to the dedicated worker account. Create it before you install or run the test suite as root:

```sh
sudo adduser --system --group --no-create-home _packguard      # Debian
echo 'u _packguard - "PackGuard worker" -' | sudo tee /usr/lib/sysusers.d/packguard.conf \
    && sudo systemd-sysusers                                      # Arch
```

The corpus tests use `tests/data/policy_sandbox.toml` (nobody fallback), so they also pass without the account. The Phase 1 CLI tests use the default policy, so they fail closed with `sandbox_user_not_found` if root lacks the account. Sanitizer builds cannot enforce `RLIMIT_AS`, and their seccomp filter allows the few calls the ASan/UBSan runtimes need. Use release builds in production.

Every first-party target compiles with `-std=c++20 -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wformat=2 -Wold-style-cast -Werror` (plus a few more warnings).

Distribution packages should configure with `-DCMAKE_INSTALL_PREFIX=/usr`. That installs the binary to `/usr/bin/packguard` and the default policy to `/etc/packguard/policy.toml`.

### Fuzzing

```sh
CXX=clang++ cmake -S . -B build-fuzz -G Ninja -DCMAKE_BUILD_TYPE=Debug \
    -DPACKGUARD_ENABLE_SANITIZERS=ON -DPACKGUARD_BUILD_FUZZERS=ON -DPACKGUARD_BUILD_TESTS=OFF
cmake --build build-fuzz
./build-fuzz/fuzz/fuzz_policy_parser      -max_total_time=300 config/
./build-fuzz/fuzz/fuzz_terminal_sanitizer -max_total_time=300
./build-fuzz/fuzz/fuzz_hook_input         -max_total_time=300
./build-fuzz/fuzz/fuzz_ipc_decoder        -max_total_time=300
# archive ingestion: seed with the synthetic corpus (first byte selects .deb / .pkg.tar.*)
./build-fuzz/fuzz/fuzz_archive_ingestion  -max_total_time=600 seeds/
```

## Usage

```text
packguard scan <path>            [--format terminal|json|sarif] [--policy FILE]
                                 [--profile permissive|balanced|strict]
                                 [--non-interactive] [--output FILE]
packguard scan-pkgbuild <dir|PKGBUILD>  (same options)
packguard diff <old> <new>       (same options)
packguard scan-hook --apt|--pacman [--only-third-party] [--policy FILE] [--profile P]
packguard verify-policy <file>
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean: only INFO/LOW findings, or none |
| `10` | At least one MEDIUM finding |
| `20` | At least one HIGH finding |
| `30` | At least one CRITICAL finding |
| `1` | Operational error (bad CLI usage, I/O failure, invalid or insecure policy) |
| `2` | Security fail-closed abort (malformed archive, decompression bomb, worker crash, timeout, sandbox failure, IPC protocol violation, content this build cannot analyse) |

Only the most severe finding that is *not* suppressed by the allowlist sets the exit code. When `scan-hook` checks several targets, the worst result wins. Errors rank above findings, so one unanalysable package cannot hide behind another package's clean result.

### Profiles and verdicts

Hooks act on the verdict (`allow`, `warn`, `prompt`, `block`), not on the exit code. Two things set it: the most severe active finding, and a cumulative risk score. The score can only make the verdict stricter, never more lenient. `config/policy.toml` documents the full table. In non-interactive runs, including every package-manager hook, `prompt` becomes `block`.

### Hash-pinned allowlist

```toml
[[allowlist]]
rule_id      = "PG-SCRIPT-001"
sha256       = "<64 hex chars: SHA-256 of the exact artifact>"
package_name = "vendor-agent"          # optional, narrows the entry further
reason       = "Reviewed by secops (TICKET-1234)."
```

An entry suppresses a finding only if **both** `rule_id` and the full `sha256` match. Rebuilding or tampering with the artifact changes its hash, so the exception stops applying automatically. Suppressed findings are never deleted: every report lists them with their reason.

## Report formats

* **terminal**: colours are on only when stdout is a TTY, `NO_COLOR` is unset, and `TERM` is not `dumb`. All text that comes from packages goes through a sanitiser first, which neutralises ANSI/OSC escape sequences, C1 controls, Unicode bidi overrides and malformed UTF-8.
* **json**: versioned document (`schema_version: "1.0"`), specified by [`schema/report-1.0.schema.json`](schema/report-1.0.schema.json). Errors produce a document with `"status": "error"`.
* **sarif**: SARIF 2.1.0, for code-scanning dashboards. Suppressed findings carry SARIF `suppressions` entries.

## Repository layout

```text
include/packguard/core/          Result, Finding, exit codes, SHA-256, fd/file helpers
include/packguard/rules/         Policy model, TOML loader, allowlist, scorer
include/packguard/sandbox/       Privilege drop, IPC, rlimits, namespaces, Landlock, seccomp,
                                 worker manager, sandboxed analysis backend
include/packguard/ingestion/     Magic bytes, PackageManifest, libarchive readers, bomb guard
include/packguard/analyzers/     Container integrity analyzer
include/packguard/reporting/     Terminal / JSON / SARIF reporters, sanitiser
include/packguard/orchestrator/  Scan pipeline, hook input parsing
src/                             Implementations, CLI (src/cli), main
config/policy.toml               Documented default policy
schema/                          JSON report schema
tests/unit, tests/cli            Catch2 unit tests and exact-exit-code CLI tests
tests/integration                Real sandboxed workers, backend over the corpus, pipeline
tests/corpus                     Reproducible synthetic adversarial corpus (libarchive writer)
fuzz/, tests/fuzz/               libFuzzer harnesses
```

## License

PackGuard is free software, licensed under the GNU General Public License, version 3 or (at your option) any later version. See [`COPYING`](COPYING). Its dependencies are OpenSSL 3 (Apache-2.0), nlohmann/json (MIT), toml++ (MIT), CLI11 (BSD-3-Clause), libarchive (BSD-2-Clause), libseccomp (LGPL-2.1-or-later) and Catch2 (BSL-1.0, tests only), all GPL-3.0-compatible.
