<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# PackGuard

PackGuard (`packguard`) audits packages for security problems **before they are installed**. It targets Debian 12/13 (`.deb`) and Arch Linux (`.pkg.tar.*`, `PKGBUILD`), is written in ISO C++20, and is licensed under GPL-3.0-or-later.

It treats every package, maintainer script, PKGBUILD and ELF binary as hostile. When it is unsure, it fails closed: if an artifact could not be fully analysed, PackGuard never reports it as clean.

## Status: Phase 1 (foundation)

| Component | State |
|---|---|
| Build system (CMake ≥ 3.22, hardening, sanitizers, fuzzers) | ✅ |
| Core types: `Result<T, E>`, `Finding`, exit codes, streaming SHA-256 | ✅ |
| Policy loader (TOML), profiles, limits, hash-pinned allowlist | ✅ |
| Scoring and verdict engine | ✅ |
| Privilege-drop primitive (`setresuid`/`setresgid`/`NO_NEW_PRIVS`, verified) | ✅ |
| Terminal, JSON (schema 1.0) and SARIF 2.1.0 reporters | ✅ |
| CLI: `scan`, `scan-pkgbuild`, `diff`, `scan-hook`, `verify-policy` | ✅ |
| Sandboxed analysis workers (container, script, ELF, supply-chain analyzers) | Phase 2+ |

Until the sandboxed analysis backend lands, `scan`, `scan-pkgbuild`, `diff` and `scan-hook` still validate, classify and hash their targets and load the policy. They then stop with **exit code 2** (`internal_analyzer_unavailable`). By design, PackGuard never claims an artifact is clean without analysing it.

## Building

Every dependency is an ordinary distribution package; nothing is downloaded at build time.

```sh
# Debian 12/13
sudo apt install build-essential cmake ninja-build pkg-config \
    libssl-dev nlohmann-json3-dev libtomlplusplus-dev libcli11-dev catch2

# Arch Linux
sudo pacman -S --needed base-devel cmake ninja pkgconf \
    openssl nlohmann-json tomlplusplus cli11 catch2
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
```

## Usage

```text
packguard scan <path>            [--format terminal|json|sarif] [--policy FILE]
                                 [--profile permissive|balanced|strict]
                                 [--non-interactive] [--output FILE]
packguard scan-pkgbuild <dir>    (same options)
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
| `2` | Security fail-closed abort (malformed archive, decompression bomb, worker crash, timeout, sandbox failure, analysis unavailable) |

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
include/packguard/sandbox/       Privilege drop
include/packguard/reporting/     Terminal / JSON / SARIF reporters, sanitiser
include/packguard/orchestrator/  Scan pipeline, hook input parsing
src/                             Implementations, CLI (src/cli), main
config/policy.toml               Documented default policy
schema/                          JSON report schema
tests/unit, tests/cli            Catch2 unit tests and exact-exit-code CLI tests
fuzz/                            libFuzzer harnesses
```

## License

PackGuard is free software, licensed under the GNU General Public License, version 3 or (at your option) any later version. See [`COPYING`](COPYING). Its dependencies are OpenSSL 3 (Apache-2.0), nlohmann/json (MIT), toml++ (MIT), CLI11 (BSD-3-Clause) and Catch2 (BSL-1.0, tests only), all GPL-3.0-compatible.
