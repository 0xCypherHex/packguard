<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# PackGuard

PackGuard (`packguard`) audits packages for security problems **before they are installed**. It targets Debian 12/13 (`.deb`) and Arch Linux (`.pkg.tar.*`, `PKGBUILD`), is written in ISO C++20, and is licensed under GPL-3.0-or-later.

It treats every package, maintainer script, PKGBUILD and ELF binary as hostile. When it is unsure, it fails closed: if an artifact could not be fully analysed, PackGuard never reports it as clean.

## Status: v1.0.4

| Component | State |
|---|---|
| Build system (CMake ≥ 3.22, hardening, sanitizers, fuzzers) | ✅ Phase 1 |
| Core types: `Result<T, E>`, `Finding`, exit codes, streaming SHA-256 | ✅ Phase 1 |
| Policy loader (TOML), profiles, limits, hash-pinned allowlist | ✅ Phase 1 |
| Scoring and verdict engine; terminal, JSON (schema 1.0) and SARIF 2.1.0 reporters | ✅ Phase 1 |
| CLI: `scan`, `scan-pkgbuild`, `diff`, `scan-hook`, `verify-policy` (`verify-rules` Phase 3, `verify-allowlist` Phase 5A) | ✅ Phase 1 |
| Privilege-separated worker sandbox: fork supervisor, wall-clock timeout, binary IPC | ✅ Phase 2 |
| Kernel isolation: privilege drop, user/net/IPC/UTS namespaces, Landlock, seccomp-BPF, rlimits | ✅ Phase 2 |
| Magic-byte format detection and libarchive ingestion (`.deb`, `.pkg.tar.*`, PKGBUILD) | ✅ Phase 2 |
| Decompression-bomb guard, container integrity analyzer (zip-slip, shadowing, devices, polyglots, disguised files) | ✅ Phase 2 |
| tree-sitter Bash AST analyzer for maintainer scripts, `.INSTALL`, top-level `*.install` and PKGBUILD (static deobfuscation, Trojan Source, obfuscation, network, persistence, sabotage) | ✅ Phase 3 |
| Declarative TOML script rule packs (`rules/default/ast_rules.toml`, `/etc/packguard/rules.d`, `--rules-dir`) | ✅ Phase 3 |
| ELF hardening analyzer (libelf over bounded in-memory images; exec stack, W+X, RPATH/RUNPATH, PIE/RELRO, packers, malformation) | ✅ Phase 4A |
| Filesystem and capability analyzer (setuid/setgid, world-writable, ownership, sensitive paths, `security.capability` xattrs decoded in Worker A) | ✅ Phase 4A |
| Supply-chain analyzer (PKGBUILD `source=()` integrity, `Replaces`/`Provides`/`Conflicts` over core packages) | ✅ Phase 4A |
| Perl maintainer script analyzer (bounded non-executing lexer; dynamic code, commands, network, decode-to-exec; commands and file operations judged by the shell analyzer's rule pack) | ✅ Phase 4B |
| `packguard diff <old> <new>`: two complete sandboxed analyses, finding delta (added/escalated/unchanged/resolved), attack-surface delta, ELF hardening regressions, package relations and version order; terminal, JSON and SARIF (`baselineState`) diff reports | ✅ Phase 4C |
| Production hooks: verdict-driven `scan-hook --apt` (Pre-Install-Pkgs v1/v2/v3, upgrades compared with the trusted cached installed `.deb`) and `--pacman` (names resolved from `pacman -U`, the package cache and the local database), `/dev/tty` confirmation, `packaging/hooks/` templates | ✅ Phase 5A |
| Administrator allowlist file (`/etc/packguard/allowlist.toml`, `--allowlist`, `verify-allowlist`); bounded, sanitised worker stderr in error messages | ✅ Phase 5A |
| `GNUInstallDirs` install rules (configured hook templates, prefix-derived default paths), Debian, Arch Linux and RPM packaging with a hook lifecycle that never outlives the binary, manual pages `packguard(1)`, `packguard-policy(5)`, `packguard-rules(5)`, bash/zsh/fish completions | ✅ Phase 5B |
| v1.0.0 freeze: report schema 1.0, 74 rule identifiers, error and exit codes, policy/allowlist/rule-pack format version 1 | ✅ Phase 5B |
| v1.0.1 calibration against a 239-package field sweep: analyzer fixes C1–C6, default-pack matchers R1–R3, per-rule score decay S1, 41-test calibration suite, site examples (see [`CHANGELOG.md`](CHANGELOG.md)) | ✅ 1.0.1 |
| v1.0.2 security fix: the APT hook runs before every other `DPkg::Pre-Install-Pkgs` command (`00packguard`; `dpkg-preconfigure` used to execute debconf `config` scripts before the audit), migration in the maintainer scripts, and a fail-closed order check in `scan-hook --apt` | ✅ 1.0.2 |
| v1.0.3 shell analyzer fixes from real Debian 13 security updates: a glob in a `[ ... ]` test word no longer fails closed (unattended-upgrades), an `eval` in a loop over literal words is analysed per value (kernel image `postrm`), calibration suite of 46 tests | ✅ 1.0.3 |
| v1.0.4 security release: **reads the files that the system runs after the installation** (systemd units, D-Bus, udev, cron, init, login, boot and kernel hooks) and the package's scripts they call, follows downloads to where they are executed, reads shell syntax that used to fail closed, and closes ways to hide commands in install scripts, such as a command kept in a variable or a script that the script writes and runs; calibration suite of 116 tests | ✅ 1.0.4 |

Every scan runs end to end: two sandboxed workers ingest and analyse the artifact, including the content of every install-time shell script, every file that the system runs by itself after the installation, every ELF binary, file modes, owners and capabilities, and package metadata, and the result is a full verdict (exit 0/10/20/30). `packguard diff` runs that complete analysis for both package versions and judges what the new version introduces (see "Package diff" below).

**Coverage gate.** PackGuard never reports an artifact as clean without analysing it. Install-time content that this build cannot verify still goes through the complete sandboxed analysis and then fails closed with **exit code 2** (`internal_analyzer_unavailable`); the error lists exactly what was not analysed and summarises the findings. Today that is: script members that are not regular files (a symlinked `.INSTALL`), scripts for interpreters other than a Bourne shell or perl (`#!/usr/bin/python3`, zsh, an ELF), scripts that PackGuard cannot parse the way bash would (see "Parser differentials" below) or that exceed the analysis limits, Perl maintainer scripts the Perl analyzer cannot verify statically (see "Perl maintainer scripts" below: obfuscated, eval-packed, source-filtered or ambiguous code). A `diff` fails closed (exit 2) when either of its two packages has such content or any container, sandbox or protocol failure.

## Installation

### Distribution packages

The packaging lives in `packaging/`; each package is built from this source tree and installs the same layout.

| Distribution | Build | Install |
|---|---|---|
| Debian 12/13 (and Ubuntu) | `cp -r packaging/debian debian && dpkg-buildpackage -b --no-sign` | `sudo apt install ../packguard_1.0.4-1_amd64.deb` |
| Arch Linux | `cd packaging/arch && makepkg -s` | `sudo pacman -U packguard-1.0.4-1-x86_64.pkg.tar.zst` |
| Fedora, openSUSE Tumbleweed | `cp packguard-v1.0.4.tar.gz ~/rpmbuild/SOURCES/ && rpmbuild -ba packaging/rpm/packguard.spec` | `sudo dnf install packguard-1.0.4-1.*.rpm` (or `zypper install`) |

Every package:

* creates the `_packguard` system account the sandboxed workers run as (`sysusers.d`; the Debian package falls back to `adduser`, the RPM also creates it in `%pre`);
* installs `/etc/packguard/policy.toml` and `/etc/packguard/allowlist.toml` as `root:_packguard` mode 0640 and `/etc/packguard/rules.d/` as `root:_packguard` mode 0750 (Debian: `dpkg-statoverride`; Arch: `tmpfiles.d`, applied once the account exists; RPM: `%attr`). These are configuration files: local changes survive upgrades;
* enables the package-manager hook: on Debian the APT hook, on Arch the pacman hook (see "Package-manager hooks"). RPM-based systems use neither APT nor pacman; there PackGuard audits packages on demand (`scan`, `scan-pkgbuild`, `diff`), for example on a mirror or in CI;
* builds with the distribution's flags (`-O2`, `-fstack-protector-strong`, `-fstack-clash-protection`, `-fcf-protection`, full RELRO; Debian adds `reproducible=+all`) plus PackGuard's own hardening (`-D_FORTIFY_SOURCE=3`, `-D_GLIBCXX_ASSERTIONS`, PIE, `noexecstack`), with the vendored tree-sitter Bash grammar the parser-differential checks are calibrated against, and with `-Werror` off as distributions require. The complete test suite runs during the package build (`DEB_BUILD_OPTIONS=nocheck`, `makepkg --nocheck`, `rpmbuild --without check` skip it).

Build each package on the release it is for. The binary package's library dependencies are computed on the build host (`${shlibs:Depends}`, makepkg's `depends`), and library package names differ between releases: for example, a `.deb` built on Ubuntu 24.04 depends on Ubuntu's `libtree-sitter0` and cannot be installed on Debian 13. The test suite that runs during the build never reads the build host's `/etc/packguard` (since 1.0.1), so building on a host where PackGuard is already installed works the same as root and as an unprivileged user.

With the packaged modes an unprivileged user cannot read the system configuration: `packguard scan` exits 1 with a hint, and such a user passes `--policy FILE` (and `--rules-dir DIR`). Modes 0644/0755 are equally accepted by PackGuard; change them the distribution's way (`dpkg-statoverride --update --add root root 0644 /etc/packguard/policy.toml`, or a `/etc/tmpfiles.d/packguard.conf` overriding the packaged one).

### From source

```sh
cmake -S . -B build -G Ninja -DCMAKE_INSTALL_PREFIX=/usr
cmake --build build
ctest --test-dir build --output-on-failure
sudo cmake --install build
sudo systemd-sysusers packaging/arch/sysusers.d/packguard.conf   # or: sudo adduser --system --group --no-create-home _packguard
```

A source install enables no hook. To enable the APT hook, link it (`sudo ln -s /usr/share/packguard/hooks/00packguard /etc/apt/apt.conf.d/00packguard`; the name must sort before every other `apt.conf.d` entry that registers a `DPkg::Pre-Install-Pkgs` command, see "Lifecycle") and **remove that link before you remove the binary**; for pacman configure with `-DPACKGUARD_INSTALL_PACMAN_HOOK=ON`.

Everything the binary reads by default follows the configured prefix, and `packguard --help` prints the result:

| Installed file (`-DCMAKE_INSTALL_PREFIX=/usr`) | Purpose |
|---|---|
| `/usr/bin/packguard` | the program |
| `/etc/packguard/policy.toml` | policy (`--policy`; built-in defaults when absent) |
| `/etc/packguard/allowlist.toml` | hash-pinned exceptions (`--allowlist`) |
| `/etc/packguard/rules.d/` | administrator script rule packs (`--rules-dir`) |
| `/usr/share/packguard/rules/default/ast_rules.toml` | reference copy of the default rule pack (compiled in) |
| `/usr/share/packguard/schema/report-1.0.schema.json` | JSON report schema |
| `/usr/share/packguard/hooks/00packguard`, `99-packguard.hook` | APT and pacman hooks, configured with the installed binary path |
| `/usr/share/libalpm/hooks/99-packguard.hook` | pacman hook (`-DPACKGUARD_INSTALL_PACMAN_HOOK=ON`, Arch package) |
| `/usr/share/man/man1/packguard.1`, `man5/packguard-policy.5`, `man5/packguard-rules.5` | manual pages |
| `/usr/share/bash-completion/completions/packguard`, `zsh/site-functions/_packguard`, `fish/vendor_completions.d/packguard.fish` | shell completions |
| `/usr/share/doc/packguard/` | `README.md`, `SECURITY.md`, `CHANGELOG.md`, `COPYING`, the guides in `docs/` and the site examples in `examples/` (`-DPACKGUARD_INSTALL_DOCS=ON`; the Debian and RPM packages install the same files through their documentation lists) |

With the CMake default prefix `/usr/local` the configuration lives in `/usr/local/etc/packguard/` (GNUInstallDirs maps only the prefix `/usr` to `/etc`). The package caches (`/var/cache/apt/archives`, `/var/cache/pacman/pkg`) and the pacman database (`/var/lib/pacman`) belong to the package managers and never follow PackGuard's prefix. The prefix is compiled into the binary and written into the hooks and manual pages, so `cmake --install --prefix <other>` is refused: reconfigure instead. CMake installs the configuration as `root:root` 0644/0755 (it cannot know the `_packguard` group); CTest `install.destdir_layout` checks the whole installed manifest.

## Sandbox architecture

```text
packguard (supervisor; may run as root; never parses artifact content)
 │  loads and validates the TOML script rule packs (built-in + rules.d / --rules-dir)
 │  hashes the artifact, opens it, creates a private workspace (0700)
 │
 ├─ Worker A: ingestion                 fd 4: artifact (read-only)   fd 5: workspace (read-write)
 │    magic bytes → libarchive (ar/tar, in-process decompressors only)
 │    → real-time bomb guard → flat payload blobs + SHA-256 → PackageManifest
 │    (modes, owners, decoded security.capability xattrs)
 │
 ├─ supervisor validates the manifest (bounds, invariants, digest binding)
 │
 └─ Worker B: static analysis           fd 4: workspace (read-only)
      ← RulePack frame (validated rules; re-validated by the worker)
      container integrity analyzer
      AST script analyzer over manifest.script_entries (blobs re-hashed first)
      ELF hardening analyzer over manifest.elf_candidates (blobs re-hashed first)
      filesystem / capability / supply-chain analyzer over the manifest, with the
      files the system runs by itself (blobs re-hashed first)
      → WorkerFindings batches (≤ 4 MiB each) + per-script coverage records + per-ELF summaries
      → supervisor re-validates (caps, digest binding, coverage, ELF summaries) → coverage gate → scorer

packguard diff <old> <new>: the complete Worker A + Worker B run above for <old>, then for <new>
      (separate workspaces and workers) → both coverage gates → supervisor-side diff engine over the
      two validated results (never over artifact bytes) → diff assessment → reporters
```

Each worker is a `fork()` of the single-threaded supervisor. Before it reads any untrusted byte, it:

1. resets signals, joins its own process group and sets `PR_SET_PDEATHSIG=SIGKILL`; keeps only stdin/stdout (`/dev/null`), stderr (a non-blocking pipe the supervisor drains; at most 1 KiB of head and tail, reduced to printable ASCII, is attached to the error of a failed worker), the IPC socket and its descriptors;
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

## Script analysis

Worker B analyses every entry of `manifest.script_entries`: Debian `preinst`, `postinst`, `prerm`, `postrm` and `config`; Arch `.INSTALL`; the `PKGBUILD` and top-level `*.install` files of a build directory. Scripts are parsed with [tree-sitter-bash](https://github.com/tree-sitter/tree-sitter-bash) under hard limits (4 MiB, 2 000 000 nodes, depth 256, 10 s, NUL bytes rejected). Every traversal is iterative, so adversarial nesting cannot overflow the stack. Detection runs on a normalised script model, not on text:

* **Static deobfuscation.** Quote splitting (`b""a""s""h`, `'c''u''r''l'`), ANSI-C strings (`$'\x63\x75\x72\x6c'`), backslash-escaped names (`\c\u\r\l`), variables and concatenation (`a=cu; b=rl; $a$b`, `+=`, `local`, subshell scoping), `${x:offset:length}`, `${x/a/b}`, `${x#…}`, `${x,,}`, defaults for names the script never assigns (`${Z:-curl}`), brace expansion, and static evaluation of `echo`, `printf`, `base64`/`base32`/`openssl base64` decoding, `xxd -r -p`, `rev` and `tr` inside `$(…)`.
* **Wrappers and nested code.** `sudo`, `env -S`, `nohup`, `timeout`, `nice`, `busybox`, `xargs`, `exec`, `command`, `setsid`, `chroot` and similar wrappers are unwrapped. Static code given to `eval`, `sh -c`, `su -c`, `trap`, `at`, `find -exec sh -c`, `flock -c`, `setpriv`, `systemd-run`, `start-stop-daemon`, `tar --to-command` (1.0.4), a here-document or a static or decoded pipeline into a shell is parsed and analysed as nested code (depth 3, 64 scripts, 1 MiB). `su user`, `chroot dir` and `sudo -s` without a command count as shells (1.0.4). Code with values that are not known (`sh -c "curl $URL | sh"`) stays reported as computed code, and what is written in it is analysed too (1.0.4). An `eval` inside a `for` loop over literal words is analysed once per value (at most 64 combinations) when nothing in the script can change the loop variable first: no assignment, `read`, `printf -v`, function call, `trap`, nameref or `IFS` change (1.0.3). Nested code that cannot be analysed is itself reported.
* **Every value a variable can have (1.0.4).** The model follows the text, so after `c=curl; if …; then c=true; fi` the variable is `true`. When an assignment is in a branch, a loop or a function, or a command such as `read` or `printf -v` writes the variable, the script is analysed again with the other values (at most 7), and what is worse with one of them is reported. Aliases are expanded next to the command as written, and the output of `echo`, `cat` and the like is not predicted when the script defines a function with that name.
* **Commands whose words are somewhere else (1.0.4).** `get='curl -s URL'; $get | sh` is analysed like the same words in one place, and so is a command in the arguments of a function (`run() { "$@"; }`), of the script (`set --`) or of `sh -c`, in an array, in the words of a loop, in a here-document that is read line by line, in the input of `xargs`, behind `find -exec`, `systemd-run`, `start-stop-daemon` and the like, or behind a variable that may be empty (`$sudo curl …`); also when only a part of a value is known, and when the program has another name (`ln -s /usr/bin/curl x`, `/usr/bin/cur?`). The evidence says where it comes from: `[inside function run]`. `echo` and `printf` are read as dash prints them as well as Bash. Paths, modes and account names that a function gets as arguments are not looked at.
* **Files that the script writes and runs (1.0.4).** `cat > "$f" <<'EOF' … EOF; sh "$f"` is code like the argument of `sh -c`: the text is analysed with every rule where the script runs it, however it gets into the file (`echo`, `printf`, `tee`, several appends, a function, a copy) and whatever runs it (`sh`, `.`, the file itself, `run-parts`, `BASH_ENV`). Text that a program such as `sed` changes first, and text that the script takes from its own comments (`sed -n 's/^#x //p' "$0" | sh`), is reported as computed code.
* **Text for other programs (1.0.4).** Many programs run a command they are given: `make`, `vim -c`, `gdb`, `sed '1e …'`, `ssh`, a crontab, the shell's own arithmetic. PackGuard does not model them, so text that says `curl … | sh` or the like is reported wherever the script uses it, unless the script only prints it.
* **Data flow (1.0.4).** What a script downloads or decodes is followed through pipes (also inside other pipes), substitutions, variables, here-documents, files, archives, file descriptors, functions and nested code to the command that executes it: `x=$(curl …); eval "$x"`, `curl -o "$t" …; chmod +x "$t"; "$t"`, `mkfifo f; cat f | sh | nc … > f`. Data that is only an argument is not reported as executed.
* **Contexts.** PKGBUILD commands are attributed to top level, `prepare()`, `build()`, `check()`, `package()`, `pkgver()` or other functions; `.install` commands to the `pre_/post_install/upgrade/remove` hooks. Writes under `$pkgdir`/`$srcdir` are staging, not host changes; `$DPKG_ROOT` is the host root.

### Built-in detectors

| Rule | Severity | Detects |
|---|---|---|
| `AST-UNI-001` | critical | Bidi controls (U+202A–U+202E, U+2066–U+2069) and zero-width characters (U+200B–U+200D, U+FEFF after offset 0), with exact 1-based line and column (code points). Runs on every script, even one that cannot be parsed. |
| `AST-OBF-001` | high/critical | Decode-to-exec: `base64 -d \| sh`, `xxd -r \| bash`, `rev \| sh`, `openssl enc -d \| sh`, `gzip -dc \| sh`, decoded `eval`, decoded files that are executed |
| `AST-OBF-002` | high | Dynamic evaluation: `eval` of computed text, `source <(…)`, `sh -c "$x"`, a shell executing computed standard input, static code that cannot be analysed, text of the script itself that it executes (1.0.4) |
| `AST-OBF-003` | low/medium/high | Inline interpreter code (`python3 -c`, `perl -e`, `ruby -e`, `node -e`, `php -r`, interpreters fed by here-documents, a program that the script writes to a file and runs (1.0.4; only when high), `awk` with `system()`/`getline`/`/inet/`); high when the code is computed or uses process, socket or eval primitives |
| `AST-OBF-004` | medium | String literals ≥ 48 bytes from an encoding alphabet with Shannon entropy > 4.8 bits/char; hex and PKGBUILD checksum/key arrays (`sha256sums`, `b2sums`, `validpgpkeys`, …) are excluded. At most one finding per literal (1.0.1): base64/base32 blocks wrapped at 60, 64 or 76 columns are joined first and reported as `N lines, M encoded chars, H bits/char[, gzip\|xz\|zstd\|bzip2 header]` |
| `AST-NET-001` | high, critical | `curl`, `wget`, `fetch`, `git clone`, `nc`/`ncat`/`socat`, `scp`/`sftp`/`aria2c` and similar fetchers, `rsync` to remote hosts, text browsers given a URL, `/dev/tcp`/`/dev/udp`, `dig`/`nslookup`/`host`/`drill` with computed names. Critical when the data reaches a shell or interpreter in any of the ways listed under "Data flow", or a socket gets a shell. High for text with such a command that another program may run (1.0.4). In PKGBUILDs, network access anywhere outside `source=()` is reported. |
| `AST-PERSIST-007` | low…high | systemd: units and generators written or linked by the script, `systemctl link`/`set-default`, enabling units the package does not ship. `deb-systemd-helper`, `daemon-reload` and enabling units shipped in the payload stay silent. |

### Declarative rules

The supervisor loads the default pack (`rules/default/ast_rules.toml`, compiled into the binary and installed to `share/packguard/rules/default/` for reference), then every `*.toml` file in `/etc/packguard/rules.d/` in byte order, or in the `--rules-dir DIR` given instead. It validates them strictly (unknown keys, wrong types, out-of-range weights, malformed or unbounded regexes, duplicate or built-in identifiers: exit 1) and sends the validated pack to Worker B over IPC; Worker B validates it again. Rule files obey the same ownership rules as the policy when PackGuard runs as root, and symlinked rule files are refused.

The default pack has 40 rules: `AST-PERSIST-*` (ld.so preload and search path, cron, udev, PAM, package-manager hooks and keys, SSH keys, shell startup files, boot/login hooks, kernel modules, `LD_PRELOAD`), `AST-SEC-*` (sudoers, account databases, UID 0, privileged groups, passwords, sshd, firewalls, AppArmor/SELinux, security services, setuid/capabilities, log and history tampering, audit, sysctl, `/etc/hosts`, resolver), `AST-NET-002/003` and `AST-PKG-001` (PKGBUILD writes to the host). `packguard verify-rules` lists the effective pack.

```toml
schema_version = 1

[[rule]]
id = "ORG-NET-001"                    # [A-Z][A-Z0-9._-]*, at most 64 bytes, unique; the
                                      # built-in detector ids above are reserved
title = "Talks to the old artifact server"
severity = "high"                     # info | low | medium | high | critical
confidence = "medium"                 # low | medium | high
score_weight = 2.0                    # [0, 10]
scope = ["debian_maintainer", "arch_install"]   # or arch_pkgbuild, any_script (default)
context = ["top_level", "install_hook"]  # default: every context. Also pkgbuild_prepare,
                                      # pkgbuild_build, pkgbuild_check, pkgbuild_package,
                                      # pkgbuild_pkgver, other_function, function (= any function)
rationale = "Why this matters."
remediation = "What to do."
[rule.match]
on = "command"                        # command | file_operation | string
commands = ["curl", "wget"]           # after deobfuscation and unwrapping
args_regex = '(^|//)artifacts\.example\.org(/|$)'
```

`file_operation` rules match normalised targets of redirects, `tee`, `cp`/`mv`/`install`, `ln`, `sed -i`, `dd of=`, `truncate`, `rm`, `chmod`/`chown`/`setcap`, `mkdir`, downloads and `crontab` (`operations`, `path_exact`, `path_prefix`, `path_regex`, `content_regex`, `include_staged`). `string` rules match string literals (`contains`, `regex`). Patterns use PCRE2 in byte mode, interpreted (no JIT), with match, depth and heap limits; a pattern that exhausts its budget fails the scan closed instead of silently not matching.

### Perl maintainer scripts

Debian maintainer scripts whose `#!` line names perl (debconf `config` scripts, the `installdeb-wordlist`/`installdeb-ispell` scripts of every dictionary package, postfix and console-data `config`, ...) are analysed by a dedicated analyzer in Worker B (`include/packguard/analyzers/perl_analyzer.hpp`). Nothing is executed. Perl cannot be parsed completely without running it, so the analyzer certifies a script only when its token stream is unambiguous and every construct that could hide code is resolved; everything else is a coverage gap (exit 2).

* **Lexer** (`perl_lexer.hpp`). Bounded and iterative: quote-like operators with any delimiter, here-documents (`<<"X"`, `<<'X'`, `<<~X`, `` <<`X` ``, several per line), POD, `__END__`/`__DATA__`, regular expressions versus division, prototypes, `${name}` normalisation. Interpolating bodies are split into text and expressions; subscripts, `${ }` and `@{[ ]}` blocks and `s///e` replacements are lexed as code of their own, and constant strings given to `eval` or `s///ee` are analysed as nested code (depth 3). Refused (exit 2): unterminated or unbalanced constructs, non-ASCII bytes or control characters in code, `?PATTERN?`, `format`, alphanumeric or ambiguous delimiters, regex code blocks `(?{ })`, POD inside a statement.
* **Facts.** Modules (`use`, `no`, `require`, `use parent`/`base`, `-M` on the `#!` line), strict refs, `use constant`, `sprintf`/`File::Spec->catfile` path assembly, and scalars with a statically known value: a single `my $x = EXPR` whose other uses are all pure reads (no aliasing through user-sub arguments, `foreach`, `map`/`grep`, references, `s///`, `chomp` and other modifying builtins; `open`, `read` and friends only store into their handle/buffer argument). String eval of computed text disables variable folding.
* **Commands and file operations** (`system`, `exec`, backticks, `qx`, `readpipe`, piped `open`, IPC::Open2/3, IPC::System::Simple, IPC::Cmd, IPC::Run, IO::Pipe; `open` for writing, `sysopen`, `unlink`, `rename`, `link`, `symlink`, `chmod`, `chown`, `mkdir`, `rmdir`, `truncate`, File::Copy, File::Path, File::Slurp/Slurper, Path::Tiny, IO::File) are rendered as equivalent shell commands (known text verbatim, computed parts as `${perl_NAME}`, `$ENV{X}` as `${X}`, data printed to a handle as `printf` input, data printed to a piped interpreter as its standard input) and judged by the Phase 3 shell analyzer with the same rule pack, administrator packs included. So `open(my $fh, '>>', '/etc/ld.so.preload')` is `AST-PERSIST-001`, a sudoers drop-in `AST-SEC-001`, `"$ENV{HOME}/.ssh/authorized_keys"` `AST-PERSIST-009`, `system("curl … | sh")` `AST-NET-001`, at the line of the Perl statement.

| Rule | Severity | Detects |
|---|---|---|
| `PERL-EXEC-001` | high (critical with network access) | string `eval` of computed text, `s///ee`, `do`/`require` of a computed, relative or writable file, `use lib`/`-I`/`@INC` entries that are computed, relative or writable, `use if` with a computed module, `dl_load_file` |
| `PERL-EXEC-002` | high (critical with network access); low/medium for `open` with a computed name/mode | a command whose program is computed at run time, an interpreter fed through a pipe with data the analyzer cannot see, `syscall`, references to `system`/`exec`/`readpipe` and to IPC command runners (`\&IPC::Cmd::run`, `->can('run')`) |
| `PERL-NET-001` | high, critical when the script also runs computed code or commands | `IO::Socket*` (not `::UNIX`), `Socket`, `LWP*`, `HTTP::Tiny`, `Net::HTTP`, `Net::FTP`, `Net::DNS`, `WWW::Mechanize`, `Mojo::UserAgent`, ... and the socket builtins |
| `PERL-OBF-001` | critical, and a coverage gap | decoded or packed data (`pack`/`unpack`, MIME::Base64, `uncompress`, `chr`/`reverse` assembly, `tr///` rotations, through variables) given to `eval`, to a command or to a piped interpreter |

`AST-UNI-001` (Trojan Source, whole file, also for scripts that are not certified) and `AST-OBF-004` (high-entropy literals) run on Perl scripts unchanged. Further gaps: an interpreter other than `/usr/bin/perl`, `/bin/perl`, `/usr/bin/perl5.X` or perl through `/usr/bin/env`; `#!` switches `-x`, `-d`, `-e` or unknown ones; source filters and syntax extensions (`Filter::*`, `Switch`, `Acme::*`, `Inline`, `Devel::Declare`, `Keyword::*`, `use encoding`, `use subs`, `use re 'eval'`); `CORE::GLOBAL::`; symbolic code references (`&{"name"}`, `$f->()`, `*{"..."}`) without `use strict` (refs) or `use v5.12`+; and every limit (1 000 000 tokens, depth 256, 4096 code regions, 16 MiB of lexed code, 20 000 commands and file operations, 2 MiB of rendered shell).

A sweep over 51 Perl maintainer scripts from the Ubuntu 24.04 archive (dictionaries-common, postfix, console-data, miscfiles and 47 `w*`/`i*` dictionary packages) certified all of them with no finding.

### Output bounds and digest binding

Each script (shell or Perl) yields at most 64 findings per rule (a final note counts the omitted ones), each artifact at most 4096 script findings, and the supervisor enforces 256 findings per rule and 8192 in total. Findings travel in `WorkerFindings` frames of at most 4 MiB, so a noisy script never trips the 16 MiB frame limit. Every script finding carries the SHA-256 of its **script member** (`entry.sha256`), not of the package file: a hash-pinned allowlist entry survives a rebuild that leaves the script untouched and stops applying after any one-byte change to it.

### Parser differentials

tree-sitter-bash does not parse every construct the way bash does. PackGuard verifies each tree before trusting it: missing or error nodes, line continuations, here-document delimiters and bodies, brace groups, variable names, the ends of strings and backquotes, reserved words, redirections and command boundaries are checked against the source. Edits that bash treats identically (a space or `;` where bash ends a command, `""` for a line continuation inside a word, `_` for the brackets of a glob in a `[ ... ]` test) are applied to a private copy and mapped back, so reported locations always refer to the original bytes.

Since 1.0.4 a script is read in up to three ways: as written with those repairs; with a longer list of edits for valid syntax the grammar rejects (`[ \( … \) -o … ]`, `case` without blanks, `( … ) then`, `for x do`, nested backquotes, …); and with the text of backquotes set aside and read separately. Every reading has to pass the same checks, and a tree with an error node is never accepted. Commands that the grammar silently took for text, such as `if ! { cmd; }`, `$(cmd)` at the start of an indented here-document line or `${x#$(cmd)}`, are seen or refused. Anything the verifier cannot reconcile makes the script unanalysable, which trips the coverage gate (exit 2). The unit tests compare the result with thousands of randomly generated scripts whose commands are known.

## ELF analysis

Worker B analyses every entry of `manifest.elf_candidates` after re-checking the blob's size and SHA-256. libelf (elfutils) parses each object with `elf_memory()` over a bounded buffer owned by an RAII handle: no file descriptors and no `mmap`. The analyzer's own bounded parser validates the ELF header, the program header table and the section header table geometry first, and libelf must agree with it on every field the rules use; any disagreement is reported as malformation (a parser differential), the same defence the script analyzer applies to tree-sitter. Objects larger than a quarter of the worker's `RLIMIT_AS` (at most 512 MiB) are analysed from a *condensed image*: the ELF header, program headers and the `PT_DYNAMIC`/`PT_NOTE` segments copied into a small buffer, so the program-header checks are identical and memory stays bounded.

| Rule | Severity | Detects |
|---|---|---|
| `ELF-HARD-001` | medium (high if privileged) | executable stack (`PT_GNU_STACK` with `PF_X`, or no `PT_GNU_STACK` in a dynamic object, which glibc treats as executable), writable+executable `PT_LOAD` segments |
| `ELF-HARD-002` | high (critical if privileged) | `DT_RPATH`/`DT_RUNPATH` entries that are empty (the working directory), relative, in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock`, `/run/user`, `/home`, or `$ORIGIN/..` paths resolving there; a `PT_INTERP` loader in such a place |
| `ELF-HARD-003` | low (medium if privileged) | no PIE (`ET_EXEC` userland executable), no `PT_GNU_RELRO` in a dynamic object, and, for privileged executables only, no `BIND_NOW` |
| `ELF-PACK-001` | high | UPX markers (`UPX!` l_info after the program headers, the trailing PackHeader, `UPX0`/`UPX1` sections), a writable+executable segment with Shannon entropy > 7.4 bits/byte, or a high-entropy executable segment in a packer layout (`ET_DYN` without `PT_DYNAMIC`, or a decompression arena) |
| `ELF-MALFORM-001` | high | truncated files, tables or segments beyond the end of the file, inconsistent headers (`e_phentsize`, `p_filesz > p_memsz`, unterminated `PT_INTERP`), duplicated `PT_DYNAMIC`/`PT_INTERP`, dynamic strings outside every segment, libelf/analyzer disagreement, and for Linux userland objects layouts the kernel rejects (page-incongruent `PT_LOAD`, odd alignment, more than 64 KiB of program headers) |

*Privileged* means a setuid/setgid bit or a file capability on the member. The rules are calibrated so that distribution content stays quiet: hardening rules and the Linux loader's layout rules apply only to Linux userland objects (an interpreter, `DT_NEEDED`/`DT_SONAME`, a GNU ABI-tag or Go note; or `ELFOSABI_GNU` / GNU stack headers on the package's own architecture when the layout is one the kernel would load); kernel modules and object files, firmware and boot images (QEMU's OpenBIOS and SeaBIOS-hppa, OpenSBI, grub's `kernel.img`), separate debug info under `/usr/lib/debug` and objects for a foreign architecture are only checked for malformation; Go binaries are exempt from `ELF-HARD-003` (non-PIE static linking is the toolchain default); missing `BIND_NOW` (the Debian default) is only reported for privileged executables; unprivileged `ELF-HARD-003` findings carry `score_weight` 0.2, so they are listed but never move the verdict by count. A sweep over 4063 ELF objects of an Ubuntu 24.04 system (Rust and Go programs included) produced no medium or higher finding except one true positive (an empty `DT_RUNPATH` entry in `clang-query`), and 57 low `ELF-HARD-003` notes for genuinely non-PIE programs (Python, GCC drivers, Valgrind tools); 50 real Ubuntu packages, firmware packages included, raised no ELF finding above low.

ELF findings are bound to the SHA-256 of the **binary member**, like script findings.

## Filesystem, capabilities and supply chain

| Rule | Severity | Detects |
|---|---|---|
| `FS-PERM-001` | high / critical | setuid/setgid regular files; critical when the ELF is weakly hardened, the file is group/world-writable, or it lives outside `bin`/`sbin`/`lib*`/`libexec`/`games`/`opt` trees (since 1.0.1 anywhere under `/usr/local` counts as outside) or under a hidden directory |
| `FS-PERM-002` | high | world-writable files; world-writable directories without the sticky bit |
| `FS-PERM-003` | medium / high | executables and `/etc` entries owned by a non-root user (high for UIDs ≥ 1000) or by a group that is not a static system group (high when group-writable) |
| `FS-PATH-001` | high / critical | files dropped into `/etc/ld.so.preload`, `/etc/sudoers*`, `/etc/apt/apt.conf.d/` (command hooks), `/etc/pacman.d/hooks/`, `/etc/cron*`, `/var/spool/cron`, `/etc/pam.d/`, `/root/.ssh/`, `/home/` |
| | critical / high / medium / info | since 1.0.4: what the files that the system runs by itself do (next section) |
| `FS-CAP-001` | high / critical | file capabilities from `security.capability` pax records; critical for root-equivalent ones (`cap_sys_admin`, `cap_setuid`, `cap_setgid`, `cap_dac_override`, `cap_sys_ptrace`, `cap_sys_module`, `cap_chown`, `cap_fowner`, `cap_dac_read_search`, `cap_setpcap`, `cap_sys_rawio`, `cap_setfcap`, `cap_bpf`) |
| `SUP-SRC-001` | medium / high | PKGBUILD `source=()` entries over plaintext http/ftp, from raw IP addresses or URL shorteners, or remote non-VCS files whose checksum is `SKIP` without a PGP signature (`.sig` + `validpgpkeys`) |
| `SUP-META-001` | high | a package outside the family of `libc6`, `glibc`, `sudo`, `openssh-server`, `systemd`, `apt`, `pacman`, `dpkg` or `bash` that declares `Replaces`, `Provides` or `Conflicts` on it without an upper version bound (Debian `control`, `.PKGINFO`, PKGBUILD arrays including split `package_*()` functions) |

The filesystem rules look at what is installed (a `.deb`'s `data.tar`, a `.pkg.tar.*` payload without its top-level metadata files), never at `.deb` control files or PKGBUILD build directories. Packages' own service files are expected: a cron job or APT hook whose name relates to the package, whose content runs a program the package ships, or that links into the package is not reported unless it downloads or pipes code into a shell; a PAM file is reported when it replaces a core stack (`common-*`, `system-auth`, `login`, `su`, `sudo`, `sshd`, …) from outside the owning packages or uses `pam_exec`, modules outside the system library directories or `auth sufficient pam_permit.so`; the owning families (`sudo*` for `/etc/sudoers`, cron implementations for `/etc/crontab`, the PAM and login packages for core PAM stacks) are exempt; static system groups (gid ≤ 100, e.g. `shadow` or `tty` on setgid helpers) are normal. Findings about regular files carry the member's SHA-256; findings about directories, links and package metadata carry the artifact's.

### Files that the system runs after the installation (1.0.4)

A package does not need an install script to run code as root. PackGuard reads these files and judges what they run:

| Kind | Where | What is read |
|---|---|---|
| systemd services, sockets and drop-ins, system and user | every unit directory below `/usr/lib`, `/etc`, `/usr/share`, `/usr/local` and `/run`, `/etc/skel` | `Exec*=`, with systemd's own quoting and escapes, `Environment=` and the `EnvironmentFile=` of the package |
| D-Bus services, desktop autostart | `/usr/share/dbus-1/`, `/etc/xdg/autostart/` | `Exec=` |
| udev, modprobe, sysctl, acpid, ifupdown | `udev/rules.d`, `modprobe.d`, `sysctl.d`, `/etc/acpi/events/`, `/etc/network/interfaces.d/` | `RUN`, `PROGRAM`, `IMPORT{program}`; `install` and `remove`; `kernel.core_pattern=\|program` and the like; `action=`; `up`, `down`, … |
| cron, anacron, logrotate | `/etc/cron*`, `/etc/logrotate.d/` | the commands and the scripts between `postrotate` and `endscript` |
| APT, dpkg and pacman hooks | `apt.conf.d`, `dpkg.cfg.d`, `libalpm/hooks` | the commands |
| Whole scripts | `/etc/init.d`, `cron.*`, `profile.d` and the other shell startup files, `update-motd.d`, NetworkManager, networkd-dispatcher, ifupdown, ppp and DHCP hooks, systemd generators, `system-sleep`, `system-shutdown`, kernel, initramfs, dracut, mkinitcpio and `grub.d` hooks, `Xsession.d`, `rc.local` | the script |

* **Calls are followed.** A command is followed to the script of the same package it runs, sources or names, at any depth, also through links, `PATH`, `run-parts` and globs. `ExecStartPre=curl -o /tmp/x …` and `ExecStart=/tmp/x` are judged together. An install script leads to the package's scripts it runs in the same way: a clean `postinst` that calls `/usr/lib/x/setup` does not hide what `setup` does.
* **Files that a script puts somewhere count too.** What a `postinst` writes (`cat > /etc/cron.d/x <<EOF`), and the files of the package that it copies, links or moves (`ln -s /usr/share/x/hook /etc/kernel/postinst.d/`, also through variables, loops, patterns and directories, `update-alternatives` and `systemctl enable FILE`), are read as if the package shipped them there: in one of these places, or when another script or a service runs them. So a `preinst` that writes a script and a `postinst` that runs it are judged together, and so are a job that stores a download and the service that runs it. The same holds for the package's scripts that an install script or a service runs.
* **What cannot be followed is reported.** Decoded data that is put where it runs is critical, an archive or a compressed file that is unpacked there is high. When an install script copies files there in a way that is not followed (`find … -exec cp`, `tar | tar`, Perl), the package's files that it names are read, and one that downloads and runs code is high.
* **Shell and Perl are analysed** with the analyzers for install scripts, but only results that mean the same in a daemon's helper scripts are reported:

| Severity | Reported for |
|---|---|
| critical | downloaded or decoded data is executed, made executable, or stored where it runs; a shell on a network connection |
| high | changes that install scripts are blocked for (sudo rules, accounts, UID 0, SSH keys, PAM, `ld.so.preload`, setuid programs, AppArmor or SELinux, …); a shell that executes the output of an unknown program; hidden Unicode; content refused because of its size, its nesting or a NUL byte |
| medium | shell syntax that cannot be analysed next to signs of a download; a login script that edits its own user's startup files |
| info | one note per package that lists files in other languages (Python, Ruby, csh, …): they are not analysed. A line such as `curl … \| sh` in them is still critical |

* **The finding names the file with the code**, and the evidence says what runs it: `[run by systemd unit /usr/lib/systemd/system/x.service via /usr/lib/x/start]`, `[run by cron job /etc/cron.d/x that control/postinst writes]`, `[run by systemd unit … as /usr/lib/x/run that control/postinst installs]`. An allowlist entry is pinned to that file, so it expires when the script changes.
* **Limits.** At most 2 048 files and 16 MiB per package, far above the largest package seen; more than that is itself a high finding. A payload file never causes exit code 2.
* **Measured** on the 2 905 Ubuntu 24.04 packages that ship such files or run their own scripts in an install script. Ten that 1.0.3 allowed are now refused, all for what they do by design: five open a remote shell or run what they download (`epoptes-client`, `obs-worker`, `open-infrastructure-system-config`, `openrocket`, `rear`), four change the security of the system (`dropbear-initramfs`, `oar-common`, `oar-server`, and `man-db` in its own `postinst`), and the `postinst` of `mailman3-web` runs code that it puts together with the administrator's password. Three get a warning (`budgie-desktop-environment`, `byobu`, `dbconfig-common`). About one in eight gets the info note.

What it cannot see is listed in [`SECURITY.md`](SECURITY.md) ("Residual risks").

### Output bounds

Every analyzer has a fixed share of the worker's finding budget, checked at compile time against the IPC cap of 8192: container 5 × 256, scripts 4096, ELF 1024 (200 per rule), filesystem and supply chain 1024 (140 per rule). When a rule overflows, a more severe newcomer replaces the least severe kept finding, so the findings that decide the exit code are never dropped, and the last kept finding counts the omitted ones. The supervisor re-checks the per-category totals and the digest binding of every category: script and ELF findings must name their member and carry its digest, filesystem findings must name an installed entry (or, for `FS-PATH-001`, the install script that writes the file), container findings must carry the artifact digest.

## Package diff

`packguard diff <old> <new>` compares a previously trusted package (`<old>`, the *baseline*) with the version about to be installed (`<new>`, the *candidate*). Both must be the same kind (`.deb` or `.pkg.tar.*`).

* **Two complete analyses.** Each package goes through Worker A and Worker B exactly like `packguard scan`, one after the other, each with its own workspace and workers. The coverage gate applies to both: content no analyzer verifies in *either* package (a Python maintainer script, unverifiable Perl, an unparsable script), or any container, sandbox or protocol failure of either run, fails the diff closed with exit 2, and the message names the package (`baseline (old) package: …` / `candidate (new) package: …`).
* **No untrusted parsing in the supervisor.** The diff engine (`include/packguard/diff/diff_engine.hpp`) runs in the supervisor and reads only the two validated results: the manifests (now carrying the package relations Worker A parsed), the findings, the per-script coverage records, and one validated ELF summary per ELF member (classification and hardening weakness bits, reported by Worker B). It never opens an archive, script or ELF file.
* **Finding delta.** Findings are matched by `(rule, member path, evidence)`, with what changes between builds removed from the evidence (source lines and columns, "N more occurrences omitted" notes, the package file name, which unit runs a script; ELF findings are matched by rule and member alone, because the ELF analyzer reports at most one finding per rule and binary). Payload text such as a download URL is never normalised. Each candidate finding is **added** (new), **escalated** (more severe than in the baseline) or **unchanged** (pre-existing, as severe or less); baseline findings without a counterpart are **resolved**.
* **Exit code and verdict.** Only unsuppressed *added* and *escalated* findings set the exit code (0/10/20/30), the verdict and the risk score. Unchanged findings are pre-existing risks the operator already accepted with the baseline; they stay in every report, marked, but do not count. The allowlist works as for scans: a pin on the new member's digest suppresses a finding of the new version.
* **Attack-surface delta.** Install-time scripts added, removed or modified (SHA-256, analyzer); setuid/setgid bits and file capabilities gained; world-writable entries added; persistence locations added or modified; ELF objects added, removed or rebuilt; ELF hardening regressions; package name, architecture, version order and relations (`Depends`, `Pre-Depends`, `Recommends`, `Suggests`, `Enhances`, `Breaks`, `Conflicts`, `Replaces`, `Provides`; Arch `depend`, `optdepend`, `conflict`, `provides`, `replaces`). Versions are ordered with dpkg's and libalpm's algorithms.

| Rule | Severity | Detects (in the candidate, compared with the baseline) |
|---|---|---|
| `DIFF-ELF-001` | high (critical if privileged) | a binary that lost NX (an executable stack or a writable+executable segment appeared), lost PIE, or whose library search path became dangerous |
| | medium (high if privileged) | lost RELRO, lost BIND_NOW (privileged executables), or no longer a Linux userland object the hardening rules can check |
| `DIFF-PERSIST-001` | medium | a new dynamic-linker, sudo, PAM configuration, SSH, polkit, package-manager hook, repository/key, shell-startup, login, udev, kernel-module, sysctl, binfmt or systemd-generator location; since 1.0.4 also boot-loader, kernel, initramfs, sleep and shutdown hooks |
| | low | a new systemd unit or preset, init script, cron job, tmpfiles rule, logrotate script, D-Bus service, desktop autostart, network or power event hook or PAM module; since 1.0.4 also other content in an existing file that the system runs |
| `DIFF-SCRIPT-001` | low | a new install-time script, or a script whose interpreter changed (shell ↔ perl) |
| `DIFF-META-001` | medium | the package name or architecture changed: not an upgrade of the same package |
| `DIFF-META-002` | medium (low for a repackaging) | a downgrade (rollback), or the same version with other content (low when only the archive bytes differ and every member is identical) |

*Privileged* means a setuid/setgid bit or file capabilities on the new member. Diff findings are bound to the candidate's member digest (or the candidate artifact for package-level and link findings) and quote the baseline digest in their evidence. They have their own budget (150 per rule, 768 in total; with the worker shares that is exactly the 8192 IPC cap), and every attack-surface list keeps at most 1024 items and counts the rest.

**Reports.** The terminal report shows both packages, the version change (`[upgrade]`, `[DOWNGRADE]`, …), the verdict and exit code for what the candidate introduces, the attack surface, and the findings grouped as introduced, pre-existing, resolved and suppressed. JSON diff reports (`completed_diff_report` in the schema) add a `delta` object to every finding (`kind`, baseline severity, digest and location) and a `diff` object (delta counts, metadata and relations, attack surface). SARIF results carry `baselineState` (`new`, `updated`, `unchanged`, `absent`); resolved findings point into a second `BASELINEROOT` and have `kind: "pass"`, and the run properties carry the same `diff` object.

**What a diff verdict means.** The exit code and verdict of `packguard diff` answer "what does the new version add to the version I already trust?", not "is the new version safe?": a risk present in both versions is *unchanged* and does not count, so a baseline that was never reviewed, or an attacker who controls both versions, can carry a finding through a diff (the report still lists it). Use `packguard scan` for an absolute verdict, and only a baseline you trust; the hooks only ever use the package manager's own cached copy of the installed version (see `SECURITY.md`).

## Building

Every dependency is an ordinary distribution package; nothing is downloaded at build time.

```sh
# Debian 12/13
sudo apt install build-essential cmake ninja-build pkg-config \
    libssl-dev nlohmann-json3-dev libtomlplusplus-dev libcli11-dev catch2 \
    libarchive-dev libseccomp-dev linux-libc-dev libtree-sitter-dev libpcre2-dev libelf-dev

# Arch Linux
sudo pacman -S --needed base-devel cmake ninja pkgconf \
    openssl nlohmann-json tomlplusplus cli11 catch2 \
    libarchive libseccomp linux-api-headers tree-sitter pcre2 libelf \
    tree-sitter-bash        # optional: otherwise the vendored grammar is built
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
| `PACKGUARD_DEFAULT_POLICY_PATH` | empty: `<SYSCONFDIR>/packguard/policy.toml` | Policy file read when `--policy` is not given |
| `PACKGUARD_DEFAULT_ALLOWLIST_PATH` | empty: `<SYSCONFDIR>/packguard/allowlist.toml` | Allowlist file read when `--allowlist` is not given |
| `PACKGUARD_DEFAULT_RULES_DIR` | empty: `<SYSCONFDIR>/packguard/rules.d` | Rule-pack directory read when `--rules-dir` is not given |
| `PACKGUARD_DEFAULT_APT_CACHE_DIR`, `PACKGUARD_DEFAULT_PACMAN_CACHE_DIR`, `PACKGUARD_DEFAULT_PACMAN_DBPATH` | `/var/cache/apt/archives`, `/var/cache/pacman/pkg`, `/var/lib/pacman` | `scan-hook` defaults (the package managers' directories) |
| `PACKGUARD_INSTALL_PACMAN_HOOK` | `OFF` | Also install `<DATADIR>/libalpm/hooks/99-packguard.hook` |
| `PACKGUARD_INSTALL_MANPAGES`, `PACKGUARD_INSTALL_COMPLETIONS`, `PACKGUARD_INSTALL_DOCS` | `ON` | Install the manual pages, the shell completions, `README.md`/`SECURITY.md`/`COPYING` |
| `PACKGUARD_BASH_COMPLETION_DIR`, `PACKGUARD_ZSH_COMPLETION_DIR`, `PACKGUARD_FISH_COMPLETION_DIR` | `share/bash-completion/completions`, `share/zsh/site-functions`, `share/fish/vendor_completions.d` | Completion directories (Debian's zsh uses `share/zsh/vendor-completions`) |
| `PACKGUARD_TREE_SITTER_BASH` | `AUTO` | `SYSTEM` (a system `libtree-sitter-bash`, required), `VENDORED` (build `third_party/tree-sitter-bash`, MIT, v0.23.3), or `AUTO` (system if found, else vendored) |

The CLI tests pass every configuration option explicitly (a built-in-defaults policy file, an empty allowlist and an empty rules directory, unless a test sets its own), so `ctest` never reads `<SYSCONFDIR>/packguard` of an installed PackGuard; `cli.hermetic_configuration` checks every registered command. The default paths are derived from `GNUInstallDirs` when left empty, must be absolute and plain (`[A-Za-z0-9._+/-]`, no `..`), and a warning is printed when an overridden one is not where `cmake --install` puts the file. Release builds default to `-O2` (the level `_FORTIFY_SOURCE=3` is designed for); flags passed explicitly with `-DCMAKE_CXX_FLAGS_RELEASE=…` are respected. tree-sitter runtimes from 0.20 (Debian 12) to 0.27 are supported; the vendored grammar (ABI 14) is compiled as a separate C target with third-party warnings silenced, so first-party code stays `-Werror`. CTest `cli.vendored_grammar_integrity` checks that the vendored sources are byte-identical to upstream.

When PackGuard runs as root it hands the analysis to the dedicated worker account, which the packages create. For a source build, create it before you run the test suite as root:

```sh
sudo adduser --system --group --no-create-home _packguard                # Debian
sudo systemd-sysusers packaging/arch/sysusers.d/packguard.conf            # systemd
```

The corpus tests use `tests/data/policy_sandbox.toml` (nobody fallback), so they also pass without the account. The Phase 1 CLI tests use the default policy, so they fail closed with `sandbox_user_not_found` if root lacks the account. Sanitizer builds cannot enforce `RLIMIT_AS`, and their seccomp filter allows the few calls the ASan/UBSan runtimes need. Use release builds in production.

Every first-party target compiles with `-std=c++20 -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wformat=2 -Wold-style-cast -Werror` (plus a few more warnings).

Distribution packages configure with `-DCMAKE_INSTALL_PREFIX=/usr` (see "Installation" and `packaging/`). The release checks in `tests/install/` need no extra dependency; when the tools are installed they also lint the manual pages (`mandoc`, `groff`), drive the completions in `bash` (with and without `bash-completion`), `zsh` and `fish`, and parse the packaging (`sh`/`dash`, `shellcheck`, `make`, `dpkg-parsechangelog`, `rpmspec`, `apt-config`); otherwise those parts are skipped.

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
# script analyzer: first byte selects the kind (0 maintainer script, 1 .install, 2 PKGBUILD)
./build-fuzz/fuzz/fuzz_bash_ast           -max_total_time=600 -max_len=65536 script-seeds/
./build-fuzz/fuzz/fuzz_toml_rules         -max_total_time=300 rules/default/
# ELF analyzer: first byte selects condensed mode, privilege, architecture, install path
./build-fuzz/fuzz/fuzz_elf_analyzer       -max_total_time=600 -max_len=262144 elf-seeds/
# Perl analyzer: first byte selects small limits (bit 0), no Bash grammar (bit 1), env #! (bit 2)
./build-fuzz/fuzz/fuzz_perl_analyzer      -max_total_time=600 perl-seeds/
# files the system runs, and shell scripts compared with their own commands (1.0.4)
./build-fuzz/fuzz/fuzz_autorun            -max_total_time=600 -max_len=4096
./build-fuzz/fuzz/fuzz_shell_reading      -max_total_time=600 -max_len=400
# diff path: first byte selects version ordering (0), relation parsing (1) or the diff engine (2)
./build-fuzz/fuzz/fuzz_diff_engine        -max_total_time=600
```

## Usage

```text
packguard scan <path>            [--format terminal|json|sarif] [--policy FILE]
                                 [--profile permissive|balanced|strict]
                                 [--rules-dir DIR] [--non-interactive] [--output FILE]
packguard scan-pkgbuild <dir|PKGBUILD>  (same options)
packguard diff <old> <new>       (same options)
packguard scan-hook --apt|--pacman [--non-interactive] [--no-baseline]
                                 [--cache-dir DIR]... [--dbpath DIR] [--only-third-party]
                                 [--policy FILE] [--profile P] [--rules-dir DIR]
                                 [--allowlist FILE]
packguard verify-policy <file>
packguard verify-allowlist <file>
packguard verify-rules           [--rules-dir DIR]
```

`scan`, `scan-pkgbuild` and `diff` also take `--allowlist FILE` (default: `/etc/packguard/allowlist.toml` when it exists). `man packguard` is the complete reference: `packguard-policy(5)` describes the policy and allowlist files, `packguard-rules(5)` the rule packs, every rule identifier and the JSON and SARIF reports. bash, zsh and fish complete subcommands, options, profiles, formats and package files.

Error messages have the form `packguard: <code>: <message>` (the codes are listed in `packguard(1)`). When a worker wrote to its standard error, its error ends with a diagnostic excerpt ` [<role> stderr (N bytes): ...]` (role `ingestion worker` or `static-analysis worker`, at most the first and last KiB as printable ASCII); it never changes the exit code.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean: only INFO/LOW findings, or none |
| `10` | At least one MEDIUM finding |
| `20` | At least one HIGH finding |
| `30` | At least one CRITICAL finding |
| `1` | Operational error (bad CLI usage, I/O failure, invalid or insecure policy or rule pack) |
| `2` | Security fail-closed abort (malformed archive, decompression bomb, worker crash, timeout, sandbox failure, IPC protocol violation, content this build cannot analyse) |

Only the most severe finding that is *not* suppressed by the allowlist sets the exit code; for `diff`, only the findings the new package introduces (added or escalated) count.

`scan-hook` reports a decision for the whole transaction instead (see "Package-manager hooks"): `0` when every package may be installed, `1`/`2` when a package could not be verified, and `10`/`20`/`30` when a package was refused (blocked, or confirmation declined): the highest severity among the refused packages, at least `10` even if only the risk score refused it. A refused transaction never exits 0, and a package whose verdict is `warn` does not stop it even though `scan` would exit 10.

### Profiles and verdicts

Hooks act on the verdict (`allow`, `warn`, `prompt`, `block`), not on the exit code. Two things set it: the most severe active finding, and a cumulative risk score. The score can only make the verdict stricter, never more lenient. `config/policy.toml` documents the full table. In non-interactive runs (`--non-interactive`, and hooks without a usable terminal) `prompt` becomes `block`.

Since 1.0.1, repetitions of one rule have diminishing returns. Within each rule, the counted findings' contributions are ranked from largest to smallest, and the k-th is multiplied by 0.5^(k−1). Six HIGH setuid programs in one package (passwd) score 30 + 15 + 8 + 4 + 2 + 1 = 60 (`prompt`) instead of 180 (`block`). Findings of *different* rules still add up in full, and severities, thresholds and exit codes are unchanged. `packguard-policy(5)` gives the details.

## Package-manager hooks

### Lifecycle

* **APT (Debian package).** The hook is shipped as `/usr/share/packguard/hooks/00packguard` and enabled by a symbolic link `/etc/apt/apt.conf.d/00packguard` that `postinst` creates and `postrm` removes on `remove` and `purge`. The hook therefore cannot outlive the binary: an `apt.conf.d` entry whose command is missing would make every APT run fail, including the one that reinstalls PackGuard, and APT silently skips a dangling link. An administrator's own file at that path that still runs `packguard scan-hook` is renamed to `00packguard.dpkg-bak` (ignored by APT) on removal. To keep PackGuard installed but the hook off, replace the link with an empty file: upgrades leave an existing file alone.
  **Order (1.0.2).** APT runs the `DPkg::Pre-Install-Pkgs` commands in the order it reads `apt.conf.d` (alphabetical), each with the same package files, so a command that runs before PackGuard handles unaudited packages as root: `dpkg-preconfigure` (`70debconf`) executes every package's debconf `config` script, and `apt-listchanges` and `apt-listbugs` parse the archives. The link is therefore named `00packguard`, and on every run `scan-hook --apt` reads the command list from APT's configuration (protocol 2/3) and refuses a transaction that installs package files (`policy_invalid_value`, exit 1) when another command comes first or when its own command is not in the list; removal-only transactions pass, so `apt remove packguard` keeps working. Up to 1.0.1 the link was `99packguard`, which ran last; the 1.0.2 package migrates it: `preinst` creates the new link before the unpack, `postinst` removes the old one, keeps a disabled hook disabled and renames an administrator's own file at the old name that runs `scan-hook` to `99packguard.dpkg-bak`. Check with `apt-config dump DPkg::Pre-Install-Pkgs`: PackGuard must be the first entry.
* **pacman (Arch package).** `/usr/share/libalpm/hooks/99-packguard.hook` is a package file, removed with the package; `pacman -R packguard` does not trigger it. To disable it, link `/etc/pacman.d/hooks/99-packguard.hook` to `/dev/null`. A copy of the hook in `/etc/pacman.d/hooks/` overrides the packaged one and is not owned by the package: on removal the install scriptlet renames such a copy to `.pacsave` when it still runs `packguard`.
* **A broken configuration** makes the hook exit 1, which stops every APT transaction, removals included, and every pacman installation or upgrade. The packages check the configuration after an upgrade and warn. To recover, repair it (`packguard verify-policy`, `verify-allowlist`, `verify-rules`), or remove PackGuard with `dpkg --remove packguard` (no APT hook runs) or `pacman -R packguard`.

### What the hook does

APT runs `packguard scan-hook --apt` after downloading and before dpkg unpacks anything; pacman runs `packguard scan-hook --pacman` as a `PreTransaction` hook with `NeedsTargets` and `AbortOnFail`. Both run it as root. PackGuard then:

1. validates `/etc/packguard/policy.toml`, `/etc/packguard/allowlist.toml` and `/etc/packguard/rules.d/*.toml` (as root: owned by root, not group- or world-writable) before it reads the transaction or starts any worker;
2. reads the transaction: APT's `Pre-Install-Pkgs` protocol 1, 2 or 3 (the template selects 3, which names the installed version and architecture of every package; `**CONFIGURE**` and `**REMOVE**` actions need no audit; `**ERROR**` fails closed) or pacman's package names;
3. finds each package file and, for an upgrade, the cached file of the installed version:
   * APT: `<archives>/<name>_<version>_<arch>.deb` with APT's own escaping (an epoch `1:2.0` is stored as `1%3a2.0`); the archive directory comes from `--cache-dir`, otherwise from APT's `Dir::Cache::Archives`, otherwise `/var/cache/apt/archives`;
   * pacman: package files named on the parent `pacman -U` command line (local and AUR builds), otherwise the cached `<name>-<version>-<arch>.pkg.tar.*` newer than the installed version (`<dbpath>/local`); a name that resolves to no file, or to more than 8, fails closed (exit 1);
4. analyses every file with sandboxed workers: an upgrade is compared with the installed version's cached file **only** when that file is a root-owned, non-writable regular file in a root-owned, non-writable directory, analyses completely, and is exactly the installed package, version and architecture; anything else (missing, untrusted, corrupt, unanalysable, a different version, byte-identical, a renamed candidate, `--no-baseline`) means a full scan of the new package, never "clean". The file must contain the package the package manager names (exit 2 otherwise);
5. decides from the verdicts: `allow`/`warn` proceed, `block` or any analysis failure aborts the whole transaction at once, and `prompt` asks once on `/dev/tty` ("y"/"yes" only; type-ahead is discarded; 120 s timeout; refused without a terminal, under `--non-interactive` or `DEBIAN_FRONTEND=noninteractive`).

Each package gets a one-line result (`ALLOW`, `WARN`, `PROMPT`, `BLOCK`, `ERROR`, with "compared with the installed version …" or "full scan (…)"); the full report is printed for every package that is not allowed.

**Trusting the baseline.** In a comparison, a finding present in both versions does not count (see "What a diff verdict means" in `SECURITY.md`). The hooks only compare against a file the package manager itself downloaded and verified into its root-owned cache, and only when its analysed metadata is exactly the installed version. Use `--no-baseline` to scan every package in full.

### Hash-pinned allowlist

```toml
[[allowlist]]
rule_id      = "ELF-HARD-001"
sha256       = "<64 hex chars: SHA-256 of the exact artifact>"
package_name = "vendor-agent"          # optional, narrows the entry further
reason       = "Reviewed by secops (TICKET-1234)."
```

Exceptions can live in the policy or, preferably, in the separate administrator allowlist `/etc/packguard/allowlist.toml` (`schema_version = 1` plus `[[allowlist]]` entries; `config/allowlist.toml` documents it; validate with `packguard verify-allowlist`). The two are combined and may not repeat an entry. As root the allowlist file must be owned by root and not group- or world-writable; a user who cannot read a 0640/0600 allowlist scans without it (a warning says so).

An entry suppresses a finding only if **both** `rule_id` and the full `sha256` match. Rebuilding or tampering with the artifact changes its hash, so the exception stops applying automatically. Suppressed findings are never deleted: every report lists them with their reason.

**Pin every entry by `sha256` and `package_name`.** Never approve a package by its name alone: the name is metadata that whoever builds the package controls, so the format has no name-only entries and no tooling should emulate them.

**Regenerate digests after every security update.** A rebuilt package (a Debian DSA, a new Arch `pkgrel`) has new digests, so its findings return until the new build is reviewed. This matters for **fresh installs** of packages that install setuid programs (sudo, passwd, mount, …): their HIGH findings block unattended runs unless a site pre-approves them, and those entries must be regenerated from the new package's JSON report after each update. **Upgrades** through the hooks need none of this while the package manager keeps the installed version's package file (APT: `Binary::apt::APT::Keep-Downloaded-Packages "true";` for the `apt` command, and no `clean`/`autoclean` of `/var/cache/apt/archives`; pacman keeps installed versions in its cache by default). The hook then compares the new version with the installed one, and findings present in both do not block. [`docs/allowlist.md`](docs/allowlist.md) has the procedure and a `jq` recipe, and [`docs/servers.md`](docs/servers.md) the setup for servers with unattended upgrades, including how to fill the cache once for the packages that are already installed.

Script findings (`AST-*` and custom rules), ELF findings (`ELF-*`) and filesystem findings about regular files (`FS-*`) are bound to the SHA-256 of the member they were found in, which every report prints (`sha256` in the terminal report, `artifact_sha256` in JSON). Pin that digest, not the package's:

```toml
[[allowlist]]
rule_id      = "AST-SEC-012"
sha256       = "<SHA-256 of the postinst itself, as printed in the report>"
package_name = "vendor-agent"
reason       = "postinst restarts the vendor's own firewall helper (TICKET-5678)."
```

## Site rule packs and examples

The packages install three examples under `/usr/share/doc/packguard/examples/`. None is active until an administrator copies it into `/etc/packguard`:

* `rules.d/50-site-ssh-key-exfil.toml`: SITE-EXFIL-001/002 (CRITICAL) for install-time scripts that send an SSH private key with a network tool;
* `rules.d/51-site-statoverride-setuid.toml`: SITE-SUID-002 (CRITICAL) for setuid bits granted with `dpkg-statoverride` outside the standard program directories;
* `allowlist.toml`: the permanent base-passwd entries, commented out, valid only for base-passwd 3.6.7 in Debian 13.8.

Install a pack with `sudo install -o root -g root -m 0644 <example> /etc/packguard/rules.d/`, then run `sudo packguard verify-rules`. A site pack can only add detections, never relax a default rule. See [`docs/site-rule-packs.md`](docs/site-rule-packs.md).

**Upgrading from 1.0.0.** Replace a deployed 1.0.0 `51-site-statoverride-setuid.toml` with the 1.0.1 example: its SITE-SUID-001 and SITE-SGID-001 are now default-pack matchers (AST-SEC-013, AST-SEC-022), and keeping them would count every grant twice. The 1.0.0 allowlist **bridge entries** for procps, systemd, dbus-broker and nftables are obsolete in 1.0.1 and should be removed. The base-passwd entries stay. The apache2 entry is only needed if apache2 must exit 0 instead of producing a single MEDIUM finding (verdict `warn`, which proceeds). See [`docs/upgrading-to-1.0.1.md`](docs/upgrading-to-1.0.1.md).

## Compatibility (v1.x)

PackGuard 1.0.0 freezes the interfaces that allowlists, dashboards, scripts and package managers depend on. Within 1.x:

* **Report schema 1.0** (`schema/report-1.0.schema.json`, both the scan and the diff documents) does not change: every JSON report of a 1.x release validates against it, and `schema_version` stays `"1.0"`. A format change would come with a new schema version and file. SARIF output stays SARIF 2.1.0.
* **Rule identifiers**: the 11 script detectors, 18 analyzer rules, 5 diff rules and 40 default-pack rules listed in `packguard-rules(5)` are never removed, renamed or reused for a different check, and administrator rules may not use them.
* **Exit codes** (`0`, `1`, `2`, `10`, `20`, `30`, and the `scan-hook` decision codes) and the **error codes** of JSON error reports keep their meaning.
* **Configuration formats**: policy, allowlist and rule-pack `schema_version = 1` files valid for 1.0.0 stay valid with the same meaning.

1.0.1 to 1.0.4 keep all of these. 1.0.1 changed what some rules report and how repeated findings of one rule are scored; 1.0.2 changed the name and the order check of the APT hook; 1.0.3 changed how the shell analyzer parses globs in tests and models `eval` in loops over literal words; 1.0.4 reads the files the system runs after the installation, reads more shell syntax and closes ways to hide commands from the shell analyzer (see [`CHANGELOG.md`](CHANGELOG.md)). Supported versions: 1.0.4 receives security fixes; 1.0.0 to 1.0.3 users should upgrade (see `SECURITY.md`).

`tests/data/frozen/` holds the registries (schema digest, identifiers, error codes) that the unit tests compare with the build, so a change can only happen as a deliberate, reviewed edit.

## Report formats

* **terminal**: colours are on only when stdout is a TTY, `NO_COLOR` is unset, and `TERM` is not `dumb`. All text that comes from packages goes through a sanitiser first, which neutralises ANSI/OSC escape sequences, C1 controls, Unicode bidi overrides and malformed UTF-8.
* **json**: versioned document (`schema_version: "1.0"`), specified by [`schema/report-1.0.schema.json`](schema/report-1.0.schema.json). Errors produce a document with `"status": "error"`; `packguard diff` produces `completed_diff_report` documents (per-finding `delta`, a `diff` object).
* **sarif**: SARIF 2.1.0, for code-scanning dashboards. Suppressed findings carry SARIF `suppressions` entries; diff results carry `baselineState`.

## Repository layout

```text
include/packguard/core/          Result, Finding, exit codes, SHA-256, fd/file helpers
include/packguard/rules/         Policy model, TOML loaders (policy, script rule packs),
                                 bounded PCRE2 regex, allowlist, scorer
include/packguard/sandbox/       Privilege drop, IPC, rlimits, namespaces, Landlock, seccomp,
                                 worker manager, sandboxed analysis backend
include/packguard/ingestion/     Magic bytes, PackageManifest, libarchive readers, bomb guard,
                                 file capability decoding
include/packguard/analyzers/     Container integrity analyzer; Bash AST wrapper, script model, data
                                 flow, text scanning, AST script analyzer; files the system
                                 runs (autorun); Perl analyzer; ELF hardening analyzer;
                                 filesystem/capability/supply-chain analyzer; finding budget
include/packguard/diff/          Package diff engine (finding delta, attack surface, DIFF-* rules),
                                 dpkg/libalpm version ordering
include/packguard/reporting/     Terminal / JSON / SARIF reporters, sanitiser
include/packguard/orchestrator/  Scan pipeline, hook input parsing, package caches and
                                 baselines, hook decisions and the /dev/tty prompt
src/                             Implementations, CLI (src/cli), main
config/policy.toml               Documented default policy
config/allowlist.toml            Documented (empty) administrator allowlist
examples/                        Site examples (never active by default): rules.d packs, allowlist
docs/                            Operational guides: servers, allowlist, site rule packs, upgrading
                                 to 1.0.1, 1.0.2 and 1.0.4
CHANGELOG.md                     Release notes
packaging/hooks/                 APT and pacman hook templates (*.in, configure_file()) and their
                                 renderings for the prefix /usr
packaging/debian/                Debian packaging (copy to debian/ and run dpkg-buildpackage)
packaging/arch/                  PKGBUILD, install scriptlet, sysusers.d and tmpfiles.d files
packaging/rpm/                   RPM spec (Fedora, openSUSE) and sysusers.d file
man/                             packguard(1), packguard-policy(5), packguard-rules(5)
completions/                     bash, zsh and fish completions
cmake/PackGuardInstall.cmake     Install rules (GNUInstallDirs layout)
rules/default/ast_rules.toml     Default script rule pack (embedded at build time)
third_party/tree-sitter-bash/    Vendored grammar fallback (MIT, byte-identical upstream v0.23.3)
schema/                          JSON report schema
tests/unit, tests/cli            Catch2 unit tests and exact-exit-code CLI tests
tests/install                    Release checks: DESTDIR layout, manual pages, documentation
                                 coverage, completions, packaging, hook templates
tests/data/frozen                v1.0 registries: schema digest, rule identifiers, error codes
tests/integration                Real sandboxed workers, backend over the corpus, pipeline
tests/corpus                     Reproducible synthetic adversarial corpus (libarchive writer)
tests/data/calibration           Calibration suite (1.0.1, extended since): fixtures.toml (109
                                 fixtures) and the expected.tsv oracle (116 CTests
                                 calibration.<fixture>.<config>)
tests/calibration, tests/tools   Calibration payload ELF, fixture generator and row checker
tests/tools/script_probe.cpp     Unsandboxed developer tools for false-positive sweeps (not installed)
tests/tools/elf_probe.cpp
fuzz/, tests/fuzz/               libFuzzer harnesses
```

## License

PackGuard is free software, licensed under the GNU General Public License, version 3 or (at your option) any later version. See [`COPYING`](COPYING). Its dependencies are OpenSSL 3 (Apache-2.0), nlohmann/json (MIT), toml++ (MIT), CLI11 (BSD-3-Clause), libarchive (BSD-2-Clause), libseccomp (LGPL-2.1-or-later), tree-sitter and tree-sitter-bash (MIT), PCRE2 (BSD-3-Clause), libelf from elfutils (GPL-2.0-or-later or LGPL-3.0-or-later) and Catch2 (BSL-1.0, tests only), all GPL-3.0-compatible.
