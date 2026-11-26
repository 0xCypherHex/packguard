<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# Synthetic adversarial corpus

`corpus_builder.{hpp,cpp}` builds every fixture in memory with libarchive's
*write* API, using fixed timestamps (1700000000), `root:root` ownership and a
seeded xorshift generator. Each build therefore produces byte-identical files.
No fixture is harmful to unpack or run:

* the "ELF" payload is a bare 64-byte ELF64 header with no code;
* device nodes and FIFOs are tar header entries only; nothing creates them on disk;
* the decompression bombs expand to 16 MiB.

The build runs `packguard_corpus_gen <dir>`, which writes the files below into
`<build>/tests/corpus-fixtures/`. The CLI tests use them. The Catch2 tests call
`standard_corpus()` directly.

| Fixture | Content | Expected result |
|---|---|---|
| `clean.deb`, `clean-zstd.deb`, `clean-gzip.deb` | ELF in `usr/bin`, relative symlink, docs, an example script under `usr/share/doc` | no findings, exit 0 |
| `zipslip.deb` / `.pkg.tar.zst` | `../../etc/cron.d/…`, absolute `/etc/…`, symlink `usr/lib/evil -> ../../../../etc`, then `usr/lib/evil/passwd` written through it | `CONT-ZIPSLIP-001` ×4, exit 30 |
| `shadow.deb` / `.pkg.tar.zst` | `./usr/bin/tool` followed by `usr/bin/tool` with different content | `CONT-SHADOW-001`, exit 30 |
| `device.deb` / `.pkg.tar.zst` | character device 1:3, FIFO, hardlink to `etc/shadow` that is not in the archive | `CONT-DEV-001` ×3, exit 30 |
| `disguised-elf.deb` / `.pkg.tar.zst` | ELF named `usr/share/hello/readme.txt` | `CONT-MAGIC-001` (high), exit 20 |
| `polyglot.deb` | ELF in `usr/share/icons/`, PNG with an embedded ELF header | `CONT-POLYGLOT-001` ×2, exit 20 |
| `bomb.deb` (gzip) / `bomb.pkg.tar.zst` | 16 KiB random + 16 MiB zeros (≈1000:1) | `CONT-BOMB-001`, exit 2 |
| `postinst.deb`, `install.pkg.tar.zst` | clean payload plus a trivial maintainer script / `.INSTALL` | analysed, no findings, exit 0 (Phase 2: coverage gate) |
| `mislabeled.pkg.tar.zst` | xz-compressed package named `.zst` | `CONT-MAGIC-001` on the file name, exit 20 |
| `clean.pkg.tar.zst`, `.xz`, `.gz`, `.pkg.tar` | clean payload in every supported codec | exit 0 |
| `elf-named.deb` | bare ELF header named `.deb` | `container_malformed` (CONT-MAGIC-001), exit 2 |
| `pkgbuild-clean/` | PKGBUILD + text patch | no findings, exit 0 (Phase 2: coverage gate) |
| `pkgbuild-escape/` | `fix.patch -> /etc/shadow` | `CONT-ZIPSLIP-001`, exit 30 (Phase 2: coverage gate) |
| `pkgbuild-disguised/` | `fix.patch` is an ELF | `CONT-MAGIC-001`, exit 20 |
| `pkgbuild-symlinked/` | `PKGBUILD` is a symlink | `container_malformed`, exit 2 |

Phase 3 script fixtures (the scripts live in `corpus::scripts`, so unit tests
analyse exactly the same text):

| Fixture | Script | Expected result |
|---|---|---|
| `postinst-benign.deb` | debhelper-generated `postinst` sections: `deb-systemd-helper`, `systemctl daemon-reload`, `deb-systemd-invoke`, `ldconfig`, `update-mime-database`; plus `adduser`, `install -d`, `dpkg-maintscript-helper`, `update-alternatives`; ships the unit it enables | no findings, exit 0 |
| `install-benign.pkg.tar.zst` | `.INSTALL` with `systemd-sysusers`, `systemd-tmpfiles`, cache updates | exit 0 |
| `pkgbuild-benign/` | `sha256sums`/`b2sums`/`validpgpkeys`, `prepare()`/`build()`/`check()`/`package()` | no findings, exit 0 |
| `postinst-varsplit.deb` | `c=cu; r=rl; $c$r -fsSL … \| b""a""s""h` | `AST-NET-001` critical, exit 30 |
| `postinst-ansic.deb` | `$'\x63\x75\x72\x6c'` download to `/tmp/.p`, then `sh /tmp/.p` | `AST-NET-001` critical, exit 30 |
| `postinst-base64.deb` | `echo <base64> \| base64 -d \| sh` (payload: `curl … \| sh`) | `AST-OBF-001` + `AST-NET-001` critical, exit 30 |
| `postinst-bidi.deb` | Trojan Source: U+202E, U+2066, U+2069 in a comparison | `AST-UNI-001` at 3:30, exit 30 |
| `postinst-preload.deb` | `echo /usr/lib/… >> /etc/ld.so.preload` | `AST-PERSIST-001`, exit 30; exit 0 with `policy-allow-preload.toml` (allowlist pinned to the postinst member digest) |
| `postinst-sshkey.deb` | key appended to `~/.ssh/authorized_keys` (root's home in a maintainer script) | `AST-PERSIST-009`, exit 30 |
| `install-cron.pkg.tar.zst` | `.INSTALL` writes `/etc/cron.d/…` | `AST-PERSIST-003`, exit 20 |
| `pkgbuild-curl/` | `"c"url -fsSL "$u" -o "$srcdir/stage2"` inside `build()` | `AST-NET-001` high, exit 20 |
| `postinst-perl.deb` | `#!/usr/bin/perl` maintainer script | coverage gate, exit 2 |
| `install-symlink.pkg.tar.zst` | `.INSTALL` is a symlink | coverage gate, exit 2 |
| `pkgbuild-unparsable/` | unterminated `if` | coverage gate, exit 2 |

### False-positive sweeps

`packguard_script_probe` (built with the tests, never installed) runs the
script analyzer **without the sandbox** over script files, so only run it on
trusted input such as your own system's scripts:

```sh
./build/tests/packguard_script_probe deb /var/lib/dpkg/info/*.{preinst,postinst,prerm,postrm,config}
./build/tests/packguard_script_probe pkgbuild path/to/PKGBUILD...
./build/tests/packguard_script_probe install path/to/*.install
```

It prints `ANALYZED` or `UNANALYZABLE <reason>` per file and every finding.

To regenerate the corpus by hand:

```sh
cmake --build build --target packguard_corpus_gen
./build/tests/packguard_corpus_gen /tmp/packguard-corpus
```

The same files make a good seed corpus for `fuzz_archive_ingestion`.
