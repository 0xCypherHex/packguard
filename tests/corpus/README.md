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
| `postinst.deb`, `install.pkg.tar.zst` | clean payload plus a maintainer script / `.INSTALL` | coverage gate, exit 2 |
| `mislabeled.pkg.tar.zst` | xz-compressed package named `.zst` | `CONT-MAGIC-001` on the file name, exit 20 |
| `clean.pkg.tar.zst`, `.xz`, `.gz`, `.pkg.tar` | clean payload in every supported codec | exit 0 |
| `elf-named.deb` | bare ELF header named `.deb` | `container_malformed` (CONT-MAGIC-001), exit 2 |
| `pkgbuild-clean/` | PKGBUILD + text patch | no container findings; coverage gate, exit 2 |
| `pkgbuild-escape/` | `fix.patch -> /etc/shadow` | `CONT-ZIPSLIP-001`; coverage gate, exit 2 |
| `pkgbuild-disguised/` | `fix.patch` is an ELF | `CONT-MAGIC-001`; coverage gate, exit 2 |
| `pkgbuild-symlinked/` | `PKGBUILD` is a symlink | `container_malformed`, exit 2 |

To regenerate the corpus by hand:

```sh
cmake --build build --target packguard_corpus_gen
./build/tests/packguard_corpus_gen /tmp/packguard-corpus
```

The same files make a good seed corpus for `fuzz_archive_ingestion`.
