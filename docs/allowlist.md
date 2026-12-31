<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# Allowlist operations

This guide covers day-to-day work with `/etc/packguard/allowlist.toml`, the file of reviewed,
hash-pinned exceptions: what an entry can approve, how to write one from a report, when its
digests must be regenerated, and how upgrades avoid the problem altogether. It applies to
PackGuard 1.0.1 and later. `packguard-policy(5)` is the reference for the file format.

## What an entry approves

Each `[[allowlist]]` entry suppresses one rule for one exact artifact:

```toml
[[allowlist]]
rule_id      = "AST-SEC-002"
sha256       = "1cff0ea9b8dd12bcb4f6da505bdbd225c905df423f89f4a1be871667ab40c7c6"
package_name = "base-passwd"
reason       = "base-passwd 3.6.7 owns /etc/passwd; reviewed by <name>, <date>."
```

* **`rule_id`** must equal the finding's rule identifier. There are no wildcards.
* **`sha256`** is the digest the finding is bound to. That is the member it was found in (a
  maintainer script, an ELF file, a regular file of the payload). For `CONT-*` findings, and
  for filesystem findings about directories and links, it is the package file itself. Every
  report prints it: `sha256` in the terminal report, `findings[].artifact_sha256` in JSON.
  For a finding whose evidence ends with `[run by …]` (1.0.4), it is the script that holds the
  code, not the unit or job that runs it: the entry survives a change of the unit and expires
  with the script.
* **`package_name`** narrows the entry to one package. **Always set it.**
* **`reason`** is required. It is printed next to every suppressed finding, so write down who
  reviewed what and when.

**Never approve by package name alone.** The format does not allow it, and no tooling should
emulate it. A package name is metadata that whoever builds the package chooses. A hostile
package can call itself `base-passwd`, but it cannot make its `preinst` hash to the reviewed
digest. Combining `sha256` with `package_name` keeps a reviewed script from being approved again
inside an unrelated package that happens to contain identical bytes.

Suppressed findings stay in every report (`[SUPPRESSED …]` in the terminal report,
`"suppressed": true` in JSON, a SARIF `suppressions` entry). They do not count towards the exit
code, the verdict or the risk score.

## Writing entries from a report

Scan the exact file you reviewed, then turn the findings you approve into entries. The scan
exits with the severity of the findings (for example 20), not 0. The report is written either
way.

```sh
packguard scan --non-interactive --format json --output sudo.json \
    /var/cache/apt/archives/sudo_1.9.16p2-3+deb13u5_amd64.deb

# One entry per distinct member digest of the FS-PERM-001 findings, pinned to
# the package. Identical files (hard links, copies) share one entry; a
# duplicate entry would be rejected.
jq -r '.target.package_name as $p
       | [.findings[] | select(.rule_id == "FS-PERM-001" and (.suppressed | not))]
       | group_by(.artifact_sha256)[]
       | "[[allowlist]]\nrule_id = \(.[0].rule_id | @json)\nsha256 = \(.[0].artifact_sha256 | @json)\n"
         + "package_name = \($p | @json)\n"
         + "reason = \(("\(map(.artifact_path) | join(", ")): reviewed by <name>, <date>.") | @json)\n"' \
    sudo.json
```

The same works for any other rule. Replace `FS-PERM-001` with `AST-SEC-013` for the setuid grants
that a `postinst` makes with `dpkg-statoverride`, or with `AST-SEC-014` and `AST-SEC-015` for
iproute2's `setcap`.

Review the output, add it to `/etc/packguard/allowlist.toml` and validate the file before the
next package transaction:

```sh
sudo packguard verify-allowlist /etc/packguard/allowlist.toml
```

When PackGuard runs as root, as it always does from the hooks, the file must be owned by root
and must not be group- or world-writable. The packages install it as `root:_packguard` 0640.
An invalid or insecure file stops every hook run with exit code 1.

## Fresh installs and security updates: regenerate the digests

A digest pins one build. A security update (a Debian DSA, a point-release rebuild, a new Arch
`pkgrel`) ships new binaries and scripts with new digests. Its findings therefore come back,
unapproved, until someone reviews the new build. This is deliberate: an approval never carries
over to content nobody has seen.

For **fresh installs** that must run unattended, such as provisioning or images, it matters for
packages that legitimately install setuid programs (sudo, passwd, mount, util-linux,
openssh-client, dbus). Their FS-PERM-001 or AST-SEC-013 findings are HIGH. A HIGH finding means
`prompt`, and without a terminal `prompt` becomes `block`. A site that pre-approves these
programs has to:

1. regenerate their entries from the new package files after **every** security update that
   touches them, using the procedure above;
2. remove the entries of the superseded build, so that the list keeps meaning "reviewed";
3. run `packguard verify-allowlist` and a test scan of the new packages before rolling out.

A site that skips this keeps working safely, but fresh installs of those packages block until
the entries are regenerated (fail closed).

## Upgrades: the installed version is the baseline

Upgrades through the hooks need none of this, as long as the package manager still has the
package file of the **installed** version. The hook then compares the new package with it, like
`packguard diff`. A finding present in both versions is "unchanged" and does not count, so a
rebuilt `sudo` with the same setuid binary at the same path is allowed without any allowlist
entry. Only findings the new version adds or makes more severe count.

The hook's one-line result says which path it took:
`compared with the installed version …` or `full scan (…)`. To keep the baseline available:

* **Debian, APT.** `apt-get` keeps downloaded packages in `/var/cache/apt/archives`, but the
  `apt` command does not by default. Set it in `/etc/apt/apt.conf.d/`:

  ```text
  Binary::apt::APT::Keep-Downloaded-Packages "true";
  ```

  `apt-get clean` and `apt-get autoclean` (including `APT::Periodic::AutocleanInterval` in
  unattended-upgrades setups) delete cached files. A deleted file of the installed version
  turns the next upgrade of that package into a full scan.
* **Arch Linux, pacman.** The cache `/var/cache/pacman/pkg` keeps installed versions by default.
  `paccache -r` keeps the three most recent versions of each package, and `pacman -Sc` keeps
  installed ones. `pacman -Scc` empties the cache.

The hook only trusts a cached file that is root-owned, not writable by others, analyses
completely and is exactly the installed package, version and architecture. Anything else means
a full scan, never "clean".

## Permanent and bridge entries after 1.0.1

With 1.0.0, sites deployed **bridge** entries for false positives that 1.0.1 fixes at the
source. They are obsolete in 1.0.1. They match nothing that 1.0.1 still reports, and they only
make the allowlist harder to review, so remove them:

| Package | Rule | Fixed in 1.0.1 by |
|---|---|---|
| procps | AST-PERSIST-012 (`postrm`) | C2: own same-directory rename is inert |
| systemd | AST-PERSIST-007 (`postinst`, `getty@tty1`) | C3: shipped template `getty@.service` |
| dbus-broker | AST-PERSIST-007 (`postinst`, `/run` drop-in) | C4: runtime drop-in for its own unit is INFO |
| nftables | CONT-MAGIC-001 (package digest) | C5: `#!/usr/sbin/nft -f` configuration is INFO |

These stay useful:

* **base-passwd, AST-SEC-002 (`preinst` and `postinst`): permanent.** The package owns
  `/etc/passwd` and `/etc/group`, and its scripts create them from the shipped master copies
  only when they are missing. The rule is right for every other package and is not relaxed.
  `examples/allowlist.toml` holds the two entries, commented out, for base-passwd 3.6.7 in
  Debian 13.8 only.
* **apache2, AST-OBF-004 (`preinst`): optional.** With C1, apache2's embedded `fixup_conffiles`
  tarball is one MEDIUM finding, so the verdict is `warn`, which proceeds in the hooks. Keep the
  entry only if that package must exit 0. It pins one `preinst`, so regenerate it with every
  apache2 update.
