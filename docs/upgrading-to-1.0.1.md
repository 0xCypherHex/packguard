<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# Upgrading from 1.0.0 to 1.0.1

PackGuard 1.0.1 is a drop-in replacement for 1.0.0. These all stay as they were: exit codes,
error codes, rule identifiers, report schema 1.0, policy, allowlist and rule-pack files, and
policy keys. The release changes what some rules report and how repeated findings of one rule
are scored. `CHANGELOG.md` lists every change.

## Checklist

1. **Upgrade the package** (`apt install ./packguard_1.0.1-1_amd64.deb`,
   `pacman -U packguard-1.0.1-1-x86_64.pkg.tar.zst`, …). The configuration in `/etc/packguard`
   is kept. Build the package on the release you install it on (see README, "Distribution
   packages"): a `.deb` built on another release can depend on library packages that do not
   exist on yours.

   The installed 1.0.0 hook audits the new PackGuard package like any other package. Installed
   from a local file, it has no cached 1.0.0 package to compare against, so it scans it in full
   and reports **AST-PERSIST-008 HIGH** at `control/postinst`: the line that links
   `/etc/apt/apt.conf.d/99packguard` to `/usr/share/packguard/hooks/99packguard`. This is
   PackGuard's own hook, so it is expected. 1.0.0 and 1.0.1 give the same result. Run the
   upgrade from a terminal, check that the report shows only that finding, and answer `y` at
   the prompt. Unattended, the verdict is `block`. For an unattended upgrade, first add an
   allowlist entry for AST-PERSIST-008 with the `sha256` and `package_name` shown in the report.
   The digest depends on the debhelper version that built the package, so take it from your own
   build. The Arch package ships its hook as a package file rather than writing it from a
   script, so it reports nothing and the pacman hook allows it.
2. **Replace `51-site-statoverride-setuid.toml`** if you deployed the 1.0.0 version from the QA
   bundle. 1.0.1's default pack covers its SITE-SUID-001 and SITE-SGID-001 (R1, R2), so the old
   file would count every `dpkg-statoverride` setuid/setgid grant twice. Install the 1.0.1
   example (see `docs/site-rule-packs.md`). `50-site-ssh-key-exfil.toml` is unchanged.
3. **Remove the obsolete bridge entries** from `/etc/packguard/allowlist.toml`. These are the
   entries for procps (AST-PERSIST-012), systemd (AST-PERSIST-007), dbus-broker
   (AST-PERSIST-007) and nftables (CONT-MAGIC-001). Keep the permanent base-passwd entries.
   Keep the apache2 entry (AST-OBF-004) only if apache2 must exit 0 rather than warn. See
   `docs/allowlist.md`.
4. **Validate** before the next package transaction:

   ```sh
   sudo packguard verify-allowlist /etc/packguard/allowlist.toml
   sudo packguard verify-rules
   packguard --version          # packguard 1.0.1
   ```

## What changes in the reports

| Change | Before (1.0.0) | After (1.0.1) |
|---|---|---|
| C1: wrapped base64/base32 blocks | one AST-OBF-004 per line (apache2: 64 findings, score 512, `block`) | one per literal, evidence `N lines, M encoded chars, H bits/char[, gzip header]` (apache2: score 8, `warn`) |
| C2: own same-directory rename | procps `postrm` AST-PERSIST-012 HIGH | not reported |
| C3: instance of a shipped template | systemd `getty@tty1` AST-PERSIST-007 MEDIUM | not reported |
| C4: drop-in for the package's own unit | MEDIUM | INFO under `/run/systemd/`, LOW under `/etc/systemd/` |
| C5: `#!/usr/sbin/nft -f` under `/etc` | CONT-MAGIC-001 HIGH | CONT-MAGIC-001 INFO, naming the loader |
| C6: setuid under `/usr/local` | FS-PERM-001 HIGH | FS-PERM-001 CRITICAL |
| R1: `dpkg-statoverride --add … 4755` | nothing | AST-SEC-013 HIGH |
| R2: `dpkg-statoverride --add … 2755` | nothing | AST-SEC-022 LOW |
| R3: `setcap` with a dangerous capability | AST-SEC-014 + AST-SEC-015 | AST-SEC-014 only |
| S1: repeated findings of one rule | linear (passwd: 6 × 30 = 180, `block`) | 30 + 15 + 8 + 4 + 2 + 1 = 60 (`prompt`; `block` unattended, as before) |

On the QA week-2 corpus (179 Debian 13.8 and 60 Arch Linux packages), these changes should give
the following unattended results:

* **Deployed allowlist plus the 1.0.1 site packs:** 230 `allow` and 9 `block`. The blocks are
  the packages that install setuid programs or grant capabilities: sudo, util-linux, login,
  mount, passwd, openssh-client and iproute2 from Debian, dbus from Arch, and Debian's dbus.
  Debian's dbus is now reported through AST-SEC-013. cron gets one AST-SEC-022 LOW finding and
  is allowed.
* **Only the base-passwd entries:** 229 `allow`, 1 `warn` (apache2) and 9 `block`.

To let those setuid packages through unattended, use either baselines (upgrades) or reviewed
digests (fresh installs). See `docs/allowlist.md`.

## If you consume JSON or SARIF

The format is still schema 1.0. A few values change:

* `findings[].score_contribution` of a counted finding is its value **after** the per-rule decay
  (S1). Within a rule, the largest contribution is ranked first, and ties keep report order.
  The counted contributions add up to `summary.risk_score`. Suppressed findings, and unchanged
  or resolved findings of a diff, keep the value they would have on their own, for audit, and
  are not part of the sum. SARIF carries the same numbers in `properties.score_contribution`.
* New INFO and LOW findings appear where 1.0.0 reported MEDIUM or HIGH (C4, C5). INFO findings
  never change the exit code, the verdict or the score.
* The evidence of a joined AST-OBF-004 finding no longer quotes the literal. Single-token
  findings keep the 1.0.0 form (`76-byte literal with 5.05 bits/char: "…"`).

## Rolling back

1.0.0 reads every 1.0.1 configuration file. If you roll back, put the 1.0.0 bridge entries back
in the allowlist (1.0.0 reports those false positives again). The revised
`51-site-statoverride-setuid.toml` is also valid for 1.0.0, but under 1.0.0 it no longer reports
setuid grants inside the standard directories.
