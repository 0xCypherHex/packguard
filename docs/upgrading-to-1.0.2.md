<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# Upgrading from 1.0.1 to 1.0.2

PackGuard 1.0.2 is a security release for the **Debian package's APT integration**. These stay
as they were: exit codes, error codes, rule identifiers, report schema 1.0, policy, allowlist and
rule-pack files, and policy keys. No analyzer or rule changed, so reports are the same as with
1.0.1. On Arch Linux and with the RPM package, 1.0.2 only bumps the version. `CHANGELOG.md`
(H1–H3) and `SECURITY.md` ("Fixed vulnerabilities") explain the problem.

**In short.** Up to 1.0.1 the APT hook was `/etc/apt/apt.conf.d/99packguard`, and APT ran it
**after** the other `DPkg::Pre-Install-Pkgs` commands. `dpkg-preconfigure` (`70debconf`) executed
every package's debconf `config` script as root before PackGuard audited the package. In 1.0.2
the hook is `/etc/apt/apt.conf.d/00packguard` and runs first. `scan-hook --apt` also refuses a
transaction in which another command would run before it.

## Checklist

1. **Check what you have.**

   ```sh
   packguard --version                         # packguard 1.0.1
   ls -l /etc/apt/apt.conf.d/99packguard       # the 1.0.1 link (or an empty file: disabled)
   apt-config dump DPkg::Pre-Install-Pkgs      # PackGuard is the last entry
   ```

2. **Build the package on the release you install it on** (README, "Distribution packages").

3. **Upgrade.** The installed 1.0.1 hook audits the 1.0.2 package like any other package. With
   no cached 1.0.1 `.deb` to compare against (PackGuard installed from a local file), it scans
   the package in full and reports **three AST-PERSIST-008 HIGH findings**. All three are
   PackGuard creating its own hook link:

   | Where | Evidence |
   |---|---|
   | `control/postinst` | `mv -> /etc/apt/apt.conf.d/00packguard` (an empty `99packguard` moved to keep a disabled hook disabled) |
   | `control/postinst` | `ln -> /etc/apt/apt.conf.d/00packguard` (the new link) |
   | `control/preinst` | `ln -> /etc/apt/apt.conf.d/00packguard` (the new link, created before the unpack) |

   The verdict is `prompt` (score 53; `block` unattended). This is expected.

   * **From a terminal:** check that the report shows only these findings, then answer `y`.
   * **Unattended:** first add one allowlist entry per script digest the report shows
     (`control/postinst` and `control/preinst`). Use rule `AST-PERSIST-008` and
     `package_name = "packguard"`. The digests depend on the debhelper version that built the
     package, so take them from the report of your own build (`packguard scan --format json`, see
     `docs/allowlist.md`). Remove the entries after the upgrade.

   The Arch package ships its hook as a package file, so it reports nothing and is allowed.

4. **Check the result.**

   ```sh
   packguard --version                         # packguard 1.0.2
   ls -l /etc/apt/apt.conf.d/ | grep packguard # 00packguard -> /usr/share/packguard/hooks/00packguard
   apt-config dump DPkg::Pre-Install-Pkgs      # PackGuard is the FIRST entry
   ```

   No `99packguard` should be left. If a `99packguard.dpkg-bak` appeared, your own file at the
   old name ran `packguard scan-hook`. It was renamed because it would have audited last.
   Compare it with `/usr/share/packguard/hooks/00packguard`, and if you need its options, put
   them in a file named so that it sorts **before** every other `apt.conf.d` entry that registers
   a `DPkg::Pre-Install-Pkgs` command.

## What the maintainer scripts do

| Before the upgrade | After `postinst configure` |
|---|---|
| `99packguard` is PackGuard's link (the normal case) | `00packguard` is the link, `99packguard` is gone. `preinst` created `00packguard` before the unpack, so a hook was active the whole time, even if dpkg stopped halfway. |
| `99packguard` is an empty file (hook disabled) | `00packguard` is that empty file (still disabled), `99packguard` is gone |
| `99packguard` is your own file that runs `scan-hook` | renamed to `99packguard.dpkg-bak` (APT ignores it) with a warning; `00packguard` is PackGuard's link |
| `99packguard` is a link elsewhere, or a file that does not run PackGuard | left alone, with a notice for a link; `00packguard` is PackGuard's link |
| `00packguard` already exists (empty, or your own file) | left alone |

`apt remove` and `apt purge` remove PackGuard's link under either name.

## The order check

On every APT run, `scan-hook --apt` reads the `DPkg::Pre-Install-Pkgs` list from the
configuration APT passes it (protocol 2/3; the shipped hook selects 3). It refuses a transaction
that installs package files with exit 1 in either of these cases:

* a command comes before PackGuard's:
  `packguard: policy_invalid_value: APT runs N DPkg::Pre-Install-Pkgs command(s) before PackGuard: '…'`.
  The message names the commands. They have already run by then: inspect what they did with the
  packages of that transaction.
* no listed command starts with the absolute path of `packguard` and runs `scan-hook` (for
  example a wrapper such as `nice`): PackGuard cannot verify its position.

Transactions that only configure or remove packages are not refused, so `apt remove packguard`
works on a misordered system. With protocol 1, APT passes no configuration and nothing can be
checked; do not lower the shipped `Version "3"`.

**To fix a refused transaction,** rename the entry that sorts before `00packguard`, then confirm
with `apt-config dump DPkg::Pre-Install-Pkgs` that PackGuard is first. As always, `dpkg --remove
packguard` runs no APT hook.

## Downgrading to 1.0.1

1.0.1 restores `99packguard` and the problem it had. `00packguard` then points to a template that
1.0.1 does not ship, so it dangles and APT skips it. Remove it by hand.

## `/etc/packguard/policy.toml`

The shipped policy file is byte-for-byte identical to 1.0.1, so the upgrade raises no conffile
prompt, and `unattended-upgrades` does not hold the package back. Its comment still names
`99packguard`; the manual page `packguard(1)` describes the new name.
