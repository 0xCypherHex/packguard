<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# PackGuard: development status and roadmap

Status on 2026-12-28. `CHANGELOG.md` has the details of every release.

PackGuard 1.0.3 is feature complete for the 1.0 series and is being field-tested. It is **not yet
declared ready for general use**: that decision depends on the launch criteria below. It has one
important known gap, described in "Known gap: files that the system runs after the installation".

## What changed since 1.0.0

| Release | Change | Why |
|---|---|---|
| 1.0.1 | Detection and scoring calibrated; 41 calibration tests | A sweep of 239 official Debian and Arch packages found false positives, and one gap: setuid granted with `dpkg-statoverride` |
| 1.0.2 | **Security fix:** the APT hook runs before every other `DPkg::Pre-Install-Pkgs` command | `dpkg-preconfigure` ran a package's debconf `config` script as root before PackGuard audited it |
| 1.0.3 | Shell analyzer: globs in `[ ... ]` tests, `eval` in loops over literal words | `unattended-upgrades` could not be installed, and every Debian kernel security update was blocked in unattended mode |

Every 1.0.x user should run 1.0.3.

## Launch criteria for 1.0.x

| Criterion | State |
|---|---|
| 1. Real security updates go through `unattended-upgrades` with no block and no exit 2 | **Met** on Debian 13.8: 32 packages, a new kernel included. passwd and uidmap were not part of that run |
| 2. A replay of past Debian security updates, each compared with its previous version, blocks no official package without a documented reason | Pending |
| 3. No hostile control loses detection; calibration and the compiler matrix pass | Met for 1.0.3; repeated for every release |
| 4. A package whose only hostile content is in a file that the system runs after the installation is not allowed (see "Known gap") | Pending: 1.0.4 |

## Tested so far on Debian 13.8

- GCC 14.2 and Clang 19.1.7, Release and Debug with ASan and UBSan: no warnings, no sanitizer
  reports, 696 tests (5 of them need root).
- 239 packages rescanned in four configurations, with the expected results.
- Upgrades compared with the installed version, the allowlist without a terminal, self-update,
  reboot into a new kernel, and purge, reinstall and restore of PackGuard itself.

## Before the 1.0.x launch

1. **1.0.4: read the files that the system runs after the installation** (criterion 4). It comes
   first because it changes what PackGuard reads, and so the results of the next two points.
2. Performance: time and memory per package, and the time the hook adds to a transaction.
3. False positives on 1 000 to 2 000 packages, and the security-update replay (criterion 2).
4. Guide for servers with unattended upgrades (settings below).
5. Debian 12: build, tests and a sample of packages.
6. Arch Linux: native build, real pacman transactions and false positives. So far the Arch
   package has only been built and exercised on Ubuntu.
7. Distributor identity: replace the placeholder maintainer address.

### Settings for unattended servers

PackGuard compares an upgrade with the installed version only if APT's cache still has that
version's `.deb`. Without it, the upgrade gets a full scan, and packages with setuid programs
block when nobody can answer.

- `Binary::apt::APT::Keep-Downloaded-Packages "true";`
- `Unattended-Upgrade::Keep-Debs-After-Install "true";`
- `APT::Periodic::Update-Package-Lists "1";`
- No `apt-get clean`, `autoclean` or `APT::Periodic::AutocleanInterval`.

Keep a copy of `/etc/packguard` outside that directory: `apt purge packguard` removes
`policy.toml`, `allowlist.toml` and copies such as `allowlist.toml.bak`.

## Known gap: files that the system runs after the installation

This is the most important gap in PackGuard today. Read it before relying on an `allow`.

**What happens.** PackGuard analyses what runs *during* an installation: maintainer scripts,
`.INSTALL` scriptlets and PKGBUILDs. Of the files a package installs, it checks well-defined
properties (setuid, ownership, sensitive paths, ELF hardening), but it reads the content of only a
few kinds. Most files that systemd, udev, D-Bus or a login run *afterwards*, often as root, are not
read. A package with clean install scripts and, for example, a systemd service that downloads and
runs code is therefore allowed. On Debian, services normally start as part of the installation, so
that code can run within seconds.

**Measured with 1.0.3**, on harmless test packages whose file runs a download piped to a shell. A
fresh install gets a full scan. So does an upgrade when APT's cache lacks the installed version.

| The package ships | Full scan | Upgrade that adds the file |
|---|---|---|
| systemd service, timer or user unit; also when enabled or started by `postinst` | nothing, `allow` | LOW, `allow` |
| Drop-in for another package's service | nothing, `allow` | LOW, `allow` |
| D-Bus system service, `/etc/init.d` script, logrotate script, NetworkManager dispatcher, desktop autostart | nothing, `allow` | LOW, `allow` |
| systemd generator, udev rule, `/etc/profile.d`, `/etc/modprobe.d`, `/etc/update-motd.d` | nothing, `allow` | MEDIUM, `warn` |
| Kernel hook (`/etc/kernel/postinst.d`), initramfs hook | nothing, `allow` | nothing, `allow` |
| Script in `/usr/bin` or `/usr/libexec` | nothing, `allow` | nothing, `allow` |

- **An upgrade that only changes the content of such a file reports nothing.** Checked for systemd
  units and generators, init scripts, udev rules, D-Bus services, `/etc/profile.d`, and cron jobs
  that run a script of the package.
- **The `strict` profile does not close the gap.** The full scan is the same, because there is no
  finding to raise. In an upgrade, LOW becomes a warning and MEDIUM blocks when nobody can answer.
- Arch packages behave the same way (checked with a systemd service, full scan).

**What PackGuard does detect.**

- A download piped to a shell in an install script: CRITICAL, blocked.
- An install script that writes a systemd unit: MEDIUM.
- Cron jobs and APT or pacman hooks that contain the download, `/etc/ld.so.preload`, and sudo rules:
  CRITICAL, blocked. A cron job that calls a script of the same package is allowed, and that script
  is not read.

**Who is exposed.** Mostly anyone who installs packages from outside the distribution: downloaded
`.deb` files, third-party repositories, the AUR. Distribution archives are signed and reviewed, but
that protection is not PackGuard's.

**Until it is fixed,** look at these files yourself before you install such a package:

```sh
dpkg-deb -c package.deb | grep -E 'systemd|init\.d|udev|dbus-1|/etc/'
dpkg-deb --fsys-tarfile package.deb | tar -xO ./usr/lib/systemd/system/NAME.service
```

**The fix** is planned for 1.0.4, before the 1.0.x launch:

1. Read the commands in these files (`Exec*=`, `RUN+=`, `Exec=` and whole scripts) and judge them
   with the rules that install scripts already get.
2. Follow a command to a script that the same package ships, and analyse that script too.
3. Report an upgrade that changes the commands of a file that already existed.
4. Measure false positives on the large corpus before enabling it, because almost every daemon ships
   a service.

## Other gaps, planned for 1.1

- **Sudoers files in the `sudo` packages themselves.** They are exempt from the rule that blocks
  sudo rules shipped by any other package (`FS-PATH-001`, CRITICAL). An upgrade of `sudo` that
  adds a drop-in is a warning in the `balanced` profile, whatever the drop-in grants.
- Baselines kept by PackGuard itself instead of APT's cache.
- Policy by verified origin, using APT's signed indexes.
- File names that an unquoted glob passes to `eval`.

## Known limits

- Maintainer scripts in Python or Ruby and compiled ones cannot be analysed. PackGuard refuses
  those packages (exit 2) instead of allowing them.
- A fresh install of a package with setuid programs asks for confirmation, and blocks unattended.
- Fedora and openSUSE packages have not been tested natively.
