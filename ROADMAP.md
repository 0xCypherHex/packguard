<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# PackGuard: development status and roadmap

Status on 2026-12-30. `CHANGELOG.md` has the details of every release.

PackGuard 1.0.4 is feature complete for the 1.0 series and is being field-tested. It is **not yet
declared ready for general use**: that decision depends on the launch criteria below.

## What changed since 1.0.0

| Release | Change | Why |
|---|---|---|
| 1.0.1 | Detection and scoring calibrated; 41 calibration tests | A sweep of 239 official Debian and Arch packages found false positives, and one gap: setuid granted with `dpkg-statoverride` |
| 1.0.2 | **Security fix:** the APT hook runs before every other `DPkg::Pre-Install-Pkgs` command | `dpkg-preconfigure` ran a package's debconf `config` script as root before PackGuard audited it |
| 1.0.3 | Shell analyzer: globs in `[ ... ]` tests, `eval` in loops over literal words | `unattended-upgrades` could not be installed, and every Debian kernel security update was blocked in unattended mode |
| 1.0.4 | **Security release:** reads the files that the system runs after the installation, and the package's scripts that they or an install script run; follows downloads to their execution; fixes ways to hide commands from the shell analyzer; reads more shell syntax | A package with a clean install script and a service that downloads and runs code was allowed. A review of the shell analyzer found constructs it did not see |

Every 1.0.x user should run 1.0.4.

## Launch criteria for 1.0.x

| Criterion | State |
|---|---|
| 1. Real security updates go through `unattended-upgrades` with no block and no exit 2 | **Met** on Debian 13.8 with 1.0.3: 32 packages, a new kernel included. passwd and uidmap were not part of that run |
| 2. A replay of past Debian security updates, each compared with its previous version, blocks no official package without a documented reason | Pending |
| 3. No hostile control loses detection; calibration and the compiler matrix pass | Repeated for every release |
| 4. A package whose only hostile content is in a file that the system runs after the installation is not allowed | Implemented in 1.0.4; to be confirmed on the Debian 13 test machine. The limits are listed below |

## Tested so far on Debian 13.8 (1.0.3)

- GCC 14.2 and Clang 19.1.7, Release and Debug with ASan and UBSan: no warnings, no sanitizer
  reports, 696 tests (5 of them need root).
- 239 packages rescanned in four configurations, with the expected results.
- Upgrades compared with the installed version, the allowlist without a terminal, self-update,
  reboot into a new kernel, and purge, reinstall and restore of PackGuard itself.

## Before the 1.0.x launch

1. 1.0.4 on Debian 13: build, tests, upgrade from 1.0.3, and the 239 packages again.
2. Performance: time and memory per package, and the time the hook adds to a transaction.
3. False positives on 1 000 to 2 000 Debian packages, and the security-update replay (criterion 2).
   For 1.0.4, the maintainer scripts and 12 856 packages of Ubuntu 22.04, 24.04, 25.04 and 26.04 were
   analysed.
4. Debian 12: build, tests and a sample of packages.
5. Arch Linux: native build, real pacman transactions and false positives. So far the Arch
   package has only been built and exercised on Ubuntu.
6. Distributor identity: replace the placeholder maintainer address.

The setup for servers with unattended upgrades is described in `docs/servers.md`.

## Files that the system runs after the installation

Until 1.0.3 this was the most important gap: a package with clean install scripts and, for example, a
systemd service that downloads and runs code was allowed. 1.0.4 reads units, hooks, jobs and login
scripts, also those that an install script puts in place, follows them to the scripts of the package,
and judges both (`README.md`). Measured on harmless test packages whose file runs a download piped to a
shell:

| The package ships | 1.0.3 | 1.0.4 |
|---|---|---|
| systemd service, drop-in for another package's service, D-Bus service, init script, logrotate script, NetworkManager dispatcher, desktop autostart, udev rule, generator, `/etc/profile.d`, `/etc/modprobe.d`, `/etc/update-motd.d`, kernel hook, initramfs hook | `allow` | CRITICAL, `block` |
| The same, when the file only calls a script of the package | `allow` | CRITICAL, `block` |
| A script that an install script runs | `allow` | CRITICAL, `block` |
| Any of these files, when the install script writes it or copies it from the package | `allow`, for cron, systemd in `/etc` and some others `prompt` | CRITICAL, `block` |
| A clean service, whose start script the install script writes or copies from a data file | `allow` | CRITICAL, `block` |
| A `preinst` that writes a script and a `postinst` that runs it | `allow` | CRITICAL, `block` |
| An upgrade that adds such code to an existing file | `allow` | CRITICAL, `block` |
| A script in `/usr/bin` that nothing in the package runs | `allow` | `allow` |

**What it still does not see:** compiled programs; scripts in Python and other languages, which are
only listed; commands whose text is known only when they run; the content of archives inside the package.
`SECURITY.md` ("Residual risks") has the complete list. For a package from outside your distribution,
read the files that the INFO finding lists before you install it.

## Other gaps, planned for 1.1

- **Sudoers files in the `sudo` packages themselves.** They are exempt from the rule that blocks
  sudo rules shipped by any other package (`FS-PATH-001`, CRITICAL). An upgrade of `sudo` that
  adds a drop-in is a warning in the `balanced` profile, whatever the drop-in grants.
- An analyzer for Python scripts that the system runs. On Ubuntu 24.04, about 200 packages ship one.
- `tmpfiles.d` rules that create files at boot, and `.pth` files of Python.
- Baselines kept by PackGuard itself instead of APT's cache.
- Policy by verified origin, using APT's signed indexes.
- File names that an unquoted glob passes to `eval`.

## Known limits

- Maintainer scripts in Python or Ruby and compiled ones cannot be analysed. PackGuard refuses
  those packages (exit 2) instead of allowing them.
- A fresh install of a package with setuid programs asks for confirmation, and blocks unattended.
- Fedora and openSUSE packages have not been tested natively.
