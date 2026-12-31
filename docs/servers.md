<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# Servers with unattended upgrades

This guide sets up a Debian or Ubuntu server on which `unattended-upgrades` installs security
updates and PackGuard audits every one of them with nobody at the terminal. It applies to
PackGuard 1.0.4. The settings were tested on Debian 13 with real security updates.

## Why a server needs a setup

Without a terminal, PackGuard cannot ask, so a verdict of `prompt` becomes `block`. Many ordinary
packages do not pass when they are scanned on their own: those with a setuid program (`sudo`,
`passwd`), and those whose install scripts change something that matters for security (`exim4-base`,
`grub-pc`, `mariadb-server`, `squid`). Of 170 common server packages of Ubuntu 24.04, 35 do not.
Their security updates would stop.

An **upgrade** is different: PackGuard compares the new version with the installed one, and what both
have in common does not count. Of those 35 packages, 25 have had an update since the release, and 24
of them pass when they are compared with the release version. For that PackGuard needs the package file
of the installed version, and it only trusts the copy in APT's cache (`/var/cache/apt/archives`). By
default nothing keeps that copy. So the setup is: **keep the package files, and fetch once those of
what is already installed.**

## 1. Settings

Create `/etc/apt/apt.conf.d/90packguard-server`:

```text
// Keep the package files of what gets installed: PackGuard compares the next
// version with them.
Binary::apt::APT::Keep-Downloaded-Packages "true";
Unattended-Upgrade::Keep-Debs-After-Install "true";
// Refresh the package lists every day; without this, new updates are not seen.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
```

| Setting | Why |
|---|---|
| `Binary::apt::APT::Keep-Downloaded-Packages` | The `apt` command deletes package files after installing them; `apt-get` does not |
| `Unattended-Upgrade::Keep-Debs-After-Install` | `unattended-upgrades` deletes the files of the packages it installs, also those that were there before |
| `APT::Periodic::Update-Package-Lists` | It is `0` when no file sets it |

**Do not clean the cache.** `apt-get clean`, `apt-get autoclean` and
`APT::Periodic::AutocleanInterval` delete exactly the files PackGuard needs: `autoclean` removes a
version once the archive has a newer one, which is when its update arrives. Check that no file sets
them: `apt-config dump | grep -i clean`. The cache grows by the size of the updates; delete old
versions by hand when you need the space, and keep the installed ones.

**Turn off offline updates of PackageKit** where it is installed (`systemctl mask packagekit`): they
run during the boot, without a terminal.

## 2. Fill the cache once

The settings only keep what is installed from now on. Bring the system up to date first: with an
update pending, APT would download the new version, which is of no use here.

```sh
sudo apt-get update
sudo apt-get dist-upgrade
```

Then download the package files of everything that is installed. `--download-only` installs nothing.
It takes some hundred megabytes on a small server.

```sh
sudo apt-get install --reinstall --download-only $(dpkg-query -W -f '${binary:Package}\n')
```

Do not limit this to the packages with setuid programs: most of the packages that need it have none.

Check what is still missing. A package installed from a local file, or no longer in the archive, has
to be copied to the cache by hand (see below).

```sh
dpkg-query -W -f '${Package}_${Version}_${Architecture}.deb\n' | sed 's/:/%3a/' |
    while read -r file; do
        [ -e "/var/cache/apt/archives/$file" ] || echo "missing: $file"
    done
```

## 3. Test it

```sh
apt-config dump DPkg::Pre-Install-Pkgs   # PackGuard's command is the first one
sudo unattended-upgrade --dry-run -v     # a rehearsal: installs nothing, but runs the hook
```

The hook writes one line per package. In a real run they are in
`/var/log/unattended-upgrades/unattended-upgrades-dpkg.log`. Each package appears twice, because
`unattended-upgrades` runs the hook twice:

| Line | Meaning |
|---|---|
| `ALLOW … compared with the installed version …` | As intended |
| `ALLOW … full scan (…)` | There was no file to compare with; the reason is in brackets. Harmless here, but a package with setuid programs would have been blocked |
| `BLOCK …` | The transaction was stopped and nothing of it was installed. The report follows |

**Read the log, not the state of the unit.** `systemctl start apt-daily-upgrade.service` can return
early while `libc6` is replaced, and `systemctl show` forgets the result of a unit that is no longer
loaded: use `journalctl -u apt-daily-upgrade.service`. The messages of `unattended-upgrades` are
translated when `LANGUAGE` is set, also under `LC_ALL=C`.

## 4. When an update is blocked

1. Read the report in the log, or scan the file yourself:
   `packguard scan /var/cache/apt/archives/FILE.deb`.
2. **If the reason is only a missing comparison** (`full scan`), review the update and install it from
   a terminal: `sudo apt-get install PACKAGE`, then answer the question. From then on its file is in
   the cache.
3. **If the new version adds the finding**, do not install it before you know why it is there.

Do not use the allowlist to get security updates through. An entry is valid for one exact file, so it
expires with every rebuild. It is the right tool for a finding you reviewed in a package that does not
change (`docs/allowlist.md`).

**A blocked update holds up others.** `apt-get` installs nothing of the transaction.
`unattended-upgrades` works in small steps and ends at the one that is blocked: what it installed
before stays, the rest waits, and the next run can end at the same package. To let the others through
while you review it, put it on hold: `sudo apt-mark hold PACKAGE`, and `sudo apt-mark unhold PACKAGE`
afterwards. Watch the log, or have it mailed with `Unattended-Upgrade::Mail`.

## 5. Updates of PackGuard itself

When you install PackGuard from a package file you built, APT does not keep a copy. The next version
would be scanned without a comparison and ask about its own hook (AST-PERSIST-008). Put the file in the
cache under APT's name for it, right after installing it:

```sh
sudo apt-get install ./packguard_1.0.4-1_amd64.deb
sudo install -o root -g root -m 0644 packguard_1.0.4-1_amd64.deb /var/cache/apt/archives/
```

PackGuard only uses the copy when it is owned by root, nobody else can write to it, and it is exactly
the installed package, version and architecture.

## 6. Backups

`apt purge packguard` removes `/etc/packguard/policy.toml` and `/etc/packguard/allowlist.toml`, and
dpkg also deletes copies next to them, such as `allowlist.toml.bak` or `allowlist.toml.dpkg-dist`. Your
rule packs in `rules.d` stay. **Keep a copy outside `/etc/packguard`:**

```sh
sudo cp -a /etc/packguard /root/packguard-config-$(date +%F)
```

After a purge and a new installation, copy the files back and check them with
`packguard verify-policy /etc/packguard/policy.toml`, `packguard verify-allowlist
/etc/packguard/allowlist.toml` and `packguard verify-rules`. Without your allowlist, a package you had
approved is blocked again.
