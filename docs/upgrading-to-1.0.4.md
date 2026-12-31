<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- Copyright (C) 2026 PackGuard Contributors -->

# Upgrading from 1.0.3 to 1.0.4

PackGuard 1.0.4 is a security release. It reads the files that the system runs after the
installation, and it closes ways to hide commands in install scripts. These stay as they were: exit
codes, error codes, rule identifiers, report schema 1.0, policy, allowlist and rule-pack files, policy
keys and the hooks. `CHANGELOG.md` has the details.

**In short.** Upgrade as usual; there is nothing to configure. Some packages get a result they did not
have before. The next section says which and what to do.

## What you will see

| What | Verdict (`balanced`) | Meaning |
|---|---|---|
| `FS-PATH-001` INFO, "N files that the system runs were not analysed" | no effect | The package ships a service, hook or job in Python or another language that PackGuard does not read. The note lists the files. Of the packages that ship such files at all, about one in eight gets it |
| `DIFF-PERSIST-001` LOW, "… changed its content" | no effect (`warn` in `strict`) | An update changed a unit, a hook or a job. A few percent of the updates do |
| `FS-PATH-001` HIGH or CRITICAL, "[run by …]" | `prompt` or `block` | A file that the system or an install script runs does something that would be refused in an install script. Read the file the finding names. That is the install script itself when it writes the file |
| Packages that used to fail with exit 2 and "shell syntax could not be analysed" | the normal verdict | samba, cryptsetup, libvirt-daemon-system, spamassassin and others are analysed now |

**Official packages with new findings.** Of 2 905 Ubuntu 24.04 packages, these change the result. They
do what the finding says, by design, so decide whether you want it:

| Package | Finding |
|---|---|
| `epoptes-client`, `obs-worker`, `open-infrastructure-system-config`, `openrocket`, `rear` | CRITICAL: a service, a hook or an install script opens a remote shell, or downloads code and runs it |
| `dropbear-initramfs`, `oar-common`, `oar-server` | HIGH: changes SSH keys or the startup files of an account |
| `man-db` | HIGH (`AST-SEC-013`): its `postinst` makes `man` setuid when `man-db/install-setuid` is set. That is off by default |
| `mailman3-web` | HIGH (`AST-OBF-002`): its `postinst` runs Python code that it puts together with the administrator's name and password |
| `budgie-desktop-environment`, `byobu`, `dbconfig-common` | MEDIUM, `warn`: a login script edits the user's startup files; shell code that cannot be analysed |

Ubuntu 25.04 and 26.04 add none to this list, and 22.04 adds `dracut-core`, `lmod` and
`opennebula-context`.

**An upgrade of an installed package is not affected** when APT's cache still has the installed version:
the finding is in both versions and does not count (`docs/servers.md`). Otherwise, and for a new
installation, answer the question, or add an allowlist entry for the digest the report prints
(`docs/allowlist.md`). A CRITICAL finding is never asked about: it needs the entry.

An entry for a finding with `[run by …]` is pinned to the file that holds the code. It keeps working
when the unit changes, and expires when that file does.

## Checklist

1. **Check what you have:** `packguard --version` prints `packguard 1.0.3`. From 1.0.1 or older, read
   `docs/upgrading-to-1.0.2.md` first.
2. **Build the package on the release you install it on** (README, "Distribution packages").
3. **Put the package file of the installed version in APT's cache**, if you installed it from a local
   file. The installed 1.0.3 then compares the two and has nothing to ask. Without it, PackGuard scans
   1.0.4 in full and asks about its own hook (three `AST-PERSIST-008` HIGH findings; `block`
   unattended).

   ```sh
   sudo install -o root -g root -m 0644 packguard_1.0.3-1_amd64.deb /var/cache/apt/archives/
   ```

4. **Upgrade:** `sudo apt-get install ./packguard_1.0.4-1_amd64.deb`, and keep a copy of this file in
   the cache in the same way.
5. **Check the result.**

   ```sh
   packguard --version                       # packguard 1.0.4
   packguard verify-policy /etc/packguard/policy.toml
   apt-config dump DPkg::Pre-Install-Pkgs    # PackGuard is the first entry
   ```

6. **Scan again what you installed from outside your distribution.** Versions up to 1.0.3 could be
   deceived by a script written for the purpose, and did not read services and jobs:
   `packguard scan FILE`.

## Time

PackGuard reads more, so it takes longer. Of 2 873 packages of Ubuntu 24.04, half take 36 ms or less
(1.0.3: 30 ms), and 99 in 100 take 0.6 s or less (0.3 s); all together take 53 % longer. A package with
very large shell scripts takes seconds: `rkhunter`, the slowest one, 11 s, the next one 4 s. If a scan on
a very slow computer ends with a timeout, raise `worker_timeout_sec` in the policy.

## `/etc/packguard/policy.toml`

The shipped policy file is byte-for-byte identical to 1.0.3, so the upgrade raises no conffile
prompt.

## Downgrading to 1.0.3

`sudo apt-get install --allow-downgrades ./packguard_1.0.3-1_amd64.deb` works like any other downgrade.
Allowlist entries for `[run by …]` findings do no harm in 1.0.3; they match nothing.
