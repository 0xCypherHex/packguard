#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# 1.0.2: the Debian maintainer scripts move the APT hook link from
# 99packguard (read last) to 00packguard (read first) without ever leaving
# the system without an active hook, keep a disabled hook disabled, move an
# administrator's own copy out of APT's way, and clean up both names on
# removal.
#
# The shipped preinst, postinst and postrm run unmodified except for their
# path prefixes, which are rewritten into a scratch root, with the commands
# they call for the account and the configuration (getent, adduser,
# dpkg-statoverride, packguard) replaced by stubs on PATH. No root needed.
#
#   sh check_apt_hook_migration.sh <packaging/debian directory> <scratch directory>

set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <packaging/debian> <scratch>" >&2
    exit 2
fi
src="$1"
work="$2"

rm -rf "$work"
mkdir -p "$work/bin"

for stub in getent adduser dpkg-statoverride packguard; do
    printf '#!/bin/sh\nexit 0\n' > "$work/bin/$stub"
    chmod 0755 "$work/bin/$stub"
done
PATH="$work/bin:$PATH"
export PATH

failures=0
fail() {
    echo "FAIL: $*" >&2
    failures=$((failures + 1))
}

# A fresh scratch root with rewritten copies of the three scripts.
root=""
setup() {
    root="$work/root-$1"
    rm -rf "$root"
    mkdir -p "$root/etc/apt/apt.conf.d" "$root/usr/share/packguard/hooks" "$root/etc/packguard/rules.d"
    for script in preinst postinst postrm; do
        sed -e "s|/etc/apt/apt.conf.d|$root/etc/apt/apt.conf.d|g" \
            -e "s|/usr/share/packguard/hooks|$root/usr/share/packguard/hooks|g" \
            -e "s|/etc/packguard|$root/etc/packguard|g" \
            "$src/$script" > "$root/$script"
        chmod 0755 "$root/$script"
    done
}
conf="etc/apt/apt.conf.d"
new_template() { printf 'DPkg::Pre-Install-Pkgs { "/usr/bin/packguard scan-hook --apt"; };\n' > "$root/usr/share/packguard/hooks/00packguard"; }
old_template() { printf 'DPkg::Pre-Install-Pkgs { "/usr/bin/packguard scan-hook --apt"; };\n' > "$root/usr/share/packguard/hooks/99packguard"; }
link_to() { [ -L "$root/$conf/$1" ] && [ "$(readlink "$root/$conf/$1")" = "$root/usr/share/packguard/hooks/$2" ]; }
absent() { [ ! -e "$root/$conf/$1" ] && [ ! -L "$root/$conf/$1" ]; }
run() { "$root/$1" "$2" "${3:-}" >"$root/$1.out" 2>&1 || fail "$1 $2 exited $? ($(cat "$root/$1.out"))"; }

# 1. Fresh install: postinst creates 00packguard only.
setup fresh
new_template
run preinst install
run postinst configure
link_to 00packguard 00packguard || fail "fresh: 00packguard is not the link to the template"
absent 99packguard || fail "fresh: 99packguard exists"

# 2. Upgrade from 1.0.1, the normal dpkg sequence. The old link must never be
#    the only one left dangling: after preinst both exist, after the unpack
#    (old template gone, new one present) the new link works.
setup upgrade
old_template
ln -s "$root/usr/share/packguard/hooks/99packguard" "$root/$conf/99packguard"
run preinst upgrade 1.0.1-1
link_to 00packguard 00packguard || fail "upgrade: preinst did not create 00packguard"
link_to 99packguard 99packguard || fail "upgrade: preinst touched 99packguard"
rm -f "$root/usr/share/packguard/hooks/99packguard"   # the unpack
new_template
[ -e "$root/$conf/00packguard" ] || fail "upgrade: after the unpack 00packguard does not resolve"
run postinst configure 1.0.1-1
link_to 00packguard 00packguard || fail "upgrade: 00packguard is not the link to the template"
absent 99packguard || fail "upgrade: the old link 99packguard was not removed"
# Idempotent.
run postinst configure 1.0.2-1
link_to 00packguard 00packguard || fail "upgrade: a second configure changed 00packguard"

# 3. Upgrade without preinst having run (dpkg --configure of an old unpack):
#    postinst alone replaces a dangling old link.
setup dangling
new_template
ln -s "$root/usr/share/packguard/hooks/99packguard" "$root/$conf/99packguard"
run postinst configure 1.0.1-1
link_to 00packguard 00packguard || fail "dangling: 00packguard missing"
absent 99packguard || fail "dangling: 99packguard was not removed"

# 4. A disabled hook (empty file) stays disabled under the new name.
setup disabled
old_template
: > "$root/$conf/99packguard"
run preinst upgrade 1.0.1-1
absent 00packguard || fail "disabled: preinst created 00packguard"
rm -f "$root/usr/share/packguard/hooks/99packguard"
new_template
run postinst configure 1.0.1-1
[ -f "$root/$conf/00packguard" ] && [ ! -L "$root/$conf/00packguard" ] && [ ! -s "$root/$conf/00packguard" ] ||
    fail "disabled: 00packguard is not an empty regular file"
absent 99packguard || fail "disabled: the empty 99packguard was not moved"
grep -q "stays disabled" "$root/postinst.out" || fail "disabled: no notice"

# 5. A disabled hook under the new name is left alone.
setup disabled-new
new_template
: > "$root/$conf/00packguard"
run postinst configure 1.0.2-1
[ -f "$root/$conf/00packguard" ] && [ ! -s "$root/$conf/00packguard" ] || fail "disabled-new: changed"

# 6. An administrator's own copy at the old name that runs scan-hook would
#    audit last: it is renamed out of APT's way, the shipped hook takes over.
setup admin-copy
new_template
printf 'DPkg::Pre-Install-Pkgs { "/usr/bin/packguard scan-hook --apt --no-baseline"; };\n' > "$root/$conf/99packguard"
run postinst configure 1.0.1-1
[ -f "$root/$conf/99packguard.dpkg-bak" ] || fail "admin-copy: not renamed to .dpkg-bak"
absent 99packguard || fail "admin-copy: still active"
link_to 00packguard 00packguard || fail "admin-copy: 00packguard missing"
grep -q "99packguard.dpkg-bak" "$root/postinst.out" || fail "admin-copy: no warning"

# 7. Files that are not PackGuard's are left alone.
setup foreign
new_template
printf 'APT::Install-Recommends "0";\n' > "$root/$conf/99packguard"
ln -s /dev/null "$root/$conf/99packguard-other"
run postinst configure 1.0.2-1
grep -q 'Install-Recommends' "$root/$conf/99packguard" || fail "foreign: regular file changed"
setup foreign-link
new_template
ln -s /usr/share/somewhere/else "$root/$conf/99packguard"
run postinst configure 1.0.2-1
[ "$(readlink "$root/$conf/99packguard")" = /usr/share/somewhere/else ] || fail "foreign-link: changed"
grep -q "left alone" "$root/postinst.out" || fail "foreign-link: no notice"

# 8. Removal cleans up both names; purge too.
setup remove
new_template
ln -s "$root/usr/share/packguard/hooks/00packguard" "$root/$conf/00packguard"
ln -s "$root/usr/share/packguard/hooks/99packguard" "$root/$conf/99packguard"
run postrm remove
absent 00packguard || fail "remove: 00packguard left"
absent 99packguard || fail "remove: 99packguard left"
setup remove-admin
new_template
printf 'DPkg::Pre-Install-Pkgs { "/usr/bin/packguard scan-hook --apt"; };\n' > "$root/$conf/00packguard"
: > "$root/$conf/99packguard"
run postrm purge
[ -f "$root/$conf/00packguard.dpkg-bak" ] || fail "remove-admin: own copy not renamed"
[ -f "$root/$conf/99packguard" ] || fail "remove-admin: the empty file was removed"

# 9. A failed unpack after preinst: postrm abort-upgrade removes the new link
#    while its template does not exist, and keeps it otherwise.
setup abort
old_template
ln -s "$root/usr/share/packguard/hooks/99packguard" "$root/$conf/99packguard"
run preinst upgrade 1.0.1-1
run postrm abort-upgrade 1.0.1-1
absent 00packguard || fail "abort: the dangling new link was left"
link_to 99packguard 99packguard || fail "abort: the old link was touched"
setup abort-kept
new_template
ln -s "$root/usr/share/packguard/hooks/00packguard" "$root/$conf/00packguard"
run postrm abort-upgrade 1.0.3-1
link_to 00packguard 00packguard || fail "abort-kept: a working link was removed"

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed" >&2
    exit 1
fi
echo "APT hook migration: 9 scenarios passed"
