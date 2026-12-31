# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# RPM package for PackGuard (Fedora, openSUSE Tumbleweed).
#
#     cp packguard-v1.0.4.tar.gz ~/rpmbuild/SOURCES/
#     rpmbuild -ba packaging/rpm/packguard.spec
#
# RPM-based systems use neither APT nor pacman: PackGuard audits packages on
# demand there (scan, scan-pkgbuild, diff), for example on mirrors or in CI;
# the hook templates are installed for reference only. Compiler flags come
# from %%optflags and %%build_ldflags (-O2, -fstack-protector-strong,
# -fstack-clash-protection, -fcf-protection, -Wl,-z,relro,-z,now);
# PackGuard's own hardening adds -D_FORTIFY_SOURCE=3, -D_GLIBCXX_ASSERTIONS,
# PIE and noexecstack.

%bcond_without check

Name:           packguard
Version:        1.0.4
Release:        1%{?dist}
Summary:        Pre-installation package security auditor
# PackGuard is GPL-3.0-or-later; the vendored tree-sitter Bash grammar is MIT.
License:        GPL-3.0-or-later AND MIT
Source0:        %{name}-v%{version}.tar.gz
ExclusiveOS:    linux

BuildRequires:  cmake >= 3.22
BuildRequires:  gcc-c++
BuildRequires:  pkgconfig
BuildRequires:  pkgconfig(openssl) >= 3.0
BuildRequires:  cmake(nlohmann_json) >= 3.10
BuildRequires:  pkgconfig(tomlplusplus) >= 3.0
BuildRequires:  cmake(CLI11) >= 2.0
BuildRequires:  pkgconfig(libarchive) >= 3.6
BuildRequires:  pkgconfig(libseccomp) >= 2.5
BuildRequires:  pkgconfig(tree-sitter) >= 0.20
BuildRequires:  pkgconfig(libpcre2-8) >= 10.34
BuildRequires:  pkgconfig(libelf) >= 0.176
%if %{with check}
BuildRequires:  cmake(Catch2) >= 3
%endif
%if 0%{?suse_version}
BuildRequires:  ninja
BuildRequires:  linux-glibc-devel
Requires(pre):  shadow
%else
BuildRequires:  ninja-build
BuildRequires:  kernel-headers
BuildRequires:  systemd-rpm-macros
Requires(pre):  shadow-utils
%endif

%description
PackGuard audits Debian packages, Arch Linux packages and PKGBUILDs for
security problems before they are installed: install-time shell and Perl
scripts (statically deobfuscated), ELF hardening, setuid bits, file
capabilities, archive tricks and package metadata, and what a new version
adds to a trusted one. Untrusted content is parsed only by unprivileged
workers confined with namespaces, Landlock, seccomp and resource limits;
anything that cannot be analysed completely fails closed.

%prep
%autosetup -n %{name}-%{version}

%build
# CMAKE_<LANG>_FLAGS_RELEASE is reduced to -DNDEBUG so that the optimisation
# level is the distribution's. The tree-sitter Bash grammar is the vendored,
# verified v0.23.3 (the parser-differential checks are calibrated against
# it). -Werror is off, as for any distribution build.
%cmake -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_CXX_FLAGS_RELEASE=-DNDEBUG \
    -DCMAKE_C_FLAGS_RELEASE=-DNDEBUG \
    -DPACKGUARD_ENABLE_HARDENING=ON \
    -DPACKGUARD_WARNINGS_AS_ERRORS=OFF \
    -DPACKGUARD_TREE_SITTER_BASH=VENDORED \
    -DPACKGUARD_INSTALL_DOCS=OFF \
    -DPACKGUARD_INSTALL_PACMAN_HOOK=OFF \
    -DPACKGUARD_BUILD_TESTS=%{?with_check:ON}%{!?with_check:OFF}
%cmake_build

%install
%cmake_install
install -D -p -m 0644 packaging/rpm/sysusers.d/packguard.conf %{buildroot}%{_sysusersdir}/packguard.conf
install -D -p -m 0644 third_party/tree-sitter-bash/LICENSE tree-sitter-bash.LICENSE

%if %{with check}
%check
%ctest
%endif

%pre
# The account the sandboxed workers run as. rpm >= 4.19 also creates it from
# the sysusers.d file; both paths are idempotent.
getent group _packguard >/dev/null || groupadd -r _packguard
getent passwd _packguard >/dev/null || \
    useradd -r -g _packguard -d / -s /sbin/nologin -c "PackGuard sandbox worker" _packguard
exit 0

%files
%license COPYING tree-sitter-bash.LICENSE
%doc README.md SECURITY.md CHANGELOG.md docs examples
%{_bindir}/packguard
%dir %{_sysconfdir}/packguard
%config(noreplace) %attr(0640,root,_packguard) %{_sysconfdir}/packguard/policy.toml
%config(noreplace) %attr(0640,root,_packguard) %{_sysconfdir}/packguard/allowlist.toml
%dir %attr(0750,root,_packguard) %{_sysconfdir}/packguard/rules.d
%{_datadir}/packguard/
%{_mandir}/man1/packguard.1*
%{_mandir}/man5/packguard-policy.5*
%{_mandir}/man5/packguard-rules.5*
%{_datadir}/bash-completion/completions/packguard
%{_datadir}/zsh/site-functions/_packguard
%{_datadir}/fish/vendor_completions.d/packguard.fish
%{_sysusersdir}/packguard.conf

%changelog
* Wed Dec 30 2026 PackGuard Contributors <packguard@example.org> - 1.0.4-1
- Security: the files that the system runs after the installation (systemd
  units, udev rules, cron jobs, login, boot and kernel hooks, ...) and the
  scripts of the package that they or an install script run are analysed, and
  so is what an install script writes and runs or puts in such a place;
  downloads are followed to the command that executes them; constructs that
  could hide commands in install scripts are read or refused.
- Shell syntax that used to fail closed is analysed. No interface changed.

* Sun Dec 27 2026 PackGuard Contributors <packguard@example.org> - 1.0.3-1
- Shell analyzer: a glob inside a plain word of a [ ... ] test
  ([ -f /etc/rc0.d/K[0-9][0-9]name ]) no longer makes the script
  unanalysable (it failed closed with exit 2), and an eval inside a for
  loop over literal words is analysed for each value instead of being
  reported as computed text (AST-OBF-002). No interface changed.
* Tue Dec 15 2026 PackGuard Contributors <packguard@example.org> - 1.0.2-1
- Security (Debian/APT integration): the APT hook is linked as
  /etc/apt/apt.conf.d/00packguard so that it runs before the other
  DPkg::Pre-Install-Pkgs commands (dpkg-preconfigure executed debconf
  config scripts before the audit), and scan-hook --apt refuses a
  transaction in which another command runs first. The RPM package ships
  no APT hook link; its behaviour is otherwise unchanged.

* Tue Dec 15 2026 PackGuard Contributors <packguard@example.org> - 1.0.1-1
- Release 1.0.1: calibration against a 239-package field sweep; exit and
  error codes, rule identifiers, report schema 1.0, configuration formats
  and policy keys unchanged, no new dependencies.
- Analyzers: C1 one AST-OBF-004 per literal with wrapped base64/base32 blocks
  joined (compression header named); C2 same-directory own renames are
  inert; C3 instances of shipped template units are the package's own; C4
  drop-ins for shipped units are INFO (/run) or LOW (/etc); C5 /etc files
  run by the declarative loader nft are INFO; C6 setuid under /usr/local is
  CRITICAL.
- Default rule pack: R1 AST-SEC-013 and R2 AST-SEC-022 cover
  dpkg-statoverride --add with setuid/setgid modes; R3 AST-SEC-015 no longer
  duplicates AST-SEC-014.
- Scoring: S1 per-rule diminishing returns (0.5^(k-1)); thresholds,
  severities, exit codes and prompt -> block escalation unchanged.
- The test suite never reads the build host's /etc/packguard (172 CLI tests
  failed when built unprivileged on a host with PackGuard installed).
- Calibration regression suite (34 fixtures, 41 tests); site examples under
  /usr/share/doc/packguard/examples; CHANGELOG.md and docs/ guides.

* Sun Nov 29 2026 PackGuard Contributors <packguard@example.org> - 1.0.0-1
- Release 1.0.0: report schema 1.0 and rule identifiers frozen.
