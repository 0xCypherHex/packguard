// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Filesystem, capability and supply-chain analyzer. Runs inside the
// static-analysis worker (Worker B) after the ELF analyzer, over the
// PackageManifest (modes, owners, decoded file capabilities) and - where
// content matters - over blobs whose size and SHA-256 are verified first.
//
// Filesystem (installed payload only: data.tar of a .deb, the payload of a
// .pkg.tar.* without its top-level metadata files):
//
//   FS-PERM-001  high / critical  setuid (04000) / setgid (02000) regular
//                                 files; critical for weakly hardened ELF
//                                 files, group/world-writable ones and
//                                 unusual locations (outside bin/sbin/lib/
//                                 libexec/opt trees, hidden components)
//   FS-PERM-002  high             world-writable files; world-writable
//                                 directories without the sticky bit
//   FS-PERM-003  medium / high    executables and /etc entries owned by a
//                                 non-root user, or by a group that is not a
//                                 static system group (high for regular
//                                 user IDs >= 1000 and group-writable files)
//   FS-PATH-001  high / critical  files dropped into /etc/ld.so.preload,
//                                 /etc/sudoers*, /etc/apt/apt.conf.d/
//                                 (command hooks), /etc/pacman.d/hooks/,
//                                 /etc/cron*, /var/spool/cron, /etc/pam.d/,
//                                 /root/.ssh/, /home/; since 1.0.4 also what
//                                 the files the system runs by itself do
//                                 (units, udev and modprobe rules, cron and
//                                 logrotate jobs, boot, kernel, network and
//                                 login hooks, and the package's scripts they
//                                 call): see autorun.hpp
//   FS-CAP-001   high / critical  security.capability xattrs (decoded by
//                                 Worker A); critical for root-equivalent
//                                 capabilities (CAP_SYS_ADMIN, CAP_SETUID,
//                                 CAP_SETGID, CAP_DAC_OVERRIDE,
//                                 CAP_SYS_PTRACE, CAP_SYS_MODULE, ...)
//
// Supply chain:
//
//   SUP-SRC-001  medium / high    PKGBUILD source=() entries fetched over
//                                 plaintext http/ftp, from raw IP addresses
//                                 or URL shorteners, or remote non-VCS
//                                 sources whose checksum is SKIP without a
//                                 PGP signature
//   SUP-META-001 high             a package that is not part of the family
//                                 of libc6, glibc, sudo, openssh-server,
//                                 systemd, apt, pacman, dpkg or bash and
//                                 declares Replaces / Provides / Conflicts
//                                 on it (Debian control, .PKGINFO, PKGBUILD)
//                                 without an upper version bound
//
// Calibration (distribution packages must stay quiet): a package's own
// service files are expected - a cron job or apt hook whose name relates to
// the package name, whose content runs a program the package ships, or that
// links into the package is not reported unless its content downloads or
// pipes code into a shell; PAM files are reported when they replace a core
// stack from outside the owning packages or use pam_exec, foreign module
// paths or "auth sufficient pam_permit.so"; packages of the owning family
// (sudo for /etc/sudoers, cron implementations for /etc/crontab, ...) are
// exempt; static system groups (gid <= 100, e.g. shadow, tty, mail, games)
// on setgid helpers are normal.
//
// Digest binding: findings about a regular file carry that member's SHA-256;
// findings about directories, links and package metadata (SUP-META-001)
// carry the artifact digest. SUP-SRC-001 is bound to the PKGBUILD member.
// Output is bounded by FindingBudget (kMaxFsFindings in total).
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/analyzers/ast_analyzer.hpp>
#include <packguard/analyzers/bash_ast.hpp>
#include <packguard/analyzers/container_analyzer.hpp>
#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/analyzers/perl_lexer.hpp>
#include <packguard/analyzers/shell_model.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/core/result.hpp>
#include <packguard/ingestion/manifest.hpp>

namespace packguard::analyzers {

inline constexpr std::string_view kRuleFsSetuid = "FS-PERM-001";
inline constexpr std::string_view kRuleFsWorldWritable = "FS-PERM-002";
inline constexpr std::string_view kRuleFsOwnership = "FS-PERM-003";
inline constexpr std::string_view kRuleFsSensitivePath = "FS-PATH-001";
inline constexpr std::string_view kRuleFsCapability = "FS-CAP-001";
inline constexpr std::string_view kRuleSupplySource = "SUP-SRC-001";
inline constexpr std::string_view kRuleSupplyMetadata = "SUP-META-001";

inline constexpr std::size_t kFsRuleCount = 7;
inline constexpr std::size_t kMaxFsFindingsPerRule = 140;
inline constexpr std::size_t kMaxFsFindings = 1024;
static_assert(kFsRuleCount * kMaxFsFindingsPerRule <= kMaxFsFindings);
static_assert(kMaxFsFindingsPerRule <= kMaxFindingsPerRule);

// Configuration files at sensitive paths larger than this are judged by
// path alone (their content is not inspected).
inline constexpr std::size_t kMaxInspectedConfigBytes = std::size_t{1} * 1024U * 1024U;

// Capabilities that are equivalent to root (FS-CAP-001 critical).
inline constexpr std::uint64_t kRootEquivalentCapabilities =
    (std::uint64_t{1} << 0U) |   // cap_chown
    (std::uint64_t{1} << 1U) |   // cap_dac_override
    (std::uint64_t{1} << 2U) |   // cap_dac_read_search
    (std::uint64_t{1} << 3U) |   // cap_fowner
    (std::uint64_t{1} << 6U) |   // cap_setgid
    (std::uint64_t{1} << 7U) |   // cap_setuid
    (std::uint64_t{1} << 8U) |   // cap_setpcap
    (std::uint64_t{1} << 16U) |  // cap_sys_module
    (std::uint64_t{1} << 17U) |  // cap_sys_rawio
    (std::uint64_t{1} << 19U) |  // cap_sys_ptrace
    (std::uint64_t{1} << 21U) |  // cap_sys_admin
    (std::uint64_t{1} << 31U) |  // cap_setfcap
    (std::uint64_t{1} << 39U);   // cap_bpf

struct FsAnalysisOptions {
  // Per-entry ELF facts from analyze_elfs(); weakly hardened setuid/setgid
  // ELF files raise FS-PERM-001 to critical. May be null.
  const std::map<std::uint32_t, ElfSummary>* elf_summaries{nullptr};
  // 1.0.4: the compiled rule pack, for the declarative rules that also apply
  // to files the system runs after the installation. Null: built-ins only.
  const CompiledRulePack* rules{nullptr};
  bash::ParseLimits parse_limits;
  shell::ModelLimits model_limits;
  perl::Limits perl_limits;
};

struct FsAnalysis {
  std::vector<Finding> findings;  // bounded by kMaxFsFindings
};

// Fails (InternalProtocol) only when a blob it reads does not match the
// manifest.
[[nodiscard]] Result<FsAnalysis> analyze_filesystem(const ingestion::PackageManifest& manifest,
                                                    BlobSource& blobs,
                                                    const FsAnalysisOptions& options);

// --- Helpers exposed for tests ----------------------------------------------------

// One package relationship ("sudo", "<<", "1.9"), from a Debian control
// field, a .PKGINFO line or a PKGBUILD array element.
struct PackageRelation {
  std::string field;    // "Replaces", "Provides", "Conflicts"
  std::string name;     // lower-case package name
  std::string op;       // "", "<<", "<=", "=", ">=", ">>", "<", ">"
  std::string version;  // empty when unversioned
  std::uint32_t line{0};

  friend bool operator==(const PackageRelation&, const PackageRelation&) = default;
};

// Replaces/Provides/Conflicts of the first stanza of a Debian control file
// (folded continuation lines included).
[[nodiscard]] std::vector<PackageRelation> debian_relations(std::string_view control);
// replaces/provides/conflict lines of a .PKGINFO file.
[[nodiscard]] std::vector<PackageRelation> pkginfo_relations(std::string_view pkginfo);
// "sudo>=1.9" / "glibc" as written in .PKGINFO and PKGBUILD arrays.
[[nodiscard]] PackageRelation arch_relation(std::string_view field, std::string_view text);

// True when `declaring` belongs to the family of the core package `core`
// (the package itself, forks and splits such as sudo-ldap, systemd-git,
// libc6.1, glibc-eac, bash-static).
[[nodiscard]] bool same_package_family(std::string_view declaring, std::string_view core);

// True when the relation can only match versions older than the current
// one (<<, <, <= with a version): the usual split/rename bookkeeping.
[[nodiscard]] bool historical_relation(const PackageRelation& relation) noexcept;

// True when a configuration file name (cron job, apt hook, PAM service)
// relates to the package name: "listchanges" vs "apt-listchanges",
// "20listchanges", "php" vs "php8.2-common", "gdm-password" vs "gdm3".
[[nodiscard]] bool name_relates_to_package(std::string_view file_name, std::string_view package);

// A PKGBUILD source=() entry: "[name::][vcs+]scheme://host/path[#fragment]".
struct SourceEntry {
  std::string text;       // as evaluated
  std::string file_name;  // local name (after "::", else the last URL path component)
  std::string scheme;     // lower-case, "" for local files
  std::string host;       // lower-case, without user info and port; "" when unknown
  bool vcs{false};
};
[[nodiscard]] SourceEntry parse_source_entry(std::string_view text);
// IPv4 (also shortened or integer forms such as 3232235777) and IPv6 literals.
[[nodiscard]] bool is_ip_literal_host(std::string_view host) noexcept;
[[nodiscard]] bool is_url_shortener(std::string_view host) noexcept;

}  // namespace packguard::analyzers
