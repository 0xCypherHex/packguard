// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// ELF binary hardening analyzer. Runs inside the static-analysis worker
// (Worker B) over every PackageManifest::elf_candidates entry, reading the
// blob read-only and verifying its size and SHA-256 against the manifest
// BEFORE any parsing.
//
//   ELF-HARD-001     medium / high*   executable stack (PT_GNU_STACK with
//                                     PF_X, or no PT_GNU_STACK in a
//                                     dynamically linked object, which glibc
//                                     treats as an executable stack) or a
//                                     writable+executable PT_LOAD
//   ELF-HARD-002     high / critical* DT_RPATH / DT_RUNPATH entries that are
//                                     empty, relative, in world-writable
//                                     directories (/tmp, /var/tmp, /dev/shm,
//                                     /run/lock, /home, ...), including
//                                     $ORIGIN/.. paths that resolve there; a
//                                     PT_INTERP loader in such a location
//   ELF-HARD-003     low / medium*    no PIE (ET_EXEC userland executable), no
//                                     PT_GNU_RELRO in a dynamic object, and -
//                                     for privileged executables - no BIND_NOW
//   ELF-PACK-001     high             packer: UPX markers (l_info after the
//                                     program headers, PackHeader trailer,
//                                     UPX0/UPX1 sections) or a writable+
//                                     executable segment with Shannon entropy
//                                     above 7.4 bits/byte (also a read-only
//                                     executable segment when the layout is a
//                                     packer's: ET_DYN without PT_DYNAMIC, or
//                                     a decompression arena)
//   ELF-MALFORM-001  high             truncated or inconsistent headers,
//                                     segments beyond the end of the file,
//                                     duplicated PT_DYNAMIC/PT_INTERP, any
//                                     disagreement between libelf and the
//                                     analyzer's own header parser, and - for
//                                     Linux userland objects - layouts the
//                                     kernel or ld.so reject (page-incongruent
//                                     PT_LOAD, odd alignment, > 64 KiB of
//                                     program headers)
//
//   * the higher severity applies to privileged files: setuid/setgid bits or
//     a file capability (security.capability xattr) on the member.
//
// Parsing. libelf (elfutils) parses every object through elf_memory() over a
// bounded buffer owned by an RAII handle (no file descriptors, no mmap). An
// independent bounded parser validates the ELF header, program header table
// and section header table geometry first, and libelf must agree with it on
// every field the rules use: a parser differential is ELF-MALFORM-001, the
// same defence Phase 3 applies to the shell grammar.
//
// Objects up to the image budget (derived from the worker's RLIMIT_AS) are
// parsed in place. Larger objects are parsed from a *condensed image*: the
// ELF header, the program header table and the PT_DYNAMIC/PT_NOTE segments
// copied into a small buffer with their offsets rebased. Program-header
// driven checks are identical in both modes; the section header table of a
// condensed object is bounds-checked arithmetically but its section names are
// not inspected (UPX is still found through its l_info/PackHeader markers).
//
// Calibration (real distribution content must stay quiet):
//   * hardening rules apply only to Linux userland objects: strong markers
//     (PT_INTERP, DT_NEEDED/DT_SONAME, a GNU ABI-tag or Go build-id note)
//     always count; weak ones (ELFOSABI_GNU, GNU stack/RELRO headers on the
//     package's own architecture) only for a layout the kernel would load
//     (page-congruent segments, fixed-address executables above
//     vm.mmap_min_addr), because firmware built with Linux toolchains carries
//     them too. Hash tables alone never count (OpenSBI has them). Kernel modules and object files
//     (ET_REL), firmware and boot images, separate debug info under /usr/lib/debug and objects for
//     a foreign architecture are only checked for malformation;
//   * Go binaries are exempt from ELF-HARD-003 (non-PIE static linking is the
//     toolchain default and the code is memory safe); Rust binaries are PIE
//     with full RELRO by default and need no exemption;
//   * missing BIND_NOW is the Debian default for unprivileged programs and is
//     only reported for privileged executables;
//   * unprivileged ELF-HARD-003 findings carry score_weight 0.2, so they are
//     reported but never move the verdict by sheer count;
//   * the entropy heuristic ignores files under /lib/firmware.
//
// Output is bounded (FindingBudget): at most kMaxElfFindingsPerRule findings
// per rule, kMaxElfFindings in total, most severe kept first. Findings are
// bound to the member digest (entry.sha256), so a hash-pinned allowlist
// entry follows the binary across package rebuilds and stops applying when
// the binary changes.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/analyzers/container_analyzer.hpp>
#include <packguard/analyzers/elf_summary.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/core/result.hpp>
#include <packguard/core/sha256.hpp>
#include <packguard/ingestion/manifest.hpp>

namespace packguard::analyzers {

inline constexpr std::string_view kRuleElfExecStack = "ELF-HARD-001";
inline constexpr std::string_view kRuleElfSearchPath = "ELF-HARD-002";
inline constexpr std::string_view kRuleElfRelocation = "ELF-HARD-003";
inline constexpr std::string_view kRuleElfPacker = "ELF-PACK-001";
inline constexpr std::string_view kRuleElfMalformed = "ELF-MALFORM-001";

inline constexpr std::size_t kElfRuleCount = 5;
inline constexpr std::size_t kMaxElfFindingsPerRule = 200;
inline constexpr std::size_t kMaxElfFindings = 1024;
static_assert(kElfRuleCount * kMaxElfFindingsPerRule <= kMaxElfFindings);
static_assert(kMaxElfFindingsPerRule <= kMaxFindingsPerRule);

inline constexpr std::uint64_t kDefaultElfImageBytes = std::uint64_t{256} * 1024U * 1024U;
inline constexpr std::uint64_t kMinElfImageBytes = 4096;
inline constexpr double kPackerEntropyThreshold = 7.4;
inline constexpr std::size_t kPackerMinSegmentBytes = 1024;
inline constexpr std::size_t kMaxElfDynamicBytes = std::size_t{1} * 1024U * 1024U;
inline constexpr std::size_t kMaxElfNoteBytes = std::size_t{1} * 1024U * 1024U;
inline constexpr std::size_t kMaxElfStringBytes = 4096;
// libelf allocates a descriptor per section up front; this bounds that allocation.
inline constexpr std::uint64_t kMaxElfSections = 1U << 18U;
inline constexpr double kUnprivilegedHygieneWeight = 0.2;

// ElfObjectKind, ElfWeakness and ElfSummaryRecord: packguard/analyzers/elf_summary.hpp.

// Per-object facts consumed by the filesystem analyzer (FS-PERM-001 is
// critical when a setuid/setgid ELF is weakly hardened).
struct ElfSummary {
  ElfObjectKind kind{ElfObjectKind::Malformed};
  bool userland{false};  // the hardening rules were applied
  bool go{false};
  std::vector<std::string> weaknesses;  // "executable stack", "no PIE", ...
  std::uint32_t weakness_bits{0};       // the same weaknesses as ElfWeakness bits (Phase 4C)

  // Records a weakness as text (one entry per occurrence, as in Phase 4A)
  // and as a bit.
  void add(ElfWeakness weakness) {
    weakness_bits |= bit(weakness);
    weaknesses.emplace_back(to_string(weakness));
  }

  [[nodiscard]] bool weak() const noexcept {
    return kind == ElfObjectKind::Malformed || !weaknesses.empty();
  }
};

// The record the static-analysis worker sends to the supervisor for the
// elf_candidates entry `entry_index`.
[[nodiscard]] ElfSummaryRecord to_record(std::uint32_t entry_index, const ElfSummary& summary);

// Supervisor-side consistency check of a record received from the worker
// for `entry` (the elf_candidates entry it names): the classification, the
// userland flag and the weakness bits must be a combination the analyzer can
// produce (hardening weaknesses only for userland objects, "no PIE" only for
// ET_EXEC executables, "no BIND_NOW" only for privileged executables, ...).
// nullopt when consistent, otherwise what is wrong.
[[nodiscard]] std::optional<std::string> elf_summary_problem(const ElfSummaryRecord& record,
                                                             const ingestion::ManifestEntry& entry);

struct ElfObjectContext {
  std::string artifact_path;  // display path of the member ("data/usr/bin/x")
  std::string install_path;   // normalised member path ("usr/bin/x"); may be empty
  Sha256Digest digest;        // member digest every finding is bound to
  // Why the file runs with elevated privileges ("setuid root", "file
  // capabilities cap_net_raw=ep"); nullopt for ordinary files.
  std::optional<std::string> privilege;
  std::optional<std::string> architecture;  // package architecture (amd64, x86_64, all, ...)
};

struct ElfOptions {
  // Objects larger than this are analysed from a condensed image.
  std::uint64_t max_image_bytes{kDefaultElfImageBytes};
};

struct ElfObjectResult {
  std::vector<Finding> findings;  // at most one finding per rule and object
  ElfSummary summary;
};

// One object in memory (tests, fuzzing). Objects larger than
// options.max_image_bytes take the condensed-image path.
// Fails only if libelf cannot be initialised.
[[nodiscard]] Result<ElfObjectResult> analyze_elf_image(std::string_view bytes,
                                                        const ElfObjectContext& context,
                                                        const ElfOptions& options = {});

struct ElfAnalysis {
  std::vector<Finding> findings;                  // bounded by kMaxElfFindings
  std::map<std::uint32_t, ElfSummary> summaries;  // by manifest entry index
};

// Every elf_candidates entry. Fails (InternalProtocol) only when the
// workspace does not match the manifest (size or SHA-256 of a blob).
[[nodiscard]] Result<ElfAnalysis> analyze_elfs(const ingestion::PackageManifest& manifest,
                                               BlobSource& blobs, const ElfOptions& options);

// Image budget for a worker with RLIMIT_AS = max_memory_mb: a quarter of
// the address space, clamped to [16 MiB, 512 MiB].
[[nodiscard]] std::uint64_t elf_image_budget(std::uint32_t max_memory_mb) noexcept;

// True for members that pacman or dpkg install into the file system (data
// payload; not .deb control files, Arch metadata or PKGBUILD directories).
[[nodiscard]] bool is_installed_payload(const ingestion::ManifestEntry& entry);

// Why an installed member runs privileged: setuid/setgid bits or a file
// capability record. nullopt otherwise.
[[nodiscard]] std::optional<std::string> entry_privilege(const ingestion::ManifestEntry& entry);

// Lexical check of one DT_RPATH/DT_RUNPATH element for an object installed
// in `install_dir` ("usr/bin", "" for the root directory; nullopt when the
// location is unknown, in which case $ORIGIN entries are not resolved).
// nullopt when safe, otherwise why the element lets someone else plant
// libraries.
[[nodiscard]] std::optional<std::string> dangerous_search_path(
    std::string_view element, std::optional<std::string_view> install_dir);

// Shannon entropy in bits per byte of a byte histogram (0 for no bytes).
[[nodiscard]] double histogram_entropy(const std::array<std::uint64_t, 256>& histogram) noexcept;

}  // namespace packguard::analyzers
