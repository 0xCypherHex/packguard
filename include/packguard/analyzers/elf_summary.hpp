// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Compact per-object ELF facts that cross the worker boundary (Phase 4C).
//
// The ELF analyzer runs in the static-analysis worker (Worker B). Besides its
// findings it now reports one ElfSummaryRecord per manifest.elf_candidates
// entry: the object's classification and a bit set of the hardening
// weaknesses it found. The supervisor validates the records
// (sandbox::validate_elf_summaries) and the diff engine compares them across
// package versions to detect hardening regressions (NX, PIE, RELRO, BIND_NOW
// lost) without ever reading an ELF byte itself.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace packguard::analyzers {

enum class ElfObjectKind : std::uint8_t {
  Executable,     // ET_EXEC userland program (no PIE)
  PieExecutable,  // ET_DYN with PT_INTERP (or DF_1_PIE)
  SharedObject,   // ET_DYN library or plugin (also static-pie without PT_INTERP)
  StaticImage,    // ET_EXEC/ET_DYN without Linux userland markers (firmware, boot images)
  Relocatable,    // ET_REL: object files, kernel modules
  DebugInfo,      // separate debug info under /usr/lib/debug
  Foreign,        // machine incompatible with the package architecture
  Other,          // ET_CORE, OS/processor-specific types
  Malformed,
};

inline constexpr std::uint8_t kElfObjectKindMax = static_cast<std::uint8_t>(ElfObjectKind::Malformed);

[[nodiscard]] std::string_view to_string(ElfObjectKind kind) noexcept;

// True for the kinds the hardening rules apply to (Linux userland objects).
[[nodiscard]] constexpr bool is_userland_kind(ElfObjectKind kind) noexcept {
  return kind == ElfObjectKind::Executable || kind == ElfObjectKind::PieExecutable ||
         kind == ElfObjectKind::SharedObject;
}

// One bit per entry of ElfSummary::weaknesses. The text of each weakness is
// to_string(ElfWeakness), exactly the string the summary records.
enum class ElfWeakness : std::uint32_t {
  Malformed = 1U << 0U,            // "malformed"
  Packed = 1U << 1U,               // "packed"
  ExecutableStack = 1U << 2U,      // "executable stack" (PT_GNU_STACK with PF_X)
  WritableExecutable = 1U << 3U,   // "writable+executable segment" (RWX PT_LOAD)
  NoGnuStack = 1U << 4U,           // "no PT_GNU_STACK" (dynamic object)
  DangerousSearchPath = 1U << 5U,  // "dangerous library search path" (RPATH/RUNPATH/PT_INTERP)
  NoPie = 1U << 6U,                // "no PIE" (ET_EXEC userland executable)
  NoRelro = 1U << 7U,              // "no RELRO" (dynamic object without PT_GNU_RELRO)
  NoBindNow = 1U << 8U,            // "no BIND_NOW" (recorded for privileged executables only)
};

[[nodiscard]] constexpr std::uint32_t bit(ElfWeakness w) noexcept {
  return static_cast<std::uint32_t>(w);
}

inline constexpr std::uint32_t kAllElfWeaknesses = (1U << 9U) - 1U;
// Weaknesses the hardening rules record (userland objects only).
inline constexpr std::uint32_t kElfHardeningWeaknesses =
    bit(ElfWeakness::ExecutableStack) | bit(ElfWeakness::WritableExecutable) |
    bit(ElfWeakness::NoGnuStack) | bit(ElfWeakness::DangerousSearchPath) |
    bit(ElfWeakness::NoPie) | bit(ElfWeakness::NoRelro) | bit(ElfWeakness::NoBindNow);
// The weaknesses that make the stack or a segment executable (NX lost).
inline constexpr std::uint32_t kElfExecutableMemoryWeaknesses =
    bit(ElfWeakness::ExecutableStack) | bit(ElfWeakness::WritableExecutable) |
    bit(ElfWeakness::NoGnuStack);

inline constexpr std::size_t kElfWeaknessCount = 9;

[[nodiscard]] std::string_view to_string(ElfWeakness weakness) noexcept;

// The names of every bit set in `weaknesses`, lowest bit first.
[[nodiscard]] std::vector<std::string_view> elf_weakness_names(std::uint32_t weaknesses);

// What the static-analysis worker reports for each elf_candidates entry, in
// manifest order. Validated by the supervisor before use.
struct ElfSummaryRecord {
  std::uint32_t entry_index{0};  // index into PackageManifest::entries
  ElfObjectKind kind{ElfObjectKind::Malformed};
  bool userland{false};  // the hardening rules were applied
  bool go{false};        // Go toolchain object (exempt from the PIE/RELRO rule)
  std::uint32_t weaknesses{0};  // ElfWeakness bits

  friend bool operator==(const ElfSummaryRecord&, const ElfSummaryRecord&) = default;
};

}  // namespace packguard::analyzers
