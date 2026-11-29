// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <gelf.h>
#include <libelf.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/analyzers/finding_budget.hpp>
#include <packguard/analyzers/text_scan.hpp>

namespace packguard::analyzers {

using ingestion::EntryStream;
using ingestion::EntryType;
using ingestion::ManifestEntry;
using ingestion::PackageManifest;

std::string_view to_string(ElfObjectKind kind) noexcept {
  switch (kind) {
    case ElfObjectKind::Executable:
      return "executable (ET_EXEC)";
    case ElfObjectKind::PieExecutable:
      return "position-independent executable";
    case ElfObjectKind::SharedObject:
      return "shared object";
    case ElfObjectKind::StaticImage:
      return "standalone image";
    case ElfObjectKind::Relocatable:
      return "relocatable object";
    case ElfObjectKind::DebugInfo:
      return "separate debug information";
    case ElfObjectKind::Foreign:
      return "object for a foreign architecture";
    case ElfObjectKind::Other:
      return "core or OS-specific object";
    case ElfObjectKind::Malformed:
      return "malformed object";
  }
  return "malformed object";
}

std::string_view to_string(ElfWeakness weakness) noexcept {
  switch (weakness) {
    case ElfWeakness::Malformed:
      return "malformed";
    case ElfWeakness::Packed:
      return "packed";
    case ElfWeakness::ExecutableStack:
      return "executable stack";
    case ElfWeakness::WritableExecutable:
      return "writable+executable segment";
    case ElfWeakness::NoGnuStack:
      return "no PT_GNU_STACK";
    case ElfWeakness::DangerousSearchPath:
      return "dangerous library search path";
    case ElfWeakness::NoPie:
      return "no PIE";
    case ElfWeakness::NoRelro:
      return "no RELRO";
    case ElfWeakness::NoBindNow:
      return "no BIND_NOW";
  }
  return "unknown weakness";
}

std::vector<std::string_view> elf_weakness_names(std::uint32_t weaknesses) {
  std::vector<std::string_view> out;
  for (std::size_t i = 0; i < kElfWeaknessCount; ++i) {
    const std::uint32_t b = 1U << i;
    if ((weaknesses & b) != 0) {
      out.push_back(to_string(static_cast<ElfWeakness>(b)));
    }
  }
  return out;
}

std::optional<std::string> elf_summary_problem(const ElfSummaryRecord& record,
                                               const ManifestEntry& entry) {
  if (static_cast<std::uint8_t>(record.kind) > kElfObjectKindMax) {
    return "object kind out of range";
  }
  if ((record.weaknesses & ~kAllElfWeaknesses) != 0) {
    return "unknown weakness bits";
  }
  if (entry.type != EntryType::Regular || entry.content != ingestion::ContentKind::Elf) {
    return "the entry is not an ELF regular file";
  }
  if (record.userland != is_userland_kind(record.kind)) {
    return "userland flag contradicts the object kind";
  }
  const bool malformed = record.kind == ElfObjectKind::Malformed;
  if (malformed != ((record.weaknesses & bit(ElfWeakness::Malformed)) != 0) ||
      (malformed && record.weaknesses != bit(ElfWeakness::Malformed))) {
    return "malformed objects carry exactly the 'malformed' weakness";
  }
  if (!record.userland && (record.weaknesses & kElfHardeningWeaknesses) != 0) {
    return "hardening weaknesses reported for an object the hardening rules do not apply to";
  }
  if ((record.weaknesses & bit(ElfWeakness::NoPie)) != 0 &&
      record.kind != ElfObjectKind::Executable) {
    return "'no PIE' reported for an object that is not an ET_EXEC executable";
  }
  if ((record.weaknesses & bit(ElfWeakness::NoBindNow)) != 0 &&
      ((record.kind != ElfObjectKind::Executable && record.kind != ElfObjectKind::PieExecutable) ||
       !entry_privilege(entry).has_value())) {
    return "'no BIND_NOW' reported for an object that is not a privileged executable";
  }
  if ((record.weaknesses & bit(ElfWeakness::Packed)) != 0 && !record.userland &&
      record.kind != ElfObjectKind::StaticImage) {
    return "'packed' reported for an object the packer check does not apply to";
  }
  if (record.go && !record.userland && !malformed) {
    return "Go objects are userland objects";
  }
  return std::nullopt;
}

ElfSummaryRecord to_record(std::uint32_t entry_index, const ElfSummary& summary) {
  ElfSummaryRecord r;
  r.entry_index = entry_index;
  r.kind = summary.kind;
  r.userland = summary.userland;
  r.go = summary.go;
  r.weaknesses = summary.weakness_bits;
  return r;
}

namespace {

// --- ELF constants (typed, so comparisons stay sign-correct) --------------------

constexpr std::uint16_t kEtNone = 0;
constexpr std::uint16_t kEtRel = 1;
constexpr std::uint16_t kEtExec = 2;
constexpr std::uint16_t kEtDyn = 3;

constexpr std::uint32_t kPtLoad = 1;
constexpr std::uint32_t kPtDynamic = 2;
constexpr std::uint32_t kPtInterp = 3;
constexpr std::uint32_t kPtNote = 4;
constexpr std::uint32_t kPtPhdr = 6;
constexpr std::uint32_t kPtTls = 7;
constexpr std::uint32_t kPtGnuEhFrame = 0x6474e550U;
constexpr std::uint32_t kPtGnuStack = 0x6474e551U;
constexpr std::uint32_t kPtGnuRelro = 0x6474e552U;
constexpr std::uint32_t kPtGnuProperty = 0x6474e553U;

constexpr std::uint32_t kPfX = 1;
constexpr std::uint32_t kPfW = 2;
constexpr std::uint32_t kPfR = 4;

constexpr std::int64_t kDtNull = 0;
constexpr std::int64_t kDtNeeded = 1;
constexpr std::int64_t kDtStrtab = 5;
constexpr std::int64_t kDtStrsz = 10;
constexpr std::int64_t kDtSoname = 14;
constexpr std::int64_t kDtRpath = 15;
constexpr std::int64_t kDtBindNow = 24;
constexpr std::int64_t kDtRunpath = 29;
constexpr std::int64_t kDtFlags = 30;
constexpr std::int64_t kDtFlags1 = 0x6ffffffb;
constexpr std::uint64_t kDfBindNow = 0x8;
constexpr std::uint64_t kDf1Now = 0x1;
constexpr std::uint64_t kDf1Pie = 0x08000000;

constexpr std::uint8_t kOsabiGnu = 3;
constexpr std::uint32_t kShtNull = 0;
constexpr std::uint32_t kShtNobits = 8;
constexpr std::uint16_t kShnXindex = 0xffff;
constexpr std::uint16_t kPnXnum = 0xffff;
constexpr std::uint32_t kNtGnuAbiTag = 1;
constexpr std::uint32_t kNtGoBuildId = 4;

constexpr std::uint64_t kPageMask = 0xfff;
constexpr std::uint64_t kMmapMinAddr = 0x10000;
constexpr std::size_t kKernelMaxPhdrBytes = 65536;
constexpr std::size_t kUpxWindow = 64;
constexpr std::uint64_t kPackerArenaBytes = std::uint64_t{1} * 1024U * 1024U;
constexpr std::uint64_t kPackerMinPayloadBytes = std::uint64_t{64} * 1024U;
constexpr std::size_t kScanChunk = std::size_t{1} * 1024U * 1024U;
constexpr std::size_t kHashChunk = std::size_t{4} * 1024U * 1024U;

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
  return buf;
}

std::string segment_name(std::uint32_t type) {
  switch (type) {
    case kPtLoad:
      return "PT_LOAD";
    case kPtDynamic:
      return "PT_DYNAMIC";
    case kPtInterp:
      return "PT_INTERP";
    case kPtNote:
      return "PT_NOTE";
    case kPtPhdr:
      return "PT_PHDR";
    case kPtTls:
      return "PT_TLS";
    case kPtGnuEhFrame:
      return "PT_GNU_EH_FRAME";
    case kPtGnuStack:
      return "PT_GNU_STACK";
    case kPtGnuRelro:
      return "PT_GNU_RELRO";
    case kPtGnuProperty:
      return "PT_GNU_PROPERTY";
    default:
      return "segment type " + hex(type);
  }
}

bool has_file_content(std::uint32_t type) noexcept {
  switch (type) {
    case kPtLoad:
    case kPtDynamic:
    case kPtInterp:
    case kPtNote:
    case kPtPhdr:
    case kPtTls:
    case kPtGnuEhFrame:
    case kPtGnuRelro:
    case kPtGnuProperty:
      return true;
    default:
      return false;
  }
}

std::string flags_text(std::uint32_t flags) {
  std::string out;
  out += (flags & kPfR) != 0 ? 'R' : '-';
  out += (flags & kPfW) != 0 ? 'W' : '-';
  out += (flags & kPfX) != 0 ? 'X' : '-';
  return out;
}

// --- Byte access --------------------------------------------------------------------

class ByteAccess {
 public:
  ByteAccess() = default;
  ByteAccess(const ByteAccess&) = delete;
  ByteAccess& operator=(const ByteAccess&) = delete;
  ByteAccess(ByteAccess&&) = delete;
  ByteAccess& operator=(ByteAccess&&) = delete;
  virtual ~ByteAccess() = default;

  [[nodiscard]] virtual std::uint64_t size() const noexcept = 0;
  // Exactly [offset, offset + length); the caller checked the bounds.
  [[nodiscard]] virtual Result<std::string> read(std::uint64_t offset, std::size_t length) = 0;
  // Feeds [offset, offset + length) to `sink` in bounded chunks.
  [[nodiscard]] virtual Result<void> scan(std::uint64_t offset, std::uint64_t length,
                                          const std::function<void(std::string_view)>& sink) = 0;

 protected:
  [[nodiscard]] bool in_bounds(std::uint64_t offset, std::uint64_t length) const noexcept {
    return offset <= size() && length <= size() - offset;
  }
};

class MemoryAccess final : public ByteAccess {
 public:
  explicit MemoryAccess(std::string_view data) noexcept : data_(data) {}
  [[nodiscard]] std::uint64_t size() const noexcept override { return data_.size(); }
  [[nodiscard]] Result<std::string> read(std::uint64_t offset, std::size_t length) override {
    if (!in_bounds(offset, length)) {
      return fail(ErrorCode::InternalInvariant, "ELF analyzer: read outside the object");
    }
    return std::string(data_.substr(static_cast<std::size_t>(offset), length));
  }
  [[nodiscard]] Result<void> scan(std::uint64_t offset, std::uint64_t length,
                                  const std::function<void(std::string_view)>& sink) override {
    if (!in_bounds(offset, length)) {
      return fail(ErrorCode::InternalInvariant, "ELF analyzer: scan outside the object");
    }
    sink(data_.substr(static_cast<std::size_t>(offset), static_cast<std::size_t>(length)));
    return ok();
  }

 private:
  std::string_view data_;
};

// A verified workspace blob that is too large to hold in memory.
class BlobAccess final : public ByteAccess {
 public:
  BlobAccess(BlobSource& blobs, std::uint32_t index, std::uint64_t size) noexcept
      : blobs_(blobs), index_(index), size_(size) {}
  [[nodiscard]] std::uint64_t size() const noexcept override { return size_; }
  [[nodiscard]] Result<std::string> read(std::uint64_t offset, std::size_t length) override {
    if (!in_bounds(offset, length)) {
      return fail(ErrorCode::InternalInvariant, "ELF analyzer: read outside the object");
    }
    auto data = blobs_.read(index_, offset, length);
    if (!data) {
      return data;
    }
    if (data->size() != length) {
      return fail(ErrorCode::InternalProtocol,
                  "workspace does not match the package manifest: short ELF blob");
    }
    return data;
  }
  [[nodiscard]] Result<void> scan(std::uint64_t offset, std::uint64_t length,
                                  const std::function<void(std::string_view)>& sink) override {
    if (!in_bounds(offset, length)) {
      return fail(ErrorCode::InternalInvariant, "ELF analyzer: scan outside the object");
    }
    while (length > 0) {
      const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(length, kScanChunk));
      auto chunk = read(offset, n);
      if (!chunk) {
        return fail(std::move(chunk).error());
      }
      sink(*chunk);
      offset += n;
      length -= n;
    }
    return ok();
  }

 private:
  BlobSource& blobs_;
  std::uint32_t index_;
  std::uint64_t size_;
};

// --- Endian-aware field access -------------------------------------------------------

class Fields {
 public:
  Fields(std::string_view bytes, bool big_endian) noexcept : b_(bytes), big_(big_endian) {}
  [[nodiscard]] std::uint64_t get(std::size_t at, std::size_t width) const noexcept {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < width; ++i) {
      const std::size_t k = big_ ? i : width - 1 - i;
      v = (v << 8U) | static_cast<std::uint8_t>(b_[at + k]);
    }
    return v;
  }
  [[nodiscard]] std::uint16_t u16(std::size_t at) const noexcept {
    return static_cast<std::uint16_t>(get(at, 2));
  }
  [[nodiscard]] std::uint32_t u32(std::size_t at) const noexcept {
    return static_cast<std::uint32_t>(get(at, 4));
  }
  [[nodiscard]] std::uint64_t u64(std::size_t at) const noexcept { return get(at, 8); }

 private:
  std::string_view b_;
  bool big_;
};

void put(std::string& out, std::size_t at, std::uint64_t v, std::size_t width, bool big) {
  for (std::size_t i = 0; i < width; ++i) {
    const std::size_t k = big ? width - 1 - i : i;
    out[at + k] = static_cast<char>((v >> (8U * i)) & 0xffU);
  }
}

// --- Layout: the analyzer's own bounded header parser ------------------------------------

struct Phdr {
  std::uint32_t type{0};
  std::uint32_t flags{0};
  std::uint64_t offset{0};
  std::uint64_t vaddr{0};
  std::uint64_t filesz{0};
  std::uint64_t memsz{0};
  std::uint64_t align{0};
};

struct Layout {
  bool is64{true};
  bool big{false};
  std::uint8_t osabi{0};
  std::uint16_t type{0};
  std::uint16_t machine{0};
  std::uint16_t ehsize{0};
  std::uint64_t phoff{0};
  std::uint32_t phnum{0};
  std::uint64_t shoff{0};
  std::uint64_t shnum{0};
  std::uint64_t shstrndx{0};
  std::vector<Phdr> phdrs;
  std::optional<std::string> interp;
  // Violations of the Linux loaders' own requirements (page-congruent
  // PT_LOAD, power-of-two alignment, a program header table of at most
  // 64 KiB). Firmware and boot images loaded by other software legitimately
  // break them, so they are malformation only for Linux userland objects.
  std::optional<std::string> loader_problem;

  [[nodiscard]] std::size_t ehdr_size() const noexcept { return is64 ? 64U : 52U; }
  [[nodiscard]] std::size_t phdr_size() const noexcept { return is64 ? 56U : 32U; }
  [[nodiscard]] std::size_t shdr_size() const noexcept { return is64 ? 64U : 40U; }
  [[nodiscard]] std::uint64_t phdr_end() const noexcept {
    return phoff + static_cast<std::uint64_t>(phnum) * phdr_size();
  }
};

struct Parsed {
  Layout layout;
  std::optional<std::string> problem;  // ELF-MALFORM-001 evidence
};

Phdr decode_phdr(const Fields& f, std::size_t at, bool is64) {
  Phdr p;
  p.type = f.u32(at);
  if (is64) {
    p.flags = f.u32(at + 4);
    p.offset = f.u64(at + 8);
    p.vaddr = f.u64(at + 16);
    p.filesz = f.u64(at + 32);
    p.memsz = f.u64(at + 40);
    p.align = f.u64(at + 48);
  } else {
    p.offset = f.u32(at + 4);
    p.vaddr = f.u32(at + 8);
    p.filesz = f.u32(at + 16);
    p.memsz = f.u32(at + 20);
    p.flags = f.u32(at + 24);
    p.align = f.u32(at + 28);
  }
  return p;
}

Result<Parsed> parse_layout(ByteAccess& src, bool debug_info) {
  Parsed out;
  Layout& l = out.layout;
  const std::uint64_t size = src.size();
  const auto problem = [&](std::string what) -> Result<Parsed> {
    out.problem = std::move(what);
    return out;
  };
  if (size < 16) {
    return problem("truncated: " + std::to_string(size) +
                   " bytes, shorter than the 16-byte ELF identification");
  }
  auto ident = src.read(0, static_cast<std::size_t>(std::min<std::uint64_t>(size, 64)));
  if (!ident) {
    return fail(std::move(ident).error());
  }
  if (ident->compare(0, 4,
                     "\x7f"
                     "ELF") != 0) {
    return problem("no ELF magic number");
  }
  const auto cls = static_cast<std::uint8_t>((*ident)[4]);
  const auto data = static_cast<std::uint8_t>((*ident)[5]);
  if ((cls != 1 && cls != 2) || (data != 1 && data != 2) || (*ident)[6] != 1) {
    return problem("invalid ELF identification (class, data encoding or version)");
  }
  l.is64 = cls == 2;
  l.big = data == 2;
  l.osabi = static_cast<std::uint8_t>((*ident)[7]);
  if (size < l.ehdr_size()) {
    return problem("truncated ELF header: " + std::to_string(size) + " bytes, the header needs " +
                   std::to_string(l.ehdr_size()));
  }
  const Fields f(*ident, l.big);
  l.type = f.u16(16);
  l.machine = f.u16(18);
  const std::uint32_t version = f.u32(20);
  std::uint16_t phentsize = 0;
  std::uint16_t e_phnum = 0;
  std::uint16_t shentsize = 0;
  std::uint16_t e_shnum = 0;
  std::uint16_t e_shstrndx = 0;
  if (l.is64) {
    l.phoff = f.u64(32);
    l.shoff = f.u64(40);
    l.ehsize = f.u16(52);
    phentsize = f.u16(54);
    e_phnum = f.u16(56);
    shentsize = f.u16(58);
    e_shnum = f.u16(60);
    e_shstrndx = f.u16(62);
  } else {
    l.phoff = f.u32(28);
    l.shoff = f.u32(32);
    l.ehsize = f.u16(40);
    phentsize = f.u16(42);
    e_phnum = f.u16(44);
    shentsize = f.u16(46);
    e_shnum = f.u16(48);
    e_shstrndx = f.u16(50);
  }
  if (version != 1) {
    return problem("e_version is " + std::to_string(version) + ", not EV_CURRENT");
  }
  if (l.type == kEtNone) {
    return problem("e_type is ET_NONE (no file type)");
  }
  if (l.ehsize != l.ehdr_size()) {
    return problem("e_ehsize is " + std::to_string(l.ehsize) + ", expected " +
                   std::to_string(l.ehdr_size()));
  }

  // Section header table geometry (extended numbering lives in section 0).
  std::uint64_t phnum = e_phnum;
  if (l.shoff != 0 || e_shnum != 0) {
    if (l.shoff == 0) {
      return problem("e_shnum is " + std::to_string(e_shnum) + " but e_shoff is 0");
    }
    if (shentsize != l.shdr_size()) {
      return problem("e_shentsize is " + std::to_string(shentsize) + ", expected " +
                     std::to_string(l.shdr_size()));
    }
    if (l.shoff >= size || size - l.shoff < l.shdr_size()) {
      return problem("the section header table at " + hex(l.shoff) +
                     " starts beyond the end of the file (" + std::to_string(size) +
                     " bytes): truncated");
    }
    auto s0 = src.read(l.shoff, l.shdr_size());
    if (!s0) {
      return fail(std::move(s0).error());
    }
    const Fields sf(*s0, l.big);
    const std::uint64_t s0_size = l.is64 ? sf.u64(32) : sf.u32(20);
    const std::uint32_t s0_link = l.is64 ? sf.u32(40) : sf.u32(24);
    const std::uint32_t s0_info = l.is64 ? sf.u32(44) : sf.u32(28);
    l.shnum = e_shnum == 0 ? s0_size : e_shnum;
    l.shstrndx = e_shstrndx == kShnXindex ? s0_link : e_shstrndx;
    if (e_phnum == kPnXnum) {
      phnum = s0_info;
    }
    if (l.shnum > kMaxElfSections) {
      return problem(std::to_string(l.shnum) + " section headers exceed the analyzer limit of " +
                     std::to_string(kMaxElfSections));
    }
    if (l.shnum * l.shdr_size() > size - l.shoff) {
      return problem("the section header table (" + std::to_string(l.shnum) + " entries at " +
                     hex(l.shoff) + ") extends beyond the end of the file (" +
                     std::to_string(size) + " bytes): truncated");
    }
    if (l.shstrndx != 0 && l.shstrndx >= l.shnum) {
      return problem("e_shstrndx " + std::to_string(l.shstrndx) + " is outside the " +
                     std::to_string(l.shnum) + " section headers");
    }
  } else if (e_shstrndx != 0) {
    return problem("e_shstrndx is set but the object has no section headers");
  } else if (e_phnum == kPnXnum) {
    return problem("e_phnum uses extended numbering without a section header table");
  }

  // Program header table.
  const bool loadable = l.type == kEtExec || l.type == kEtDyn;
  if (loadable && phnum == 0) {
    return problem("no program headers: neither the kernel nor ld.so can load this object");
  }
  if (phnum == 0 && l.phoff > size) {
    return problem("e_phoff " + hex(l.phoff) + " points beyond the end of the file (" +
                   std::to_string(size) + " bytes)");
  }
  if (phnum > 0) {
    if (phentsize != l.phdr_size()) {
      return problem("e_phentsize is " + std::to_string(phentsize) + ", expected " +
                     std::to_string(l.phdr_size()));
    }
    const std::uint64_t table = phnum * l.phdr_size();
    if (loadable && table > kKernelMaxPhdrBytes && !l.loader_problem.has_value()) {
      l.loader_problem = "the program header table (" + std::to_string(phnum) +
                         " entries) exceeds 64 KiB; the kernel refuses to load it";
    }
    if (table > kMaxElfDynamicBytes * 4) {
      return problem(std::to_string(phnum) + " program headers exceed the analyzer limit");
    }
    if (l.phoff >= size || table > size - l.phoff) {
      return problem("the program header table (" + std::to_string(phnum) + " entries at " +
                     hex(l.phoff) + ") extends beyond the end of the file (" +
                     std::to_string(size) + " bytes): truncated");
    }
    auto table_bytes = src.read(l.phoff, static_cast<std::size_t>(table));
    if (!table_bytes) {
      return fail(std::move(table_bytes).error());
    }
    l.phnum = static_cast<std::uint32_t>(phnum);
    const Fields pf(*table_bytes, l.big);
    l.phdrs.reserve(l.phnum);
    for (std::uint32_t i = 0; i < l.phnum; ++i) {
      l.phdrs.push_back(decode_phdr(pf, static_cast<std::size_t>(i) * l.phdr_size(), l.is64));
    }
  }
  if (debug_info) {
    return out;  // separate debug info keeps the original segments without their bytes
  }
  std::size_t dynamic_count = 0;
  std::size_t interp_count = 0;
  for (std::size_t i = 0; i < l.phdrs.size(); ++i) {
    const Phdr& p = l.phdrs[i];
    const std::string which = segment_name(p.type) + " #" + std::to_string(i);
    if (has_file_content(p.type) && p.filesz > 0 &&
        (p.offset > size || p.filesz > size - p.offset)) {
      return problem(which + " (" + std::to_string(p.filesz) + " bytes at " + hex(p.offset) +
                     ") extends beyond the end of the file (" + std::to_string(size) +
                     " bytes): truncated");
    }
    if (p.type == kPtLoad) {
      if (p.filesz > p.memsz) {
        return problem(which + ": p_filesz (" + std::to_string(p.filesz) +
                       ") is larger than p_memsz (" + std::to_string(p.memsz) + ")");
      }
      if (p.align > 1 && (p.align & (p.align - 1)) != 0 && !l.loader_problem.has_value()) {
        l.loader_problem = which + ": p_align " + hex(p.align) + " is not a power of two";
      }
      if (((p.vaddr - p.offset) & kPageMask) != 0 && !l.loader_problem.has_value()) {
        l.loader_problem = which + ": virtual address " + hex(p.vaddr) + " and file offset " +
                           hex(p.offset) + " are not congruent modulo the page size";
      }
    } else if (p.type == kPtDynamic) {
      ++dynamic_count;
      if (p.filesz > kMaxElfDynamicBytes) {
        return problem(which + " is larger than " + std::to_string(kMaxElfDynamicBytes) + " bytes");
      }
    } else if (p.type == kPtInterp) {
      ++interp_count;
      if (p.filesz < 2 || p.filesz > kMaxElfStringBytes) {
        return problem(which + " has an invalid size (" + std::to_string(p.filesz) +
                       " bytes); the kernel requires 2..4096");
      }
      auto bytes = src.read(p.offset, static_cast<std::size_t>(p.filesz));
      if (!bytes) {
        return fail(std::move(bytes).error());
      }
      if (bytes->back() != '\0') {
        return problem(which + ": the interpreter path is not NUL-terminated");
      }
      l.interp = std::string(bytes->c_str());
    }
  }
  if (dynamic_count > 1 || interp_count > 1) {
    return problem("more than one " + std::string(dynamic_count > 1 ? "PT_DYNAMIC" : "PT_INTERP") +
                   " segment: loaders and analysis tools may disagree on which one applies");
  }
  return out;
}

// --- libelf RAII ------------------------------------------------------------------------

struct ElfEnd {
  void operator()(Elf* e) const noexcept { elf_end(e); }
};
using ElfPtr = std::unique_ptr<Elf, ElfEnd>;

std::string libelf_error() {
  const char* m = elf_errmsg(-1);
  return m != nullptr ? std::string(m) : std::string("unknown libelf error");
}

Result<void> libelf_ready() {
  static const bool ready = elf_version(EV_CURRENT) != EV_NONE;
  if (!ready) {
    return fail(ErrorCode::InternalAnalyzerUnavailable,
                "libelf cannot be initialised (EV_CURRENT unsupported): " + libelf_error());
  }
  return ok();
}

// An Elf descriptor over a bounded in-memory image (elf_memory: no file
// descriptor, no mmap). The image is either borrowed (the caller keeps it
// alive and writable for the handle's lifetime) or owned by the handle.
class ElfHandle {
 public:
  ElfHandle(const ElfHandle&) = delete;
  ElfHandle& operator=(const ElfHandle&) = delete;
  ElfHandle(ElfHandle&&) noexcept = default;
  ElfHandle& operator=(ElfHandle&&) noexcept = default;
  ~ElfHandle() = default;

  // nullopt with `problem` set when libelf rejects the image.
  static std::optional<ElfHandle> borrow(std::span<char> image, std::string& problem) {
    return make(nullptr, image, problem);
  }
  static std::optional<ElfHandle> own(std::string image, std::string& problem) {
    auto owned = std::make_unique<std::string>(std::move(image));
    const std::span<char> view(owned->data(), owned->size());
    return make(std::move(owned), view, problem);
  }

  [[nodiscard]] Elf* get() const noexcept { return elf_.get(); }

 private:
  ElfHandle(std::unique_ptr<std::string> owned, ElfPtr elf) noexcept
      : owned_(std::move(owned)), elf_(std::move(elf)) {}

  static std::optional<ElfHandle> make(std::unique_ptr<std::string> owned, std::span<char> image,
                                       std::string& problem) {
    ElfPtr elf{elf_memory(image.data(), image.size())};
    if (!elf) {
      problem = "libelf rejects the object: " + libelf_error();
      return std::nullopt;
    }
    if (elf_kind(elf.get()) != ELF_K_ELF) {
      problem = "libelf does not recognise the object as ELF";
      return std::nullopt;
    }
    return ElfHandle(std::move(owned), std::move(elf));
  }

  // Declared before elf_: destroyed after it, so libelf never sees freed bytes.
  std::unique_ptr<std::string> owned_;
  ElfPtr elf_;
};

// --- Condensed images -------------------------------------------------------------------

struct Condensed {
  std::string image;
  std::map<std::size_t, std::uint64_t> rebased;  // phdr index -> offset inside `image`
};

// ELF header + program header table + PT_DYNAMIC/PT_NOTE contents, with the
// copied segments' p_offset rebased and the section header fields cleared.
Result<Condensed> condense(ByteAccess& src, const Layout& l) {
  Condensed c;
  auto ehdr = src.read(0, l.ehdr_size());
  if (!ehdr) {
    return fail(std::move(ehdr).error());
  }
  c.image = std::move(*ehdr);
  const std::size_t table_at = c.image.size();
  if (l.phnum > 0) {  // without program headers e_phoff is meaningless (and may be garbage)
    auto table = src.read(l.phoff, static_cast<std::size_t>(l.phnum) * l.phdr_size());
    if (!table) {
      return fail(std::move(table).error());
    }
    c.image += *table;
  }
  for (std::size_t i = 0; i < l.phdrs.size(); ++i) {
    const Phdr& p = l.phdrs[i];
    const bool copy = (p.type == kPtDynamic && p.filesz <= kMaxElfDynamicBytes) ||
                      (p.type == kPtNote && p.filesz <= kMaxElfNoteBytes);
    // Separate debug info keeps segments whose bytes are not in the file;
    // parse_layout() rejects that for every other object.
    const bool in_file = p.offset <= src.size() && p.filesz <= src.size() - p.offset;
    if (!copy || p.filesz == 0 || !in_file) {
      continue;
    }
    while (c.image.size() % 8 != 0) {
      c.image.push_back('\0');
    }
    auto bytes = src.read(p.offset, static_cast<std::size_t>(p.filesz));
    if (!bytes) {
      return fail(std::move(bytes).error());
    }
    const std::size_t at = c.image.size();
    c.image += *bytes;
    c.rebased[i] = at;
    const std::size_t field = table_at + i * l.phdr_size() + (l.is64 ? 8U : 4U);
    put(c.image, field, at, l.is64 ? 8U : 4U, l.big);
  }
  // e_phoff = ehdr size (0 without program headers); e_shoff = 0; e_shnum = 0;
  // e_shstrndx = 0.
  const std::uint64_t phoff = l.phnum > 0 ? l.ehdr_size() : 0;
  if (l.is64) {
    put(c.image, 32, phoff, 8, l.big);
    put(c.image, 40, 0, 8, l.big);
    put(c.image, 60, 0, 2, l.big);
    put(c.image, 62, 0, 2, l.big);
  } else {
    put(c.image, 28, phoff, 4, l.big);
    put(c.image, 32, 0, 4, l.big);
    put(c.image, 48, 0, 2, l.big);
    put(c.image, 50, 0, 2, l.big);
  }
  return c;
}

// --- Architecture compatibility ----------------------------------------------------------

std::optional<bool> machine_compatible(const std::optional<std::string>& arch,
                                       std::uint16_t machine) {
  if (!arch.has_value()) {
    return std::nullopt;
  }
  struct Entry {
    std::string_view arch;
    std::array<std::uint16_t, 2> machines;
  };
  // Unused slots are 0 (EM_NONE never matches a real object).
  static constexpr std::array<Entry, 30> kTable{{
      {"amd64", {62, 3}},     {"x86_64", {62, 3}},     {"x32", {62, 3}},
      {"i386", {3, 0}},       {"i486", {3, 0}},        {"i586", {3, 0}},
      {"i686", {3, 0}},       {"pentium4", {3, 0}},    {"arm64", {183, 40}},
      {"aarch64", {183, 40}}, {"armhf", {40, 0}},      {"armel", {40, 0}},
      {"armv7h", {40, 0}},    {"armv6h", {40, 0}},     {"ppc64el", {21, 0}},
      {"ppc64", {21, 0}},     {"powerpc", {20, 0}},    {"s390x", {22, 0}},
      {"riscv64", {243, 0}},  {"mips64el", {8, 0}},    {"mipsel", {8, 0}},
      {"mips", {8, 0}},       {"loong64", {258, 0}},   {"loongarch64", {258, 0}},
      {"sparc64", {43, 0}},   {"alpha", {0x9026, 41}}, {"hppa", {15, 0}},
      {"ia64", {50, 0}},      {"m68k", {4, 0}},        {"sh4", {42, 0}},
  }};
  for (const Entry& e : kTable) {
    if (e.arch == *arch) {
      return machine != 0 && (e.machines[0] == machine || e.machines[1] == machine);
    }
  }
  return std::nullopt;  // "all", "any" or an unknown port
}

// --- Findings -----------------------------------------------------------------------------

struct RuleText {
  std::string_view rationale;
  std::string_view remediation;
};

constexpr RuleText kExecStackText{
    "Writable memory that is also executable turns any memory-corruption bug into direct code "
    "execution: an executable stack or a writable+executable segment defeats the NX/DEP "
    "protection every distribution compiler enables by default. Packers and hand-crafted "
    "malware use such segments to unpack code at run time.",
    "Rebuild with the distribution's default flags (-z noexecstack, no -N/--omagic linking) or "
    "reject the package. Legitimate distribution binaries carry a non-executable PT_GNU_STACK "
    "and no RWX segments."};
constexpr RuleText kSearchPathText{
    "The dynamic loader searches DT_RPATH/DT_RUNPATH directories for shared libraries before "
    "the system paths. An empty or relative entry is resolved against the current working "
    "directory, and directories such as /tmp or /home are writable by other users, so anyone "
    "who can place a library there runs code inside this program - with its privileges when "
    "it is setuid or has file capabilities.",
    "Rebuild without RPATH/RUNPATH or with absolute, root-owned directories inside the package "
    "($ORIGIN-relative paths that stay within the installation are fine)."};
constexpr RuleText kRelocationText{
    "Without PIE the program image is mapped at a fixed address, so ASLR cannot randomise its "
    "code; without RELRO (and BIND_NOW for full RELRO) the GOT stays writable and is a classic "
    "target for exploits. Distribution toolchains enable all three by default, so their absence "
    "suggests a binary built outside the distribution's build system.",
    "Rebuild with -fPIE -pie -Wl,-z,relro,-z,now. Privileged (setuid/setgid or file-capability) "
    "programs should always be built this way."};
constexpr RuleText kPackerText{
    "Executable packers such as UPX compress or encrypt the real program and unpack it in "
    "memory at run time, so neither reviewers nor static analysis see the code that runs. "
    "Distribution packages never ship packed binaries; malware uses packing to evade "
    "detection.",
    "Do not install this package. Obtain the software from its official source and compare "
    "checksums; if packing is genuinely intended, review the unpacked program before "
    "allow-listing it by its hash."};
constexpr RuleText kMalformedText{
    "The ELF file is truncated or its headers are inconsistent: tables or segments lie outside "
    "the file, sizes contradict each other, or the loader would read different structures than "
    "analysis tools do. Such files are either corrupted in transit or crafted to crash or "
    "mislead security tooling while still running.",
    "Do not install this package. Re-download it from its official source and verify its "
    "checksum and signature."};

class ObjectFindings {
 public:
  explicit ObjectFindings(const ElfObjectContext& ctx) noexcept : ctx_(ctx) {}

  void add(std::string_view rule, Severity severity, Confidence confidence, double weight,
           std::string evidence, const RuleText& text) {
    Finding f;
    f.rule_id = std::string(rule);
    f.category = Category::Elf;
    f.severity = severity;
    f.confidence = confidence;
    f.score_weight = weight;
    f.artifact_path = ctx_.artifact_path.substr(0, kMaxArtifactPathLength);
    if (ctx_.privilege.has_value()) {
      evidence += "; the file is privileged (" + *ctx_.privilege + ")";
    }
    f.evidence = printable_excerpt(evidence, kMaxEvidenceLength);
    f.rationale = std::string(text.rationale);
    f.remediation = std::string(text.remediation);
    f.artifact_sha256 = ctx_.digest;
    findings_.push_back(std::move(f));
  }

  [[nodiscard]] std::vector<Finding> take() { return std::move(findings_); }

 private:
  const ElfObjectContext& ctx_;
  std::vector<Finding> findings_;
};

std::string join(const std::vector<std::string>& parts, std::string_view sep) {
  std::string out;
  for (const std::string& p : parts) {
    if (!out.empty()) {
      out += sep;
    }
    out += p;
  }
  return out;
}

bool starts_with_any(std::string_view s, std::initializer_list<std::string_view> prefixes) {
  return std::any_of(prefixes.begin(), prefixes.end(),
                     [&](std::string_view p) { return s.starts_with(p); });
}

std::string_view basename_of(std::string_view path) {
  const auto slash = path.rfind('/');
  return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

std::string_view dirname_of(std::string_view path) {
  const auto slash = path.rfind('/');
  return slash == std::string_view::npos ? std::string_view{} : path.substr(0, slash);
}

// Libraries, object files and kernel modules are not expected to be PIE executables.
bool pie_exempt_name(std::string_view install_path) {
  const std::string_view name = basename_of(install_path);
  return name.ends_with(".o") || name.ends_with(".ko") || name.ends_with(".so") ||
         name.find(".so.") != std::string_view::npos;
}

// --- The per-object analysis ---------------------------------------------------------------

struct DynamicInfo {
  bool present{false};
  std::size_t needed{0};
  bool soname{false};
  bool bind_now{false};
  bool pie_flag{false};
  std::vector<std::pair<std::string, std::string>> search_paths;  // ("DT_RUNPATH", value)
};

struct NoteInfo {
  bool gnu_abi_tag{false};
  bool go{false};
};

class ObjectAnalyzer {
 public:
  ObjectAnalyzer(ByteAccess& src, std::string* full_image, const ElfObjectContext& ctx) noexcept
      : src_(src), full_image_(full_image), ctx_(ctx), out_(ctx) {}

  Result<ElfObjectResult> run() {
    if (auto r = libelf_ready(); !r) {
      return fail(std::move(r).error());
    }
    const bool debug_info = ctx_.install_path.starts_with("usr/lib/debug/");
    auto parsed = parse_layout(src_, debug_info);
    if (!parsed) {
      return fail(std::move(parsed).error());
    }
    if (parsed->problem.has_value()) {
      return malformed(*parsed->problem);
    }
    layout_ = std::move(parsed->layout);

    // libelf parses the object (in place, or from a condensed image).
    std::string problem;
    std::optional<ElfHandle> handle;
    if (full_image_ != nullptr) {
      handle =
          ElfHandle::borrow(std::span<char>(full_image_->data(), full_image_->size()), problem);
    } else {
      auto condensed = condense(src_, layout_);
      if (!condensed) {
        return fail(std::move(condensed).error());
      }
      rebased_ = std::move(condensed->rebased);
      handle = ElfHandle::own(std::move(condensed->image), problem);
    }
    if (!handle.has_value()) {
      return malformed(problem);
    }
    elf_ = handle->get();
    if (auto p = cross_check(); p.has_value()) {
      return malformed(*p);
    }
    if (full_image_ != nullptr) {
      if (auto p = check_sections(); p.has_value()) {
        return malformed(*p);
      }
    }

    // Classification.
    if (debug_info) {
      return finish(ElfObjectKind::DebugInfo);
    }
    if (layout_.type == kEtRel) {
      return finish(ElfObjectKind::Relocatable);
    }
    if (layout_.type != kEtExec && layout_.type != kEtDyn) {
      return finish(ElfObjectKind::Other);
    }
    const std::optional<bool> native = machine_compatible(ctx_.architecture, layout_.machine);
    if (native.has_value() && !*native) {
      return finish(ElfObjectKind::Foreign);
    }
    auto dyn = read_dynamic();
    if (!dyn) {
      return fail(std::move(dyn).error());
    }
    if (malformed_.has_value()) {
      return malformed(*malformed_);
    }
    dynamic_ = std::move(*dyn);
    notes_ = read_notes();
    go_ = go_ || notes_.go;

    const bool has_gnu_stack = has_segment(kPtGnuStack);
    const bool has_relro = has_segment(kPtGnuRelro);
    summary_.go = go_;
    // Strong markers: only Linux userland objects carry them. Hash tables
    // are not one (self-relocating PIE firmware such as OpenSBI has them).
    const bool strong = layout_.interp.has_value() || dynamic_.needed > 0 || dynamic_.soname ||
                        notes_.gnu_abi_tag || go_;
    // Weak markers: firmware built with Linux toolchains carries them too
    // (ELFOSABI_GNU on SeaBIOS-hppa, PT_GNU_STACK on grub's i386-pc
    // kernel.img), so they count only for a layout Linux would load.
    const bool weak =
        layout_.osabi == kOsabiGnu || (native.value_or(false) && (has_gnu_stack || has_relro));
    summary_.userland = strong || (weak && linux_loadable());
    if (summary_.userland && layout_.loader_problem.has_value()) {
      return malformed(*layout_.loader_problem);
    }

    if (auto r = check_packer(); !r) {
      return fail(std::move(r).error());
    }
    ElfObjectKind kind = ElfObjectKind::StaticImage;
    if (summary_.userland) {
      if (layout_.type == kEtExec) {
        kind = ElfObjectKind::Executable;
      } else if (layout_.interp.has_value() || dynamic_.pie_flag) {
        kind = ElfObjectKind::PieExecutable;
      } else {
        kind = ElfObjectKind::SharedObject;
      }
      check_stack(has_gnu_stack);
      check_search_paths();
      check_relocation(has_relro);
    }
    return finish(kind);
  }

 private:
  Result<ElfObjectResult> malformed(const std::string& problem) {
    out_.add(kRuleElfMalformed, Severity::High, Confidence::High, 1.0, problem, kMalformedText);
    summary_.kind = ElfObjectKind::Malformed;
    summary_.userland = false;
    summary_.add(ElfWeakness::Malformed);
    ElfObjectResult r;
    r.findings = out_.take();
    r.summary = std::move(summary_);
    return r;
  }

  Result<ElfObjectResult> finish(ElfObjectKind kind) {
    summary_.kind = kind;
    ElfObjectResult r;
    r.findings = out_.take();
    r.summary = std::move(summary_);
    return r;
  }

  // The kernel's own requirements: page-congruent, power-of-two aligned
  // segments, and for fixed-address executables no PT_LOAD below the default
  // vm.mmap_min_addr (64 KiB).
  [[nodiscard]] bool linux_loadable() const {
    if (layout_.loader_problem.has_value()) {
      return false;
    }
    if (layout_.type != kEtExec) {
      return true;
    }
    return std::none_of(layout_.phdrs.begin(), layout_.phdrs.end(),
                        [](const Phdr& p) { return p.type == kPtLoad && p.vaddr < kMmapMinAddr; });
  }

  [[nodiscard]] bool has_segment(std::uint32_t type) const {
    return std::any_of(layout_.phdrs.begin(), layout_.phdrs.end(),
                       [&](const Phdr& p) { return p.type == type; });
  }

  [[nodiscard]] std::uint64_t image_offset(std::size_t index) const {
    const auto it = rebased_.find(index);
    return it != rebased_.end() ? it->second : layout_.phdrs[index].offset;
  }

  // libelf and the analyzer's own parser must agree on every field used.
  std::optional<std::string> cross_check() {
    const int cls = gelf_getclass(elf_);
    if (cls != (layout_.is64 ? ELFCLASS64 : ELFCLASS32)) {
      return "parser differential: libelf reports a different ELF class";
    }
    GElf_Ehdr eh{};
    if (gelf_getehdr(elf_, &eh) == nullptr) {
      return "libelf cannot read the ELF header: " + libelf_error();
    }
    if (eh.e_type != layout_.type || eh.e_machine != layout_.machine) {
      return "parser differential: libelf and the analyzer disagree on e_type/e_machine";
    }
    std::size_t phnum = 0;
    if (elf_getphdrnum(elf_, &phnum) != 0) {
      return "libelf cannot count the program headers: " + libelf_error();
    }
    if (phnum != layout_.phnum) {
      return "parser differential: libelf counts " + std::to_string(phnum) +
             " program headers, the analyzer " + std::to_string(layout_.phnum);
    }
    for (std::size_t i = 0; i < phnum; ++i) {
      GElf_Phdr ph{};
      if (gelf_getphdr(elf_, static_cast<int>(i), &ph) == nullptr) {
        return "libelf cannot read program header #" + std::to_string(i) + ": " + libelf_error();
      }
      const Phdr& mine = layout_.phdrs[i];
      if (ph.p_type != mine.type || ph.p_flags != mine.flags || ph.p_vaddr != mine.vaddr ||
          ph.p_filesz != mine.filesz || ph.p_memsz != mine.memsz || ph.p_align != mine.align ||
          ph.p_offset != image_offset(i)) {
        return "parser differential: libelf and the analyzer disagree on program header #" +
               std::to_string(i);
      }
    }
    return std::nullopt;
  }

  // Full images only: section table, section bounds and names.
  std::optional<std::string> check_sections() {
    std::size_t shnum = 0;
    if (elf_getshdrnum(elf_, &shnum) != 0) {
      return "libelf cannot count the section headers: " + libelf_error();
    }
    if (shnum != layout_.shnum) {
      return "parser differential: libelf counts " + std::to_string(shnum) +
             " section headers, the analyzer " + std::to_string(layout_.shnum);
    }
    if (shnum == 0) {
      return std::nullopt;
    }
    std::size_t shstrndx = 0;
    if (elf_getshdrstrndx(elf_, &shstrndx) != 0) {
      return "libelf cannot read the section name table index: " + libelf_error();
    }
    if (shstrndx != layout_.shstrndx) {
      return "parser differential: libelf and the analyzer disagree on e_shstrndx";
    }
    const std::uint64_t size = src_.size();
    std::size_t index = 0;
    for (Elf_Scn* scn = elf_nextscn(elf_, nullptr); scn != nullptr; scn = elf_nextscn(elf_, scn)) {
      ++index;
      GElf_Shdr sh{};
      if (gelf_getshdr(scn, &sh) == nullptr) {
        return "libelf cannot read section header #" + std::to_string(index) + ": " +
               libelf_error();
      }
      if (sh.sh_type != kShtNull && sh.sh_type != kShtNobits && sh.sh_size > 0 &&
          (sh.sh_offset > size || sh.sh_size > size - sh.sh_offset)) {
        return "section #" + std::to_string(index) + " (" + std::to_string(sh.sh_size) +
               " bytes at " + hex(sh.sh_offset) + ") extends beyond the end of the file (" +
               std::to_string(size) + " bytes): truncated";
      }
      if (shstrndx == 0) {
        continue;
      }
      const char* name = elf_strptr(elf_, shstrndx, sh.sh_name);
      if (name == nullptr) {
        return "section #" + std::to_string(index) +
               " names an offset outside the section name string table";
      }
      const std::string_view n(name, ::strnlen(name, 256));
      if (n.starts_with("UPX") || n.starts_with(".upx")) {
        upx_sections_.insert(std::string(n));
      }
      if (n == ".note.go.buildid" || n == ".go.buildinfo" || n == ".gopclntab") {
        go_ = true;
      }
    }
    return std::nullopt;
  }

  // The bytes the loader maps at [vaddr, vaddr + length): PT_LOAD file bytes,
  // zeros for the memory-only tail of a segment. A range may continue into
  // the next segment (post-link tools such as patchelf leave .dynstr spanning
  // two adjacent PT_LOADs). nullopt when part of the range is not mapped.
  Result<std::optional<std::string>> read_vaddr(std::uint64_t vaddr, std::size_t length) {
    std::string out;
    out.reserve(length);
    while (out.size() < length) {
      const std::uint64_t at = vaddr + out.size();
      if (at < vaddr) {
        return std::optional<std::string>{};  // address overflow
      }
      const Phdr* seg = nullptr;
      for (const Phdr& p : layout_.phdrs) {
        if (p.type == kPtLoad && at >= p.vaddr && at - p.vaddr < p.memsz) {
          seg = &p;
          break;
        }
      }
      if (seg == nullptr) {
        return std::optional<std::string>{};
      }
      const std::uint64_t delta = at - seg->vaddr;
      const std::uint64_t want = length - out.size();
      if (delta < seg->filesz) {
        const std::size_t n =
            static_cast<std::size_t>(std::min<std::uint64_t>(want, seg->filesz - delta));
        auto bytes = src_.read(seg->offset + delta, n);
        if (!bytes) {
          return fail(std::move(bytes).error());
        }
        out += *bytes;
      } else {
        const std::size_t n =
            static_cast<std::size_t>(std::min<std::uint64_t>(want, seg->memsz - delta));
        out.append(n, '\0');
      }
    }
    return std::optional<std::string>(std::move(out));
  }

  // Dynamic section through libelf; a structural problem sets malformed_.
  Result<DynamicInfo> read_dynamic() {
    DynamicInfo info;
    std::optional<std::size_t> index;
    for (std::size_t i = 0; i < layout_.phdrs.size(); ++i) {
      if (layout_.phdrs[i].type == kPtDynamic) {
        index = i;
      }
    }
    if (!index.has_value() || layout_.phdrs[*index].filesz == 0) {
      return info;
    }
    info.present = true;
    const Phdr& p = layout_.phdrs[*index];
    Elf_Data* data = elf_getdata_rawchunk(elf_, static_cast<std::int64_t>(image_offset(*index)),
                                          static_cast<std::size_t>(p.filesz), ELF_T_DYN);
    if (data == nullptr) {
      malformed_ = "libelf cannot read PT_DYNAMIC: " + libelf_error();
      return info;
    }
    const std::size_t entsize = gelf_fsize(elf_, ELF_T_DYN, 1, EV_CURRENT);
    const std::size_t count = entsize == 0 ? 0 : static_cast<std::size_t>(p.filesz) / entsize;
    std::optional<std::uint64_t> strtab;
    std::optional<std::uint64_t> strsz;
    std::vector<std::pair<std::string, std::uint64_t>> wanted;  // (tag name, string offset)
    for (std::size_t i = 0; i < count; ++i) {
      GElf_Dyn dyn{};
      if (gelf_getdyn(data, static_cast<int>(i), &dyn) == nullptr) {
        malformed_ = "libelf cannot read dynamic entry #" + std::to_string(i);
        return info;
      }
      const std::int64_t tag = dyn.d_tag;
      const std::uint64_t val = dyn.d_un.d_val;
      if (tag == kDtNull) {
        break;
      }
      switch (tag) {
        case kDtNeeded:
          ++info.needed;
          break;
        case kDtSoname:
          info.soname = true;
          break;
        case kDtStrtab:
          strtab = val;
          break;
        case kDtStrsz:
          strsz = val;
          break;
        case kDtRpath:
          wanted.emplace_back("DT_RPATH", val);
          break;
        case kDtRunpath:
          wanted.emplace_back("DT_RUNPATH", val);
          break;
        case kDtBindNow:
          info.bind_now = true;
          break;
        case kDtFlags:
          info.bind_now = info.bind_now || (val & kDfBindNow) != 0;
          break;
        case kDtFlags1:
          info.bind_now = info.bind_now || (val & kDf1Now) != 0;
          info.pie_flag = (val & kDf1Pie) != 0;
          break;
        default:
          break;
      }
    }
    if (wanted.empty()) {
      return info;
    }
    if (!strtab.has_value() || !strsz.has_value()) {
      malformed_ = "DT_RPATH/DT_RUNPATH without DT_STRTAB and DT_STRSZ";
      return info;
    }
    for (const auto& [tag, offset] : wanted) {
      if (offset >= *strsz) {
        malformed_ = tag + " string offset " + hex(offset) + " lies outside DT_STRSZ";
        return info;
      }
      const std::uint64_t remaining = *strsz - offset;
      const std::size_t n =
          static_cast<std::size_t>(std::min<std::uint64_t>(remaining, kMaxElfStringBytes));
      auto mapped = read_vaddr(*strtab + offset, n);
      if (!mapped) {
        return fail(std::move(mapped).error());
      }
      if (!mapped->has_value()) {
        malformed_ = "DT_STRTAB (" + hex(*strtab) + ", " + std::to_string(*strsz) +
                     " bytes) lies outside every PT_LOAD segment";
        return info;
      }
      const std::string* bytes = &**mapped;
      const auto nul = bytes->find('\0');
      if (nul == std::string::npos) {
        malformed_ =
            tag + (remaining <= kMaxElfStringBytes ? " string is not NUL-terminated within DT_STRSZ"
                                                   : " string is longer than 4096 bytes");
        return info;
      }
      info.search_paths.emplace_back(tag, bytes->substr(0, nul));
    }
    return info;
  }

  NoteInfo read_notes() {
    NoteInfo info;
    for (std::size_t i = 0; i < layout_.phdrs.size(); ++i) {
      const Phdr& p = layout_.phdrs[i];
      if (p.type != kPtNote || p.filesz < 12 || p.filesz > kMaxElfNoteBytes) {
        continue;
      }
      Elf_Data* data = elf_getdata_rawchunk(elf_, static_cast<std::int64_t>(image_offset(i)),
                                            static_cast<std::size_t>(p.filesz),
                                            p.align == 8 ? ELF_T_NHDR8 : ELF_T_NHDR);
      if (data == nullptr || data->d_buf == nullptr) {
        continue;
      }
      const char* base = static_cast<const char*>(data->d_buf);
      std::size_t offset = 0;
      for (int guard = 0; guard < 4096 && offset < data->d_size; ++guard) {
        GElf_Nhdr nh{};
        std::size_t name_at = 0;
        std::size_t desc_at = 0;
        const std::size_t next = gelf_getnote(data, offset, &nh, &name_at, &desc_at);
        if (next == 0 || next <= offset) {
          break;
        }
        if (name_at <= data->d_size && nh.n_namesz <= data->d_size - name_at) {
          const std::string_view name(base + name_at, ::strnlen(base + name_at, nh.n_namesz));
          if (name == "GNU" && nh.n_type == kNtGnuAbiTag) {
            info.gnu_abi_tag = true;
          } else if (name == "Go" && nh.n_type == kNtGoBuildId) {
            info.go = true;
          }
        }
        offset = next;
      }
    }
    return info;
  }

  Result<void> check_packer() {
    std::vector<std::string> indicators;
    std::size_t markers = 0;
    std::set<std::uint64_t> seen;
    const auto find_marker = [&](std::uint64_t from, std::uint64_t to,
                                 std::string_view where) -> Result<void> {
      if (from >= to || to > src_.size()) {
        return ok();
      }
      auto window = src_.read(from, static_cast<std::size_t>(to - from));
      if (!window) {
        return fail(std::move(window).error());
      }
      const auto at = window->find("UPX!");
      if (at != std::string::npos && seen.insert(from + at).second) {
        ++markers;
        indicators.push_back("UPX! magic " + std::string(where) + " (offset " + hex(from + at) +
                             ")");
      }
      return ok();
    };
    const std::uint64_t size = src_.size();
    const std::uint64_t ph_end = layout_.phdr_end();
    if (auto r = find_marker(ph_end, std::min<std::uint64_t>(size, ph_end + kUpxWindow),
                             "right after the program headers (l_info)");
        !r) {
      return r;
    }
    if (auto r = find_marker(size > kUpxWindow ? size - kUpxWindow : 0, size,
                             "in the trailing PackHeader");
        !r) {
      return r;
    }
    for (const std::string& s : upx_sections_) {
      ++markers;
      indicators.push_back("section " + s);
    }
    const bool firmware =
        starts_with_any(ctx_.install_path, {"lib/firmware/", "usr/lib/firmware/"});
    // Packer layouts: a "shared object" without PT_DYNAMIC (a PIE always has
    // one) or a decompression arena (a PT_LOAD whose memory size dwarfs its
    // file size). With such a layout, read-only executable segments are
    // checked too: UPX 4 and marker-stripped variants map the compressed
    // payload R-X and unpack into the arena.
    bool packer_layout = layout_.type == kEtDyn && !has_segment(kPtDynamic);
    for (const Phdr& p : layout_.phdrs) {
      if (p.type == kPtLoad && p.memsz > p.filesz && p.memsz - p.filesz > kPackerArenaBytes &&
          p.memsz / std::max<std::uint64_t>(p.filesz, 1) >= 8) {
        packer_layout = true;
      }
    }
    bool entropy_hit = false;
    for (std::size_t i = 0; i < layout_.phdrs.size() && !firmware; ++i) {
      const Phdr& p = layout_.phdrs[i];
      if (p.type != kPtLoad || (p.flags & kPfX) == 0) {
        continue;
      }
      const bool wx = (p.flags & kPfW) != 0;
      if (wx ? p.filesz < kPackerMinSegmentBytes
             : (!packer_layout || p.filesz < kPackerMinPayloadBytes)) {
        continue;
      }
      std::array<std::uint64_t, 256> histogram{};
      if (auto r = src_.scan(p.offset, p.filesz,
                             [&](std::string_view chunk) {
                               for (const char c : chunk) {
                                 ++histogram[static_cast<std::uint8_t>(c)];
                               }
                             });
          !r) {
        return r;
      }
      const double entropy = histogram_entropy(histogram);
      if (entropy > kPackerEntropyThreshold) {
        entropy_hit = true;
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%.2f", entropy);
        indicators.push_back(
            "PT_LOAD #" + std::to_string(i) +
            (wx ? " is writable and executable ("
                : " is executable in a packer layout (no PT_DYNAMIC or a decompression arena; ") +
            std::to_string(p.filesz) + " bytes) with entropy " + buf +
            " bits/byte (threshold 7.4)");
      }
    }
    if (indicators.empty()) {
      return ok();
    }
    summary_.add(ElfWeakness::Packed);
    const bool strong = markers >= 2 || (markers >= 1 && entropy_hit);
    out_.add(kRuleElfPacker, Severity::High, strong ? Confidence::High : Confidence::Medium, 1.0,
             "packed executable: " + join(indicators, "; "), kPackerText);
    return ok();
  }

  [[nodiscard]] Severity raise_if_privileged(Severity base, Severity privileged) const {
    return ctx_.privilege.has_value() ? privileged : base;
  }

  void check_stack(bool has_gnu_stack) {
    std::vector<std::string> evidence;
    bool explicit_hit = false;
    for (std::size_t i = 0; i < layout_.phdrs.size(); ++i) {
      const Phdr& p = layout_.phdrs[i];
      if (p.type == kPtGnuStack && (p.flags & kPfX) != 0) {
        explicit_hit = true;
        evidence.push_back("PT_GNU_STACK requests an executable stack (" + flags_text(p.flags) +
                           ")");
        summary_.add(ElfWeakness::ExecutableStack);
      } else if (p.type == kPtLoad && (p.flags & kPfW) != 0 && (p.flags & kPfX) != 0) {
        explicit_hit = true;
        evidence.push_back("PT_LOAD #" + std::to_string(i) + " (" + std::to_string(p.filesz) +
                           " bytes at " + hex(p.offset) + ") is writable and executable (" +
                           flags_text(p.flags) + ")");
        summary_.add(ElfWeakness::WritableExecutable);
      }
    }
    if (!has_gnu_stack && dynamic_.present) {
      evidence.push_back(
          "no PT_GNU_STACK header: glibc then treats the stack as executable (thread stacks, "
          "dlopen) and several architectures default to an executable process stack");
      summary_.add(ElfWeakness::NoGnuStack);
    }
    if (evidence.empty()) {
      return;
    }
    out_.add(kRuleElfExecStack, raise_if_privileged(Severity::Medium, Severity::High),
             explicit_hit ? Confidence::High : Confidence::Medium, 1.0, join(evidence, "; "),
             kExecStackText);
  }

  void check_search_paths() {
    std::vector<std::string> evidence;
    const std::optional<std::string_view> install_dir =
        ctx_.install_path.empty() ? std::nullopt
                                  : std::optional<std::string_view>(dirname_of(ctx_.install_path));
    for (const auto& [tag, value] : dynamic_.search_paths) {
      std::size_t start = 0;
      for (;;) {
        const std::size_t colon = value.find(':', start);
        const std::string_view element = std::string_view(value).substr(
            start, colon == std::string::npos ? std::string::npos : colon - start);
        if (auto why = dangerous_search_path(element, install_dir); why.has_value()) {
          evidence.push_back(tag + " '" + value + "': " + *why);
        }
        if (colon == std::string::npos) {
          break;
        }
        start = colon + 1;
      }
    }
    if (layout_.interp.has_value()) {
      const std::string& interp = *layout_.interp;
      if (interp.empty() || interp[0] != '/') {
        evidence.push_back("PT_INTERP loader '" + interp +
                           "' is a relative path (resolved against the working directory)");
      } else if (auto why = dangerous_search_path(interp, std::nullopt); why.has_value()) {
        evidence.push_back("PT_INTERP loader '" + interp + "': " + *why);
      }
    }
    if (evidence.empty()) {
      return;
    }
    summary_.add(ElfWeakness::DangerousSearchPath);
    out_.add(kRuleElfSearchPath, raise_if_privileged(Severity::High, Severity::Critical),
             Confidence::High, 1.0, join(evidence, "; "), kSearchPathText);
  }

  void check_relocation(bool has_relro) {
    if (go_) {
      return;  // non-PIE static linking is the Go toolchain default
    }
    std::vector<std::string> evidence;
    if (layout_.type == kEtExec && !pie_exempt_name(ctx_.install_path)) {
      evidence.push_back(
          "not a position-independent executable (ET_EXEC): its code is mapped "
          "at a fixed address");
      summary_.add(ElfWeakness::NoPie);
    }
    if (dynamic_.present && !has_relro) {
      evidence.push_back("no PT_GNU_RELRO: relocation tables and the GOT stay writable");
      summary_.add(ElfWeakness::NoRelro);
    }
    const bool executable = layout_.type == kEtExec || layout_.interp.has_value();
    if (ctx_.privilege.has_value() && executable && dynamic_.present && has_relro &&
        !dynamic_.bind_now) {
      evidence.push_back("no BIND_NOW: only partial RELRO, the GOT stays writable");
      summary_.add(ElfWeakness::NoBindNow);
    }
    if (evidence.empty()) {
      return;
    }
    const bool privileged = ctx_.privilege.has_value();
    out_.add(kRuleElfRelocation, privileged ? Severity::Medium : Severity::Low, Confidence::High,
             privileged ? 1.0 : kUnprivilegedHygieneWeight, join(evidence, "; "), kRelocationText);
  }

  ByteAccess& src_;
  std::string* full_image_;
  const ElfObjectContext& ctx_;
  ObjectFindings out_;
  Layout layout_;
  std::map<std::size_t, std::uint64_t> rebased_;
  Elf* elf_{nullptr};
  std::optional<std::string> malformed_;
  std::set<std::string> upx_sections_;
  bool go_{false};
  DynamicInfo dynamic_;
  NoteInfo notes_;
  ElfSummary summary_;
};

}  // namespace

// --- Public helpers -------------------------------------------------------------------------

double histogram_entropy(const std::array<std::uint64_t, 256>& histogram) noexcept {
  std::uint64_t total = 0;
  for (const std::uint64_t n : histogram) {
    total += n;
  }
  if (total == 0) {
    return 0.0;
  }
  double h = 0.0;
  const double t = static_cast<double>(total);
  for (const std::uint64_t n : histogram) {
    if (n != 0) {
      const double p = static_cast<double>(n) / t;
      h -= p * std::log2(p);
    }
  }
  return h;
}

std::optional<std::string> dangerous_search_path(std::string_view element,
                                                 std::optional<std::string_view> install_dir) {
  if (element.empty()) {
    return "empty entry: the loader searches the current working directory";
  }
  std::string joined;
  if (element.starts_with("$ORIGIN") || element.starts_with("${ORIGIN}")) {
    const std::string_view rest = element.substr(element.starts_with("$ORIGIN") ? 7 : 9);
    if (!rest.empty() && rest.front() != '/') {
      return std::nullopt;  // not the $ORIGIN token: ld.so ignores the entry
    }
    if (!install_dir.has_value()) {
      return std::nullopt;  // unknown location: $ORIGIN cannot be resolved
    }
    joined = "/" + std::string(*install_dir) + std::string(rest);
  } else if (element.front() == '/') {
    joined = std::string(element);
  } else {
    return "relative entry '" + printable_excerpt(element, 256) +
           "' is resolved against the current working directory";
  }
  // Lexical normalisation. ".." at the root stays at the root, exactly as
  // the kernel resolves it, so only the resulting directory matters.
  std::vector<std::string_view> parts;
  std::size_t at = 0;
  const std::string_view text = joined;
  while (at <= text.size()) {
    const std::size_t slash = text.find('/', at);
    const std::string_view part =
        text.substr(at, slash == std::string_view::npos ? std::string_view::npos : slash - at);
    if (part == "..") {
      if (!parts.empty()) {
        parts.pop_back();
      }
    } else if (!part.empty() && part != ".") {
      parts.push_back(part);
    }
    if (slash == std::string_view::npos) {
      break;
    }
    at = slash + 1;
  }
  std::string normalized = "/";
  for (std::size_t i = 0; i < parts.size(); ++i) {
    normalized += std::string(parts[i]);
    if (i + 1 < parts.size()) {
      normalized += '/';
    }
  }
  static constexpr std::array<std::string_view, 8> kWritable = {
      "/tmp", "/var/tmp", "/dev/shm", "/run/lock", "/var/lock", "/run/user", "/home", "/var/crash"};
  for (const std::string_view dir : kWritable) {
    if (normalized == dir || normalized.starts_with(std::string(dir) + "/")) {
      return "'" + printable_excerpt(element, 256) + "' resolves to " +
             printable_excerpt(normalized, 256) + ", a directory other users can write to";
    }
  }
  return std::nullopt;
}

std::uint64_t elf_image_budget(std::uint32_t max_memory_mb) noexcept {
  constexpr std::uint64_t kMiB = 1024U * 1024U;
  const std::uint64_t quarter = static_cast<std::uint64_t>(max_memory_mb) * kMiB / 4U;
  return std::clamp<std::uint64_t>(quarter, 16U * kMiB, 512U * kMiB);
}

bool is_installed_payload(const ManifestEntry& e) {
  if (e.stream == EntryStream::DebData) {
    return true;
  }
  if (e.stream != EntryStream::ArchPackage) {
    return false;
  }
  // pacman reads the top-level dot files itself and never installs them.
  const ingestion::NormalizedPath np = ingestion::normalize_member_path(e.path);
  if (np.path.find('/') == std::string::npos && !np.path.empty() && np.path.front() == '.') {
    return false;
  }
  return true;
}

std::optional<std::string> entry_privilege(const ManifestEntry& e) {
  if (!is_installed_payload(e) || (e.type != EntryType::Regular && e.type != EntryType::Hardlink)) {
    return std::nullopt;
  }
  std::vector<std::string> parts;
  if ((e.mode & 04000U) != 0) {
    parts.push_back(e.uid == 0 ? "setuid root" : "setuid uid " + std::to_string(e.uid));
  }
  if ((e.mode & 02000U) != 0) {
    parts.push_back("setgid gid " + std::to_string(e.gid));
  }
  if (e.capability.has_value() && (!e.capability->well_formed || e.capability->permitted != 0 ||
                                   e.capability->inheritable != 0)) {
    parts.push_back("file capabilities " + ingestion::describe_file_capability(*e.capability));
  }
  if (parts.empty()) {
    return std::nullopt;
  }
  std::string out;
  for (const std::string& p : parts) {
    if (!out.empty()) {
      out += ", ";
    }
    out += p;
  }
  return out;
}

Result<ElfObjectResult> analyze_elf_image(std::string_view bytes, const ElfObjectContext& context,
                                          const ElfOptions& options) {
  MemoryAccess access(bytes);
  if (bytes.size() > std::max(options.max_image_bytes, kMinElfImageBytes)) {
    ObjectAnalyzer analyzer(access, nullptr, context);
    return analyzer.run();
  }
  std::string image(bytes);  // libelf needs a private, writable buffer
  MemoryAccess own_access(image);
  ObjectAnalyzer analyzer(own_access, &image, context);
  return analyzer.run();
}

Result<ElfAnalysis> analyze_elfs(const PackageManifest& manifest, BlobSource& blobs,
                                 const ElfOptions& options) {
  ElfAnalysis out;
  FindingBudget budget(kMaxElfFindingsPerRule);
  const std::uint64_t image_limit = std::max(options.max_image_bytes, kMinElfImageBytes);
  for (const std::uint32_t index : manifest.elf_candidates) {
    const ManifestEntry& e = manifest.entries[index];
    if (e.type != EntryType::Regular || !e.has_blob || !e.sha256.has_value()) {
      return fail(ErrorCode::InternalProtocol, "ELF candidate is not a regular file with a blob");
    }
    auto size = blobs.size(index);
    if (!size) {
      return fail(std::move(size).error());
    }
    if (*size != e.size) {
      return fail(ErrorCode::InternalProtocol,
                  "workspace does not match the package manifest: ELF blob size differs");
    }
    ElfObjectContext ctx;
    ctx.artifact_path = ingestion::display_path(e).substr(0, kMaxArtifactPathLength);
    const ingestion::NormalizedPath np = ingestion::normalize_member_path(e.path);
    ctx.install_path =
        (e.stream == EntryStream::DebData || e.stream == EntryStream::ArchPackage) && !np.escapes
            ? np.path
            : std::string{};
    ctx.digest = *e.sha256;
    ctx.privilege = entry_privilege(e);
    ctx.architecture = manifest.metadata.architecture;

    Result<ElfObjectResult> result = fail(ErrorCode::InternalInvariant, "unreachable");
    if (e.size <= image_limit) {
      auto content = blobs.read(index, 0, static_cast<std::size_t>(e.size));
      if (!content) {
        return fail(std::move(content).error());
      }
      if (content->size() != e.size) {
        return fail(ErrorCode::InternalProtocol,
                    "workspace does not match the package manifest: short ELF blob");
      }
      auto digest = sha256_buffer(std::string_view(*content));
      if (!digest) {
        return fail(std::move(digest).error());
      }
      if (*digest != *e.sha256) {
        return fail(ErrorCode::InternalProtocol,
                    "workspace does not match the package manifest: ELF digest differs");
      }
      MemoryAccess access(*content);
      ObjectAnalyzer analyzer(access, &*content, ctx);
      result = analyzer.run();
    } else {
      auto hasher = Sha256Hasher::create();
      if (!hasher) {
        return fail(std::move(hasher).error());
      }
      for (std::uint64_t offset = 0; offset < e.size;) {
        const std::size_t n =
            static_cast<std::size_t>(std::min<std::uint64_t>(e.size - offset, kHashChunk));
        auto chunk = blobs.read(index, offset, n);
        if (!chunk) {
          return fail(std::move(chunk).error());
        }
        if (chunk->size() != n) {
          return fail(ErrorCode::InternalProtocol,
                      "workspace does not match the package manifest: short ELF blob");
        }
        if (auto r = hasher->update(std::string_view(*chunk)); !r) {
          return fail(std::move(r).error());
        }
        offset += n;
      }
      auto digest = hasher->finalize();
      if (!digest) {
        return fail(std::move(digest).error());
      }
      if (*digest != *e.sha256) {
        return fail(ErrorCode::InternalProtocol,
                    "workspace does not match the package manifest: ELF digest differs");
      }
      BlobAccess access(blobs, index, e.size);
      ObjectAnalyzer analyzer(access, nullptr, ctx);
      result = analyzer.run();
    }
    if (!result) {
      return fail(std::move(result).error());
    }
    for (Finding& f : result->findings) {
      budget.add(std::move(f));
    }
    out.summaries[index] = std::move(result->summary);
  }
  out.findings = budget.take();
  return out;
}

}  // namespace packguard::analyzers
