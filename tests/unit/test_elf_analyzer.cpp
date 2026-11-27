// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 4A: ELF hardening analyzer (libelf over bounded images, condensed
// images, calibration exemptions, malformation, output bounds).

#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/analyzers/finding_budget.hpp>
#include <packguard/core/finding.hpp>

#include "corpus_builder.hpp"
#include "phase4_test_support.hpp"

using namespace packguard;
using namespace packguard::analyzers;
using packguard::test::contains;
using packguard::test::count_rule;
using packguard::test::only_rule;

namespace {

struct Run {
  std::string install = "usr/bin/tool";
  std::optional<std::string> privilege;
  std::optional<std::string> architecture;
  std::uint64_t max_image = kDefaultElfImageBytes;

  Run& at(std::string path) {
    install = std::move(path);
    return *this;
  }
  Run& privileged(std::string why) {
    privilege = std::move(why);
    return *this;
  }
  Run& arch(std::string a) {
    architecture = std::move(a);
    return *this;
  }
  Run& image(std::uint64_t bytes) {
    max_image = bytes;
    return *this;
  }
};

ElfObjectResult analyse(const std::string& bytes, const Run& run = Run()) {
  ElfObjectContext ctx;
  ctx.artifact_path = "data/" + run.install;
  ctx.install_path = run.install;
  ctx.digest = test::digest_of(bytes);
  ctx.privilege = run.privilege;
  ctx.architecture = run.architecture;
  ElfOptions options;
  options.max_image_bytes = run.max_image;
  auto r = analyze_elf_image(bytes, ctx, options);
  REQUIRE(r.has_value());
  CHECK(r->findings.size() <= kElfRuleCount);
  for (const Finding& f : r->findings) {
    INFO(f.rule_id << ": " << f.evidence);
    CHECK(validate_finding(f).has_value());
    CHECK(f.category == Category::Elf);
    CHECK(f.artifact_sha256 == ctx.digest);
    CHECK(f.artifact_path == ctx.artifact_path);
  }
  return std::move(*r);
}

// Larger than kMinElfImageBytes, so the condensed-image path can be forced.
corpus::ElfSpec big(corpus::ElfSpec spec) {
  spec.text = std::string(8192, 'P');
  return spec;
}

void put64(std::string& b, std::size_t at, std::uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    b[at + static_cast<std::size_t>(i)] = static_cast<char>((v >> (8 * i)) & 0xffU);
  }
}
void put32(std::string& b, std::size_t at, std::uint32_t v) {
  for (int i = 0; i < 4; ++i) {
    b[at + static_cast<std::size_t>(i)] = static_cast<char>((v >> (8 * i)) & 0xffU);
  }
}
void put16(std::string& b, std::size_t at, std::uint16_t v) {
  b[at] = static_cast<char>(v & 0xffU);
  b[at + 1] = static_cast<char>(v >> 8U);
}
std::uint64_t get64(const std::string& b, std::size_t at) {
  std::uint64_t v = 0;
  for (int i = 7; i >= 0; --i) {
    v = (v << 8U) | static_cast<std::uint8_t>(b[at + static_cast<std::size_t>(i)]);
  }
  return v;
}

// Program header i of a little-endian ELF64 built with ElfSpec{} defaults:
// 0 INTERP, 1 LOAD (R), 2 LOAD (RW), 3 DYNAMIC, 4 LOAD (R-X), 5 GNU_STACK, 6 GNU_RELRO.
std::size_t phdr(std::size_t i) {
  return 64 + i * 56;
}

// Rewrites the value of the first dynamic entry with `tag`.
void patch_dynamic(std::string& b, std::uint64_t tag, std::uint64_t value) {
  const std::size_t dyn = static_cast<std::size_t>(get64(b, phdr(3) + 8));
  for (std::size_t at = dyn;; at += 16) {
    REQUIRE(at + 16 <= b.size());
    if (get64(b, at) == tag) {
      put64(b, at + 8, value);
      return;
    }
    REQUIRE(get64(b, at) != 0);
  }
}

}  // namespace

TEST_CASE("A fully hardened PIE, shared library, Go and Rust-style binaries are clean", "[elf]") {
  for (const auto& [name, bytes, kind] :
       std::vector<std::tuple<std::string, std::string, ElfObjectKind>>{
           {"pie", corpus::minimal_elf(), ElfObjectKind::PieExecutable},
           {"library", corpus::elf_fixtures::shared_library(), ElfObjectKind::SharedObject},
           {"go static", corpus::elf_fixtures::go_static(), ElfObjectKind::Executable},
       }) {
    INFO(name);
    const ElfObjectResult r = analyse(bytes, Run().arch("amd64"));
    CHECK(r.findings.empty());
    CHECK(r.summary.kind == kind);
    CHECK(r.summary.userland);
    CHECK_FALSE(r.summary.weak());
  }
  CHECK(analyse(corpus::elf_fixtures::go_static()).summary.go);
  // A static-pie (ET_DYN with DF_1_PIE, no PT_INTERP) like Rust/musl output.
  corpus::ElfSpec static_pie;
  static_pie.interp.clear();
  static_pie.needed.clear();
  static_pie.gnu_abi_note = true;
  const ElfObjectResult r = analyse(corpus::build_elf(static_pie));
  CHECK(r.findings.empty());
  CHECK(r.summary.userland);
}

TEST_CASE("ELF-HARD-001: executable stack, missing PT_GNU_STACK, W+X segments", "[elf][hard]") {
  {
    const ElfObjectResult r = analyse(corpus::elf_fixtures::exec_stack());
    const Finding& f = only_rule(r.findings, kRuleElfExecStack);
    CHECK(f.severity == Severity::Medium);
    CHECK(f.confidence == Confidence::High);
    CHECK(contains(f.evidence, "PT_GNU_STACK requests an executable stack (RWX)"));
    CHECK(r.summary.weak());
  }
  {
    const ElfObjectResult r = analyse(corpus::elf_fixtures::wx_segment());
    const Finding& f = only_rule(r.findings, kRuleElfExecStack);
    CHECK(contains(f.evidence, "is writable and executable (RWX)"));
    CHECK(count_rule(r.findings, kRuleElfPacker) == 0);  // low-entropy filler: not a packer
  }
  {
    corpus::ElfSpec s;
    s.gnu_stack = false;
    const Finding& f = only_rule(analyse(corpus::build_elf(s)).findings, kRuleElfExecStack);
    CHECK(f.confidence == Confidence::Medium);
    CHECK(contains(f.evidence, "no PT_GNU_STACK"));
  }
  {
    // Static executables without PT_DYNAMIC: a missing PT_GNU_STACK is left to the kernel.
    corpus::ElfSpec s;
    s.gnu_stack = false;
    s.dynamic = false;
    s.relro = false;
    s.interp.clear();
    s.gnu_abi_note = true;
    s.type = 2;
    CHECK(count_rule(analyse(corpus::build_elf(s)).findings, kRuleElfExecStack) == 0);
  }
  const Finding& privileged = only_rule(
      analyse(corpus::elf_fixtures::exec_stack(), Run().privileged("setuid root")).findings,
      kRuleElfExecStack);
  CHECK(privileged.severity == Severity::High);
  CHECK(contains(privileged.evidence, "the file is privileged (setuid root)"));
}

TEST_CASE("ELF-HARD-002: dangerous RPATH/RUNPATH entries and loaders", "[elf][hard]") {
  {
    const ElfObjectResult r = analyse(corpus::elf_fixtures::tmp_runpath());
    const Finding& f = only_rule(r.findings, kRuleElfSearchPath);
    CHECK(f.severity == Severity::High);
    CHECK(contains(f.evidence, "'/tmp/lib' resolves to /tmp/lib"));
    CHECK_FALSE(contains(f.evidence, "'$ORIGIN/../lib' resolves"));  // /usr/lib: fine
  }
  CHECK(
      only_rule(
          analyse(corpus::elf_fixtures::tmp_runpath(), Run().privileged("setgid gid 42")).findings,
          kRuleElfSearchPath)
          .severity == Severity::Critical);
  const auto search = [](std::vector<std::string> rpath, std::vector<std::string> runpath,
                         const std::string& install) {
    corpus::ElfSpec s;
    s.rpath = std::move(rpath);
    s.runpath = std::move(runpath);
    return analyse(corpus::build_elf(s), Run().at(install));
  };
  CHECK(search({"/usr/lib/x"}, {"$ORIGIN:$ORIGIN/../lib/x86_64-linux-gnu"}, "opt/app/bin/x")
            .findings.empty());
  CHECK(
      contains(only_rule(search({"/usr/lib::/opt/x"}, {}, "usr/bin/x").findings, kRuleElfSearchPath)
                   .evidence,
               "DT_RPATH '/usr/lib::/opt/x': empty entry"));
  CHECK(count_rule(search({}, {"/usr/lib:"}, "usr/bin/x").findings, kRuleElfSearchPath) == 1);
  CHECK(contains(only_rule(search({}, {"lib"}, "usr/bin/x").findings, kRuleElfSearchPath).evidence,
                 "relative entry 'lib'"));
  CHECK(count_rule(search({}, {"/home/build/lib"}, "usr/bin/x").findings, kRuleElfSearchPath) == 1);
  CHECK(
      contains(only_rule(search({}, {"$ORIGIN/../../../../../../var/tmp/x"}, "usr/bin/x").findings,
                         kRuleElfSearchPath)
                   .evidence,
               "resolves to /var/tmp/x"));
  CHECK(search({}, {"/tmpfoo:/usr/local/lib"}, "usr/bin/x").findings.empty());
  // Unknown install location (e.g. a PKGBUILD directory): $ORIGIN is not resolved.
  CHECK(search({}, {"$ORIGIN/../../tmp"}, "").findings.empty());
  CHECK(count_rule(search({}, {"$ORIGIN/../../tmp"}, "usr/bin/x").findings, kRuleElfSearchPath) ==
        1);
  // Multiple entries are all examined.
  CHECK(count_rule(search({"/usr/lib"}, {"/dev/shm/x"}, "usr/bin/x").findings,
                   kRuleElfSearchPath) == 1);
  for (const char* loader : {"ld.so", "/tmp/ld-linux-x86-64.so.2"}) {
    INFO(loader);
    corpus::ElfSpec s;
    s.interp = loader;
    CHECK(contains(only_rule(analyse(corpus::build_elf(s)).findings, kRuleElfSearchPath).evidence,
                   "PT_INTERP"));
  }
}

TEST_CASE("Dynamic strings are read through the loader's view of PT_LOAD segments", "[elf][hard]") {
  // patchelf-style layouts leave .dynstr spanning two adjacent PT_LOADs.
  corpus::ElfSpec s;
  s.runpath = {"/tmp/spanning-entry"};
  const std::string base = corpus::build_elf(s);
  std::uint64_t strtab = 0;
  const std::size_t dyn = static_cast<std::size_t>(get64(base, phdr(3) + 8));
  for (std::size_t at = dyn; get64(base, at) != 0; at += 16) {
    if (get64(base, at) == 5) {
      strtab = get64(base, at + 8);
    }
  }
  REQUIRE(strtab != 0);
  const std::uint64_t cut = strtab + 1 + 10 + 5;  // inside "/tmp/spanning-entry"
  const std::uint64_t dyn_end = get64(base, phdr(2) + 8) + get64(base, phdr(2) + 32);
  std::string spanning = base;
  put64(spanning, phdr(1) + 32, cut);  // PT_LOAD #1 (R) now ends inside the string
  put64(spanning, phdr(1) + 40, cut);
  for (const std::size_t field : {8U, 16U, 24U}) {  // PT_LOAD #2 (RW) starts there
    put64(spanning, phdr(2) + field, cut);
  }
  put64(spanning, phdr(2) + 32, dyn_end - cut);
  put64(spanning, phdr(2) + 40, dyn_end - cut);
  const ElfObjectResult r = analyse(spanning);
  CHECK(contains(only_rule(r.findings, kRuleElfSearchPath).evidence, "'/tmp/spanning-entry'"));
  // With a gap after the cut the string is not mapped at all.
  std::string gap = base;
  put64(gap, phdr(1) + 32, cut);
  put64(gap, phdr(1) + 40, cut);
  CHECK(contains(only_rule(analyse(gap).findings, kRuleElfMalformed).evidence,
                 "outside every PT_LOAD"));
}

TEST_CASE("dangerous_search_path normalises like the kernel", "[elf][hard]") {
  CHECK(dangerous_search_path("", std::nullopt).has_value());
  CHECK(dangerous_search_path("x/lib", std::nullopt).has_value());
  CHECK(dangerous_search_path("$LIB/x", std::nullopt).has_value());
  CHECK_FALSE(dangerous_search_path("/usr/$LIB/x", std::nullopt).has_value());
  CHECK(dangerous_search_path("/usr/../tmp/./x", std::nullopt).has_value());
  CHECK(dangerous_search_path("/run/user/1000", std::nullopt).has_value());
  CHECK(dangerous_search_path("/run/lock", std::nullopt).has_value());
  CHECK_FALSE(dangerous_search_path("/run/systemd", std::nullopt).has_value());
  CHECK_FALSE(dangerous_search_path("$ORIGIN/../lib", std::nullopt).has_value());
  CHECK_FALSE(dangerous_search_path("$ORIGINAL", "usr/bin").has_value());  // not the token
  CHECK_FALSE(dangerous_search_path("${ORIGIN}/../lib", "usr/bin").has_value());
  CHECK(dangerous_search_path("${ORIGIN}/../../tmp", "usr/bin").has_value());
  // ".." at the root stays at the root: $ORIGIN/../../../../lib from usr/lib/x is /lib.
  CHECK_FALSE(dangerous_search_path("$ORIGIN/../../../../lib", "usr/lib/x86_64-linux-gnu"));
}

TEST_CASE("ELF-HARD-003: PIE, RELRO and BIND_NOW, with calibrated weights", "[elf][hard]") {
  {
    const ElfObjectResult r = analyse(corpus::elf_fixtures::no_pie());
    const Finding& f = only_rule(r.findings, kRuleElfRelocation);
    CHECK(f.severity == Severity::Low);
    CHECK(f.score_weight == kUnprivilegedHygieneWeight);
    CHECK(contains(f.evidence, "not a position-independent executable"));
    CHECK_FALSE(contains(f.evidence, "BIND_NOW"));  // only for privileged executables
    CHECK(r.summary.kind == ElfObjectKind::Executable);
  }
  {
    const Finding& f =
        only_rule(analyse(corpus::elf_fixtures::no_pie(), Run().privileged("setuid root")).findings,
                  kRuleElfRelocation);
    CHECK(f.severity == Severity::Medium);
    CHECK(f.score_weight == 1.0);
    CHECK(contains(f.evidence, "no BIND_NOW"));
  }
  {
    corpus::ElfSpec s;
    s.relro = false;
    CHECK(contains(only_rule(analyse(corpus::build_elf(s)).findings, kRuleElfRelocation).evidence,
                   "no PT_GNU_RELRO"));
  }
  {
    // Privileged PIE with RELRO but lazy binding.
    corpus::ElfSpec s;
    s.bind_now = false;
    CHECK(analyse(corpus::build_elf(s)).findings.empty());
    CHECK(count_rule(analyse(corpus::build_elf(s), Run().privileged("cap_net_raw=ep")).findings,
                     kRuleElfRelocation) == 1);
  }
  {
    // ET_EXEC files named like libraries, objects or modules are not judged as executables.
    for (const char* install : {"usr/lib/libx.so", "usr/lib/libx.so.1.2", "usr/lib/crt1.o"}) {
      INFO(install);
      CHECK(analyse(corpus::elf_fixtures::no_pie(), Run().at(install)).findings.empty());
    }
  }
  {
    // Go: the toolchain links non-PIE by default; detected by note or section.
    corpus::ElfSpec s;
    s.type = 2;
    s.pie_flag = false;
    s.relro = false;
    s.section_names = {".text", ".note.go.buildid", ".gopclntab"};
    const ElfObjectResult r = analyse(corpus::build_elf(s));
    CHECK(r.findings.empty());
    CHECK(r.summary.go);
  }
}

TEST_CASE("ELF-PACK-001: UPX markers, sections and entropy heuristics", "[elf][packer]") {
  {
    const ElfObjectResult r = analyse(corpus::elf_fixtures::upx_packed());
    const Finding& f = only_rule(r.findings, kRuleElfPacker);
    CHECK(f.severity == Severity::High);
    CHECK(f.confidence == Confidence::High);
    CHECK(contains(f.evidence, "l_info"));
    CHECK(contains(f.evidence, "PackHeader"));
    CHECK(contains(f.evidence, "bits/byte (threshold 7.4)"));
    CHECK(r.summary.kind == ElfObjectKind::StaticImage);  // no userland markers, no arch
    CHECK(count_rule(r.findings, kRuleElfExecStack) == 0);
    // With the package architecture known, GNU_STACK marks it userland: RWX is reported too.
    CHECK(count_rule(analyse(corpus::elf_fixtures::upx_packed(), Run().arch("amd64")).findings,
                     kRuleElfExecStack) == 1);
  }
  {
    corpus::ElfSpec s;
    s.section_names = {"UPX0", "UPX1"};
    const Finding& f = only_rule(analyse(corpus::build_elf(s)).findings, kRuleElfPacker);
    CHECK(f.confidence == Confidence::High);
    CHECK(contains(f.evidence, "section UPX0"));
  }
  {
    corpus::ElfSpec s;  // a single marker: medium confidence
    s.trailer = "UPX!";
    CHECK(only_rule(analyse(corpus::build_elf(s)).findings, kRuleElfPacker).confidence ==
          Confidence::Medium);
  }
  {
    // Marker-stripped modern UPX: high-entropy R-X payload in an ET_DYN without PT_DYNAMIC.
    corpus::ElfSpec s;
    s.interp.clear();
    s.dynamic = false;
    s.relro = false;
    s.text = corpus::pseudo_random(96 * 1024, 77);
    CHECK(contains(only_rule(analyse(corpus::build_elf(s)).findings, kRuleElfPacker).evidence,
                   "packer layout"));
    s.type = 2;  // a static ET_EXEC with dense code is not a packer layout
    CHECK(count_rule(analyse(corpus::build_elf(s)).findings, kRuleElfPacker) == 0);
  }
  {
    corpus::ElfSpec s;  // tiny W+X segments are below the statistical floor
    s.wx_text = true;
    s.text = corpus::pseudo_random(512, 5);
    CHECK(count_rule(analyse(corpus::build_elf(s)).findings, kRuleElfPacker) == 0);
  }
  // The upx tool itself contains "UPX!" strings, but not at the marker positions.
  corpus::ElfSpec tool;
  tool.text = std::string(4096, 'P') + "UPX!" + std::string(4096, 'P');
  CHECK(analyse(corpus::build_elf(tool)).findings.empty());
  // Firmware is excluded from the entropy heuristic (encrypted/compressed blobs are normal).
  corpus::ElfSpec firmware;
  firmware.interp.clear();
  firmware.dynamic = false;
  firmware.relro = false;
  firmware.gnu_stack = false;
  firmware.wx_text = true;
  firmware.text = corpus::pseudo_random(8192, 9);
  CHECK(analyse(corpus::build_elf(firmware), Run().at("lib/firmware/vendor/fw.elf"))
            .findings.empty());
  CHECK(count_rule(analyse(corpus::build_elf(firmware)).findings, kRuleElfPacker) == 1);
}

TEST_CASE("histogram_entropy, elf_image_budget", "[elf]") {
  std::array<std::uint64_t, 256> flat{};
  flat.fill(10);
  CHECK(histogram_entropy(flat) == 8.0);
  std::array<std::uint64_t, 256> single{};
  single[7] = 1000;
  CHECK(histogram_entropy(single) == 0.0);
  CHECK(histogram_entropy(std::array<std::uint64_t, 256>{}) == 0.0);
  constexpr std::uint64_t kMiB = 1024U * 1024U;
  CHECK(elf_image_budget(1024) == 256 * kMiB);
  CHECK(elf_image_budget(16) == 16 * kMiB);
  CHECK(elf_image_budget(8192) == 512 * kMiB);
}

TEST_CASE("ELF-MALFORM-001: truncated and inconsistent headers", "[elf][malformed]") {
  const std::string good = corpus::minimal_elf();
  std::vector<std::pair<std::string, std::string>> cases;
  cases.emplace_back("16-byte ELF identification", good.substr(0, 7));
  cases.emplace_back("no ELF magic", "\x80" + good.substr(1));
  cases.emplace_back("truncated ELF header", good.substr(0, 40));
  cases.emplace_back("extends beyond the end of the file", corpus::elf_fixtures::truncated());
  {
    std::string b = good;
    put32(b, 20, 2);
    cases.emplace_back("not EV_CURRENT", b);
  }
  {
    std::string b = good;
    put16(b, 16, 0);
    cases.emplace_back("ET_NONE", b);
  }
  {
    std::string b = good;
    put16(b, 52, 60);
    cases.emplace_back("e_ehsize is 60", b);
  }
  {
    std::string b = good;
    put16(b, 54, 48);
    cases.emplace_back("e_phentsize is 48", b);
  }
  {
    std::string b = good;
    put64(b, 32, 1U << 20U);
    cases.emplace_back("program header table", b);
  }
  {
    std::string b = good;
    put16(b, 56, 0);
    cases.emplace_back("no program headers", b);
  }
  {
    std::string b = good;
    put64(b, phdr(4) + 40, 1);  // p_memsz < p_filesz
    cases.emplace_back("larger than p_memsz", b);
  }
  {
    std::string b = good;
    put64(b, phdr(4) + 16, get64(b, phdr(4) + 16) + 1);
    cases.emplace_back("not congruent", b);
  }
  {
    std::string b = good;
    put32(b, phdr(5), 2);  // GNU_STACK -> a second PT_DYNAMIC
    cases.emplace_back("more than one PT_DYNAMIC", b);
  }
  {
    std::string b = good;
    const std::size_t interp = static_cast<std::size_t>(get64(b, phdr(0) + 8));
    b[interp + 27] = 'X';
    cases.emplace_back("not NUL-terminated", b);
  }
  {
    corpus::ElfSpec s;
    s.section_names = {".text"};
    std::string b = corpus::build_elf(s);
    put64(b, 40, b.size() - 10);
    cases.emplace_back("section header table", b);
    std::string c = corpus::build_elf(s);
    put16(c, 62, 9);
    cases.emplace_back("e_shstrndx 9", c);
    std::string d = corpus::build_elf(s);
    put16(d, 58, 32);
    cases.emplace_back("e_shentsize", d);
  }
  {
    corpus::ElfSpec s;
    s.runpath = {"/usr/lib/x"};
    std::string b = corpus::build_elf(s);
    patch_dynamic(b, 10, 2);  // DT_STRSZ too small for the RUNPATH string
    cases.emplace_back("outside DT_STRSZ", b);
    std::string c = corpus::build_elf(s);
    patch_dynamic(c, 5, 0x7fff0000);  // DT_STRTAB outside every PT_LOAD
    cases.emplace_back("outside every PT_LOAD", c);
  }
  for (const auto& [needle, bytes] : cases) {
    INFO(needle);
    const ElfObjectResult r = analyse(bytes);
    const Finding& f = only_rule(r.findings, kRuleElfMalformed);
    CHECK(f.severity == Severity::High);
    CHECK(contains(f.evidence, needle));
    CHECK(r.summary.kind == ElfObjectKind::Malformed);
    CHECK(r.summary.weak());
    CHECK(r.findings.size() == 1);
  }
}

TEST_CASE("Classification: debug info, objects, foreign machines, 32-bit and big-endian", "[elf]") {
  // Separate debug info keeps the program headers of a binary whose bytes are gone.
  const ElfObjectResult debug =
      analyse(corpus::elf_fixtures::truncated(), Run().at("usr/lib/debug/.build-id/ab/cdef.debug"));
  CHECK(debug.findings.empty());
  CHECK(debug.summary.kind == ElfObjectKind::DebugInfo);
  {
    std::string rel = corpus::elf_fixtures::exec_stack();
    put16(rel, 16, 1);  // ET_REL
    put64(rel, 32, 0);  // e_phoff
    put16(rel, 56, 0);  // e_phnum
    const ElfObjectResult r = analyse(rel, Run().at("lib/modules/6.1/extra/x.ko"));
    CHECK(r.findings.empty());
    CHECK(r.summary.kind == ElfObjectKind::Relocatable);
  }
  {
    corpus::ElfSpec s;
    s.machine = 183;  // AArch64
    s.exec_stack = true;
    CHECK(analyse(corpus::build_elf(s), Run().arch("amd64")).summary.kind ==
          ElfObjectKind::Foreign);
    CHECK(analyse(corpus::build_elf(s), Run().arch("amd64")).findings.empty());
    CHECK(count_rule(analyse(corpus::build_elf(s), Run().arch("arm64")).findings,
                     kRuleElfExecStack) == 1);
    CHECK(count_rule(analyse(corpus::build_elf(s), Run().arch("all")).findings,
                     kRuleElfExecStack) == 1);
  }
  {
    corpus::ElfSpec s;  // i386 multilib objects are native on amd64
    s.is64 = false;
    s.machine = 3;
    s.interp = "/lib/ld-linux.so.2";
    s.runpath = {"/tmp/x"};
    const ElfObjectResult r = analyse(corpus::build_elf(s), Run().arch("amd64"));
    CHECK(count_rule(r.findings, kRuleElfSearchPath) == 1);
    CHECK(r.summary.kind == ElfObjectKind::PieExecutable);
  }
  {
    corpus::ElfSpec s;
    s.big_endian = true;
    s.machine = 22;  // s390x
    s.interp = "/lib/ld64.so.1";
    s.exec_stack = true;
    s.runpath = {"lib"};
    const ElfObjectResult r = analyse(corpus::build_elf(s), Run().arch("s390x"));
    CHECK(count_rule(r.findings, kRuleElfExecStack) == 1);
    CHECK(count_rule(r.findings, kRuleElfSearchPath) == 1);
  }
  {
    // No userland markers at all: a standalone image (firmware, boot loader) is not
    // judged by userland hardening rules.
    corpus::ElfSpec s;
    s.interp.clear();
    s.dynamic = false;
    s.relro = false;
    s.gnu_stack = false;
    s.type = 2;
    s.wx_text = true;
    const ElfObjectResult r = analyse(corpus::build_elf(s));
    CHECK(r.findings.empty());
    CHECK(r.summary.kind == ElfObjectKind::StaticImage);
    // ELFOSABI_GNU is a weak marker: it counts for a layout Linux would load
    // (a fixed-address executable above vm.mmap_min_addr) ...
    s.osabi = 3;
    s.base = 0x400000;
    CHECK(count_rule(analyse(corpus::build_elf(s)).findings, kRuleElfExecStack) == 1);
    // ... not for one mapped at 0x0 like a boot image.
    s.base = 0;
    CHECK(analyse(corpus::build_elf(s)).findings.empty());
  }
  {
    // Firmware and boot images (qemu's openbios, grub's i386-pc kernel.img) are loaded
    // by other software: Linux loader rules such as page congruence do not apply.
    corpus::ElfSpec s;
    s.interp.clear();
    s.dynamic = false;
    s.relro = false;
    s.gnu_stack = false;
    s.type = 2;
    std::string image = corpus::build_elf(s);
    put64(image, 64 + 0 * 56 + 16, 0xf0000080U);  // PT_LOAD #0 at offset 0: incongruent
    const ElfObjectResult r = analyse(image, Run().arch("all"));
    CHECK(r.findings.empty());
    CHECK(r.summary.kind == ElfObjectKind::StaticImage);
    // Firmware built with Linux toolchains carries weak markers (SeaBIOS-hppa has
    // ELFOSABI_GNU, grub's kernel.img a PT_GNU_STACK): still not userland.
    s.osabi = 3;
    s.gnu_stack = true;
    std::string weak = corpus::build_elf(s);
    put64(weak, 64 + 0 * 56 + 16, 0xf0000080U);
    CHECK(analyse(weak, Run().arch("amd64")).findings.empty());
    // A strong marker (here a GNU ABI-tag note) makes the same layout malformed.
    s.gnu_abi_note = true;
    std::string userland = corpus::build_elf(s);
    put64(userland, 64 + 0 * 56 + 16, 0xf0000080U);
    CHECK(contains(only_rule(analyse(userland).findings, kRuleElfMalformed).evidence,
                   "not congruent"));
  }
  {
    // Self-relocating PIE firmware (OpenSBI): ET_DYN with PT_DYNAMIC but no
    // interpreter, DT_NEEDED or DT_SONAME, shipped in an arch:all package.
    corpus::ElfSpec s;
    s.machine = 243;  // RISC-V
    s.interp.clear();
    s.needed.clear();
    s.relro = false;
    const ElfObjectResult firmware = analyse(corpus::build_elf(s), Run().arch("all"));
    CHECK(firmware.findings.empty());
    CHECK(firmware.summary.kind == ElfObjectKind::StaticImage);
    // On its own architecture, GNU stack headers mark it as userland.
    CHECK(count_rule(analyse(corpus::build_elf(s), Run().arch("riscv64")).findings,
                     kRuleElfRelocation) == 1);
  }
}

TEST_CASE("Condensed images give the same findings as in-place parsing", "[elf][condensed]") {
  std::vector<corpus::ElfSpec> specs;
  specs.push_back(big(corpus::ElfSpec{}));
  {
    corpus::ElfSpec s = big(corpus::ElfSpec{});
    s.exec_stack = true;
    s.runpath = {"/tmp/lib:$ORIGIN/../lib"};
    s.rpath = {""};
    specs.push_back(s);
  }
  {
    corpus::ElfSpec s = big(corpus::ElfSpec{});
    s.type = 2;
    s.pie_flag = false;
    s.relro = false;
    s.bind_now = false;
    s.gnu_abi_note = true;
    specs.push_back(s);
  }
  {
    corpus::ElfSpec s;
    s.interp.clear();
    s.dynamic = false;
    s.relro = false;
    s.wx_text = true;
    s.text = corpus::pseudo_random(16384, 3);
    s.go_note = true;
    s.after_phdrs = std::string("\0\0\0\0UPX!\x0d\x0c\x0e\x16", 12);
    specs.push_back(s);
  }
  {
    corpus::ElfSpec s = big(corpus::ElfSpec{});
    s.is64 = false;
    s.big_endian = true;
    s.machine = 20;
    s.runpath = {"x:/var/tmp"};
    specs.push_back(s);
  }
  for (std::size_t i = 0; i < specs.size(); ++i) {
    INFO("spec " << i);
    const std::string bytes = corpus::build_elf(specs[i]);
    REQUIRE(bytes.size() > kMinElfImageBytes);
    const ElfObjectResult full = analyse(bytes, Run().privileged("setuid root"));
    const ElfObjectResult condensed =
        analyse(bytes, Run().privileged("setuid root").image(kMinElfImageBytes));
    REQUIRE(full.findings.size() == condensed.findings.size());
    for (std::size_t k = 0; k < full.findings.size(); ++k) {
      CHECK(full.findings[k].rule_id == condensed.findings[k].rule_id);
      CHECK(full.findings[k].severity == condensed.findings[k].severity);
      CHECK(full.findings[k].evidence == condensed.findings[k].evidence);
    }
    CHECK(full.summary.kind == condensed.summary.kind);
    CHECK(full.summary.go == condensed.summary.go);
  }
  // Fuzzer regression: a non-loadable object without program headers but with a
  // garbage e_phoff beyond the end of the file must not be read at e_phoff.
  {
    std::string rel = corpus::build_elf(big(corpus::ElfSpec{}));
    put16(rel, 16, 0x2e03);  // an OS-specific e_type
    put64(rel, 32, 16777280);
    put16(rel, 54, 1848);
    put16(rel, 56, 0);
    for (const std::uint64_t image : {kDefaultElfImageBytes, kMinElfImageBytes}) {
      const ElfObjectResult r = analyse(rel, Run().image(image));
      CHECK(contains(only_rule(r.findings, kRuleElfMalformed).evidence, "e_phoff"));
    }
    put64(rel, 32, 0);  // the same object with e_phoff = 0 is a plain OS-specific object
    for (const std::uint64_t image : {kDefaultElfImageBytes, kMinElfImageBytes}) {
      const ElfObjectResult r = analyse(rel, Run().image(image));
      CHECK(r.findings.empty());
      CHECK(r.summary.kind == ElfObjectKind::Other);
    }
  }
  // Fuzzer regression: separate debug info whose PT_DYNAMIC/PT_NOTE bytes are not
  // in the file is condensed without reading them.
  {
    corpus::ElfSpec s = big(corpus::ElfSpec{});
    s.gnu_abi_note = true;
    std::string debug = corpus::build_elf(s);
    put64(debug, phdr(3) + 8, 1U << 30U);  // PT_DYNAMIC offset beyond the end of the file
    for (const std::uint64_t image : {kDefaultElfImageBytes, kMinElfImageBytes}) {
      const ElfObjectResult r =
          analyse(debug, Run().at("usr/lib/debug/.build-id/00/1122.debug").image(image));
      CHECK(r.findings.empty());
      CHECK(r.summary.kind == ElfObjectKind::DebugInfo);
    }
  }
  // Truncation is still detected without loading the object.
  std::string truncated = corpus::build_elf(big(corpus::ElfSpec{}));
  truncated.resize(truncated.size() - 100);
  CHECK(count_rule(analyse(truncated, Run().image(kMinElfImageBytes)).findings,
                   kRuleElfMalformed) == 1);
}

TEST_CASE("entry_privilege and is_installed_payload", "[elf]") {
  test::Phase4Manifest b;
  const ingestion::ManifestEntry suid = b.file("./usr/bin/a", "x", 04755);
  CHECK(entry_privilege(suid) == "setuid root");
  const ingestion::ManifestEntry sgid = b.file("./usr/bin/b", "x", 02755, 0, 42);
  CHECK(entry_privilege(sgid) == "setgid gid 42");
  ingestion::ManifestEntry cap = b.file("./usr/bin/c", "x", 0755);
  const std::string xattr = corpus::capability_xattr(1U << 13U, true);
  cap.capability = ingestion::decode_file_capability(
      std::as_bytes(std::span<const char>(xattr.data(), xattr.size())));
  CHECK(entry_privilege(cap) == "file capabilities cap_net_raw=ep");
  CHECK_FALSE(entry_privilege(b.file("./usr/bin/d", "x", 0755)).has_value());
  CHECK_FALSE(entry_privilege(b.dir("./usr/sbin/", 04755)).has_value());
  b.in(ingestion::EntryStream::DebControl);
  const ingestion::ManifestEntry control = b.file("./postinst", "#!/bin/sh\n", 04755);
  CHECK_FALSE(is_installed_payload(control));
  CHECK_FALSE(entry_privilege(control).has_value());

  test::Phase4Manifest a(ingestion::PackageFormat::Arch);
  CHECK_FALSE(is_installed_payload(a.file(".INSTALL", "post_install() { :; }\n")));
  CHECK_FALSE(is_installed_payload(a.file(".PKGINFO", "pkgname = x\n")));
  CHECK(is_installed_payload(a.file("usr/bin/.hidden", "x")));
  test::Phase4Manifest p(ingestion::PackageFormat::Pkgbuild);
  CHECK_FALSE(is_installed_payload(p.file("fix.patch", "x", 04755)));
}

TEST_CASE("analyze_elfs verifies blobs and binds findings to member digests", "[elf]") {
  test::Phase4Manifest b;
  b.dir("./usr/");
  b.file("./usr/bin/clean", corpus::minimal_elf(), 0755);
  b.file("./usr/bin/stack", corpus::elf_fixtures::exec_stack(), 04755);
  b.file("./usr/bin/big", corpus::build_elf(big(corpus::ElfSpec{})), 0755);
  b.file("./usr/share/doc/README", "text");
  const ingestion::PackageManifest& m = b.done();
  REQUIRE(m.elf_candidates.size() == 3);
  for (const std::uint64_t image : {kDefaultElfImageBytes, kMinElfImageBytes}) {
    INFO("image budget " << image);
    MemoryBlobSource blobs(b.blobs);
    ElfOptions options;
    options.max_image_bytes = image;
    auto r = analyze_elfs(m, blobs, options);
    REQUIRE(r.has_value());
    REQUIRE(r->findings.size() == 1);
    const Finding& f = r->findings.front();
    CHECK(f.rule_id == kRuleElfExecStack);
    CHECK(f.severity == Severity::High);  // setuid
    CHECK(f.artifact_path == "data/usr/bin/stack");
    CHECK(f.artifact_sha256 == *m.entries[2].sha256);
    CHECK(r->summaries.size() == 3);
    CHECK(r->summaries.at(2).weak());
    CHECK_FALSE(r->summaries.at(1).weak());
  }
  // A workspace that does not match the manifest is a protocol error.
  std::map<std::uint32_t, std::string> swapped = b.blobs;
  swapped[1][100] ^= 1;
  MemoryBlobSource bad(swapped);
  auto mismatch = analyze_elfs(m, bad, ElfOptions{});
  REQUIRE_FALSE(mismatch.has_value());
  CHECK(mismatch.error().code == ErrorCode::InternalProtocol);
  swapped = b.blobs;
  swapped[3].pop_back();
  MemoryBlobSource short_blob(swapped);
  ElfOptions small;
  small.max_image_bytes = kMinElfImageBytes;
  auto shorter = analyze_elfs(m, short_blob, small);
  REQUIRE_FALSE(shorter.has_value());
  CHECK(shorter.error().code == ErrorCode::InternalProtocol);
}

TEST_CASE("ELF findings are capped per rule, keeping the most severe", "[elf][bounds]") {
  test::Phase4Manifest b;
  const std::string stack = corpus::elf_fixtures::exec_stack();
  for (int i = 0; i < 300; ++i) {
    b.file("./usr/lib/x/p" + std::to_string(i), stack, 0755);
  }
  b.file("./usr/bin/zz-privileged", stack, 04755);
  const ingestion::PackageManifest& m = b.done();
  MemoryBlobSource blobs(b.blobs);
  auto r = analyze_elfs(m, blobs, ElfOptions{});
  REQUIRE(r.has_value());
  CHECK(r->findings.size() == kMaxElfFindingsPerRule);
  CHECK(count_rule(r->findings, kRuleElfExecStack) == kMaxElfFindingsPerRule);
  const auto high = std::count_if(r->findings.begin(), r->findings.end(),
                                  [](const Finding& f) { return f.severity == Severity::High; });
  CHECK(high == 1);  // the setuid binary came last but survived the cap
  CHECK(contains(r->findings.back().evidence, "101 more occurrence(s) of ELF-HARD-001 omitted"));
}

TEST_CASE("FindingBudget keeps the most severe findings in arrival order", "[elf][bounds]") {
  FindingBudget budget(3);
  for (int i = 0; i < 5; ++i) {
    Finding f = test::make_finding("X-RULE-1", Severity::Low);
    f.evidence = "low " + std::to_string(i);
    budget.add(std::move(f));
  }
  Finding critical = test::make_finding("X-RULE-1", Severity::Critical);
  critical.evidence = "critical";
  budget.add(std::move(critical));
  budget.add(test::make_finding("X-RULE-2", Severity::Medium));
  CHECK(budget.kept() == 4);
  CHECK(budget.omitted() == 3);
  const std::vector<Finding> out = budget.take();
  REQUIRE(out.size() == 4);
  CHECK(out[0].evidence == "low 0");
  CHECK(out[1].evidence == "low 1");
  CHECK(out[2].evidence.starts_with("critical [3 more occurrence(s) of X-RULE-1 omitted]"));
  CHECK(out[3].rule_id == "X-RULE-2");
}
