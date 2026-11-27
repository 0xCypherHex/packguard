// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Fuzzes the ELF hardening analyzer that runs inside Worker B: the bounded
// header parser, libelf over in-place and condensed images, dynamic section
// and note decoding, string-table reads, UPX marker and entropy scans - plus
// the security.capability decoder that Worker A runs on pax xattrs.
//
// The first input byte selects the context:
//   bit 0      condensed image (max_image_bytes = kMinElfImageBytes)
//   bit 1      privileged file (setuid)
//   bits 2-3   package architecture: none, amd64, arm64, all
//   bits 4-5   install path: usr/bin/x, usr/lib/debug/x.debug,
//              lib/firmware/x.elf, unknown (PKGBUILD directory)
// The remaining bytes are the object.
//
// Invariants checked on every input:
//   * analysis never crashes, hangs or fails (libelf initialises once);
//   * at most one finding per rule, each well-formed, in Category::Elf,
//     bound to the object digest and path;
//   * a malformed object yields exactly ELF-MALFORM-001 and no other rule;
//   * a decoded file capability is always structurally consistent.

#include <cstddef>
#include <cstdint>
#include <set>
#include <span>
#include <string>
#include <string_view>

#include <packguard/analyzers/elf_analyzer.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/core/sha256.hpp>
#include <packguard/ingestion/file_capability.hpp>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace packguard;
  using namespace packguard::analyzers;
  if (size < 1) {
    return 0;
  }
  const std::uint8_t selector = data[0];
  const std::string_view bytes(reinterpret_cast<const char*>(data + 1), size - 1);

  // Worker A's capability decoder on the same bytes.
  const auto cap = ingestion::decode_file_capability(
      std::as_bytes(std::span<const char>(bytes.data(), bytes.size() < 32 ? bytes.size() : 32)));
  if (!ingestion::file_capability_consistent(cap)) {
    __builtin_trap();
  }
  static_cast<void>(ingestion::describe_file_capability(cap));

  ElfObjectContext ctx;
  static constexpr std::string_view kPaths[] = {"usr/bin/x", "usr/lib/debug/x.debug",
                                                "lib/firmware/x.elf", ""};
  static constexpr std::string_view kArches[] = {"", "amd64", "arm64", "all"};
  ctx.install_path = std::string(kPaths[(selector >> 4U) & 3U]);
  ctx.artifact_path = ctx.install_path.empty() ? "fuzz.elf" : "data/" + ctx.install_path;
  const std::string_view arch = kArches[(selector >> 2U) & 3U];
  if (!arch.empty()) {
    ctx.architecture = std::string(arch);
  }
  if ((selector & 2U) != 0) {
    ctx.privilege = "setuid root";
  }
  auto digest = sha256_buffer(bytes);
  if (!digest) {
    __builtin_trap();
  }
  ctx.digest = *digest;
  ElfOptions options;
  if ((selector & 1U) != 0) {
    options.max_image_bytes = kMinElfImageBytes;
  }
  auto result = analyze_elf_image(bytes, ctx, options);
  if (!result) {
    __builtin_trap();
  }
  std::set<std::string> rules;
  for (const Finding& f : result->findings) {
    if (!validate_finding(f) || f.category != Category::Elf || f.artifact_sha256 != ctx.digest ||
        f.artifact_path != ctx.artifact_path || !rules.insert(f.rule_id).second) {
      __builtin_trap();
    }
  }
  if (result->summary.kind == ElfObjectKind::Malformed &&
      (result->findings.size() != 1 || result->findings.front().rule_id != kRuleElfMalformed)) {
    __builtin_trap();
  }
  if (rules.count(std::string(kRuleElfMalformed)) != 0 &&
      result->summary.kind != ElfObjectKind::Malformed) {
    __builtin_trap();
  }
  return 0;
}
