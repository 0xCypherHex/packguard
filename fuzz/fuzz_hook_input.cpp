// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Fuzzes the APT and pacman hook-input parsers. Every accepted file target
// must be an absolute, control-character-free path of the expected kind.

#include <cstddef>
#include <cstdint>
#include <string_view>

#include <packguard/core/artifact.hpp>
#include <packguard/orchestrator/hook_input.hpp>

namespace {

void check(std::string_view text, packguard::orchestrator::HookFlavor flavor,
           packguard::ArtifactKind expected) {
  const auto targets = packguard::orchestrator::parse_hook_input(text, flavor);
  if (!targets) {
    return;
  }
  for (const auto& t : *targets) {
    for (const char c : t.raw) {
      const auto u = static_cast<unsigned char>(c);
      if (u < 0x20U || u == 0x7FU) {
        __builtin_trap();
      }
    }
    if (t.package_path.has_value()) {
      if (t.raw.empty() || t.raw.front() != '/') {
        __builtin_trap();
      }
      const auto kind = packguard::classify_package_filename(t.package_path->filename().string());
      if (!kind.has_value() || *kind != expected) {
        __builtin_trap();
      }
    } else if (flavor == packguard::orchestrator::HookFlavor::Apt) {
      __builtin_trap();  // APT targets are always files
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::string_view text(reinterpret_cast<const char*>(data), size);  // NOLINT
  check(text, packguard::orchestrator::HookFlavor::Apt, packguard::ArtifactKind::DebPackage);
  check(text, packguard::orchestrator::HookFlavor::Pacman, packguard::ArtifactKind::ArchPackage);
  return 0;
}
