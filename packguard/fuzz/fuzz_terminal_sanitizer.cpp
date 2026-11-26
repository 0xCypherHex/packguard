// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Fuzzes the terminal sanitiser: no control byte may ever survive it, and
// the output length must respect the configured bound.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include <packguard/reporting/sanitize.hpp>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::string_view text(reinterpret_cast<const char*>(data), size);  // NOLINT
  constexpr std::size_t kLimit = 256;
  const std::string out = packguard::reporting::sanitize_for_terminal(text, kLimit);
  if (out.size() > kLimit + std::string_view("...[truncated]").size()) {
    __builtin_trap();
  }
  for (std::size_t i = 0; i < out.size(); ++i) {
    const auto b = static_cast<unsigned char>(out[i]);
    if (b < 0x20U || b == 0x7FU) {
      __builtin_trap();
    }
    // C1 controls encoded as UTF-8 (C2 80..C2 9F) must have been escaped.
    if (b == 0xC2U && i + 1 < out.size()) {
      const auto n = static_cast<unsigned char>(out[i + 1]);
      if (n >= 0x80U && n <= 0x9FU) {
        __builtin_trap();
      }
    }
  }
  return 0;
}
