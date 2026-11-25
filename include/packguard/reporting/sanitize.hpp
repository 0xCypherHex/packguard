// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Neutralises untrusted text before it reaches a terminal. Package contents
// can embed ANSI/OSC escape sequences (screen spoofing, clipboard writes,
// hyperlink injection) and Unicode bidirectional overrides ("Trojan Source").
#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace packguard::reporting {

// Produces a printable, unambiguous rendering of `input`:
//   * well-formed UTF-8 printable characters pass through;
//   * '\\' -> "\\\\", '\n' -> "\\n", '\r' -> "\\r", '\t' -> "\\t";
//   * other C0 controls, DEL and every byte of malformed UTF-8 -> "\\xNN";
//   * C1 controls (U+0080..U+009F), bidi controls (U+061C, U+200E, U+200F,
//     U+202A..U+202E, U+2066..U+2069), U+2028/U+2029 and U+FEFF -> "\\u{XXXX}".
// Output longer than `max_output_bytes` is cut on a character boundary and
// suffixed with "...[truncated]".
[[nodiscard]] std::string sanitize_for_terminal(std::string_view input,
                                                std::size_t max_output_bytes = 4096);

}  // namespace packguard::reporting
