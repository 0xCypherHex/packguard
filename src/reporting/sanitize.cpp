// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <array>
#include <cstdint>

#include <packguard/reporting/sanitize.hpp>

namespace packguard::reporting {

namespace {

constexpr std::string_view kTruncationMarker = "...[truncated]";
constexpr std::string_view kHex = "0123456789ABCDEF";

struct Decoded {
  char32_t code_point{0};
  std::size_t length{1};
  bool valid{false};
};

Decoded decode_utf8(std::string_view s, std::size_t i) noexcept {
  const auto b0 = static_cast<unsigned char>(s[i]);
  if (b0 < 0x80U) {
    return {static_cast<char32_t>(b0), 1, true};
  }
  std::size_t len = 0;
  char32_t min = 0;
  char32_t cp = 0;
  if (b0 >= 0xC2U && b0 <= 0xDFU) {
    len = 2;
    min = 0x80;
    cp = b0 & 0x1FU;
  } else if (b0 >= 0xE0U && b0 <= 0xEFU) {
    len = 3;
    min = 0x800;
    cp = b0 & 0x0FU;
  } else if (b0 >= 0xF0U && b0 <= 0xF4U) {
    len = 4;
    min = 0x10000;
    cp = b0 & 0x07U;
  } else {
    return {0, 1, false};
  }
  if (s.size() - i < len) {
    return {0, 1, false};
  }
  for (std::size_t k = 1; k < len; ++k) {
    const auto b = static_cast<unsigned char>(s[i + k]);
    if ((b & 0xC0U) != 0x80U) {
      return {0, 1, false};
    }
    cp = (cp << 6U) | (b & 0x3FU);
  }
  if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
    return {0, 1, false};
  }
  return {cp, len, true};
}

bool must_escape_code_point(char32_t cp) noexcept {
  if (cp >= 0x80 && cp <= 0x9F) {
    return true;  // C1 controls (CSI = U+009B, OSC = U+009D, ...)
  }
  switch (cp) {
    case 0x061C:  // ARABIC LETTER MARK
    case 0x200E:  // LRM
    case 0x200F:  // RLM
    case 0x2028:  // LINE SEPARATOR
    case 0x2029:  // PARAGRAPH SEPARATOR
    case 0xFEFF:  // ZERO WIDTH NO-BREAK SPACE / BOM
      return true;
    default:
      break;
  }
  return (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069);
}

std::string escape_byte(unsigned char b) {
  std::string out = "\\x";
  out.push_back(kHex[b >> 4U]);
  out.push_back(kHex[b & 0x0FU]);
  return out;
}

std::string escape_code_point(char32_t cp) {
  std::string digits;
  auto v = static_cast<std::uint32_t>(cp);
  do {
    digits.insert(digits.begin(), kHex[v & 0x0FU]);
    v >>= 4U;
  } while (v != 0);
  while (digits.size() < 4) {
    digits.insert(digits.begin(), '0');
  }
  return "\\u{" + digits + "}";
}

}  // namespace

std::string sanitize_for_terminal(std::string_view input, std::size_t max_output_bytes) {
  std::string out;
  out.reserve(input.size() < max_output_bytes ? input.size() : max_output_bytes);

  std::size_t i = 0;
  while (i < input.size()) {
    const Decoded d = decode_utf8(input, i);
    std::string piece;
    if (!d.valid) {
      piece = escape_byte(static_cast<unsigned char>(input[i]));
    } else if (d.code_point < 0x80) {
      const auto c = static_cast<char>(d.code_point);
      switch (c) {
        case '\\':
          piece = "\\\\";
          break;
        case '\n':
          piece = "\\n";
          break;
        case '\r':
          piece = "\\r";
          break;
        case '\t':
          piece = "\\t";
          break;
        default:
          if (d.code_point < 0x20 || d.code_point == 0x7F) {
            piece = escape_byte(static_cast<unsigned char>(c));
          } else {
            piece.assign(1, c);
          }
          break;
      }
    } else if (must_escape_code_point(d.code_point)) {
      piece = escape_code_point(d.code_point);
    } else {
      piece.assign(input.substr(i, d.length));
    }

    if (out.size() + piece.size() > max_output_bytes) {
      out += kTruncationMarker;
      return out;
    }
    out += piece;
    i += d.length;
  }
  return out;
}

}  // namespace packguard::reporting
