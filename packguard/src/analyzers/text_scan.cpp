// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <string>

#include <packguard/analyzers/text_scan.hpp>

namespace packguard::analyzers {

LineIndex::LineIndex(std::string_view source) : source_(source) {
  line_starts_.push_back(0);
  for (std::size_t i = 0; i < source.size(); ++i) {
    if (source[i] == '\n') {
      line_starts_.push_back(static_cast<std::uint32_t>(i + 1));
    }
  }
}

SourceLocation LineIndex::locate(std::uint32_t offset) const noexcept {
  offset = static_cast<std::uint32_t>(std::min<std::size_t>(offset, source_.size()));
  const auto it = std::upper_bound(line_starts_.begin(), line_starts_.end(), offset);
  const auto line = static_cast<std::size_t>(it - line_starts_.begin());  // >= 1
  const std::uint32_t start = line_starts_[line - 1];
  std::uint32_t column = 1;
  std::size_t i = start;
  while (i < offset) {
    const DecodedChar c = decode_utf8(source_, i);
    i += c.valid ? c.length : 1;
    ++column;
  }
  return SourceLocation{static_cast<std::uint32_t>(line), column};
}

std::string_view LineIndex::line_at(std::uint32_t offset) const noexcept {
  offset = static_cast<std::uint32_t>(std::min<std::size_t>(offset, source_.size()));
  const auto it = std::upper_bound(line_starts_.begin(), line_starts_.end(), offset);
  const std::uint32_t start = *(it - 1);
  const std::size_t stop = source_.find('\n', start);
  return source_.substr(start, (stop == std::string_view::npos ? source_.size() : stop) - start);
}

DecodedChar decode_utf8(std::string_view text, std::size_t offset) noexcept {
  DecodedChar out;
  if (offset >= text.size()) {
    return out;
  }
  const auto b0 = static_cast<unsigned char>(text[offset]);
  if (b0 < 0x80) {
    return DecodedChar{b0, 1, true};
  }
  std::size_t need = 0;
  char32_t cp = 0;
  char32_t min = 0;
  if ((b0 & 0xE0U) == 0xC0U) {
    need = 1;
    cp = b0 & 0x1FU;
    min = 0x80;
  } else if ((b0 & 0xF0U) == 0xE0U) {
    need = 2;
    cp = b0 & 0x0FU;
    min = 0x800;
  } else if ((b0 & 0xF8U) == 0xF0U) {
    need = 3;
    cp = b0 & 0x07U;
    min = 0x10000;
  } else {
    return out;  // continuation byte or invalid lead byte
  }
  if (need >= text.size() - offset) {
    return out;  // truncated: fewer than `need` continuation bytes remain
  }
  for (std::size_t k = 1; k <= need; ++k) {
    const auto b = static_cast<unsigned char>(text[offset + k]);
    if ((b & 0xC0U) != 0x80U) {
      return out;
    }
    cp = (cp << 6U) | (b & 0x3FU);
  }
  if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
    return out;
  }
  return DecodedChar{cp, need + 1, true};
}

bool is_bidi_control(char32_t cp) noexcept {
  return (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069);
}

bool is_zero_width(char32_t cp) noexcept {
  return (cp >= 0x200B && cp <= 0x200D) || cp == 0xFEFF;
}

std::string_view unicode_name(char32_t cp) noexcept {
  switch (cp) {
    case 0x202A:
      return "LEFT-TO-RIGHT EMBEDDING";
    case 0x202B:
      return "RIGHT-TO-LEFT EMBEDDING";
    case 0x202C:
      return "POP DIRECTIONAL FORMATTING";
    case 0x202D:
      return "LEFT-TO-RIGHT OVERRIDE";
    case 0x202E:
      return "RIGHT-TO-LEFT OVERRIDE";
    case 0x2066:
      return "LEFT-TO-RIGHT ISOLATE";
    case 0x2067:
      return "RIGHT-TO-LEFT ISOLATE";
    case 0x2068:
      return "FIRST STRONG ISOLATE";
    case 0x2069:
      return "POP DIRECTIONAL ISOLATE";
    case 0x200B:
      return "ZERO WIDTH SPACE";
    case 0x200C:
      return "ZERO WIDTH NON-JOINER";
    case 0x200D:
      return "ZERO WIDTH JOINER";
    case 0xFEFF:
      return "ZERO WIDTH NO-BREAK SPACE";
    default:
      return "invisible character";
  }
}

std::string codepoint_label(char32_t cp) {
  std::array<char, 16> buf{};
  std::snprintf(buf.data(), buf.size(), "U+%04X", static_cast<unsigned>(cp));
  return std::string(buf.data());
}

std::vector<InvisibleChar> find_invisible_characters(std::string_view source, std::size_t max_hits,
                                                     std::size_t& total) {
  std::vector<InvisibleChar> hits;
  total = 0;
  std::size_t i = 0;
  while (i < source.size()) {
    if (static_cast<unsigned char>(source[i]) < 0x80) {
      ++i;
      continue;
    }
    const DecodedChar c = decode_utf8(source, i);
    if (!c.valid) {
      ++i;
      continue;
    }
    const bool hidden = is_bidi_control(c.codepoint) ||
                        (is_zero_width(c.codepoint) && !(c.codepoint == 0xFEFF && i == 0));
    if (hidden) {
      ++total;
      if (hits.size() < max_hits) {
        hits.push_back(InvisibleChar{static_cast<std::uint32_t>(i), c.codepoint});
      }
    }
    i += c.length;
  }
  return hits;
}

double shannon_entropy(std::string_view text) noexcept {
  if (text.empty()) {
    return 0.0;
  }
  std::array<std::size_t, 256> counts{};
  for (const char c : text) {
    ++counts[static_cast<unsigned char>(c)];
  }
  const auto n = static_cast<double>(text.size());
  double h = 0.0;
  for (const std::size_t count : counts) {
    if (count == 0) {
      continue;
    }
    const double p = static_cast<double>(count) / n;
    h -= p * std::log2(p);
  }
  return h;
}

std::string printable_excerpt(std::string_view text, std::size_t max) {
  std::string out;
  std::size_t i = 0;
  while (i < text.size() && out.size() < max) {
    const auto b = static_cast<unsigned char>(text[i]);
    if (b >= 0x20 && b < 0x7f) {
      out.push_back(static_cast<char>(b));
      ++i;
      continue;
    }
    if (b == '\t') {
      out += "\\t";
      ++i;
      continue;
    }
    if (b == '\n') {
      out += "\\n";
      ++i;
      continue;
    }
    const DecodedChar c = decode_utf8(text, i);
    if (c.valid && c.length > 1) {
      out += "<" + codepoint_label(c.codepoint) + ">";
      i += c.length;
      continue;
    }
    std::array<char, 8> buf{};
    std::snprintf(buf.data(), buf.size(), "\\x%02X", static_cast<unsigned>(b));
    out += buf.data();
    ++i;
  }
  if (i < text.size()) {
    out += "...";
  }
  return out;
}

namespace {

std::string_view basename_of(std::string_view path) noexcept {
  const std::size_t slash = path.rfind('/');
  return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

bool is_shell_name(std::string_view name) noexcept {
  constexpr std::array<std::string_view, 11> kShells = {
      "sh", "bash", "dash", "ash", "ksh", "ksh93", "mksh", "posh", "yash", "rbash", "lksh"};
  return std::find(kShells.begin(), kShells.end(), name) != kShells.end();
}

std::vector<std::string_view> split_words(std::string_view line) {
  std::vector<std::string_view> out;
  std::size_t i = 0;
  while (i < line.size()) {
    while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) {
      ++i;
    }
    const std::size_t start = i;
    while (i < line.size() && line[i] != ' ' && line[i] != '\t') {
      ++i;
    }
    if (i > start) {
      out.push_back(line.substr(start, i - start));
    }
  }
  return out;
}

}  // namespace

Interpreter detect_interpreter(std::string_view source) {
  Interpreter out;
  if (!source.starts_with("#!")) {
    return out;
  }
  std::string_view line =
      source.substr(2, source.find('\n') == std::string_view::npos ? std::string_view::npos
                                                                   : source.find('\n') - 2);
  if (!line.empty() && line.back() == '\r') {
    line.remove_suffix(1);
  }
  const auto words = split_words(line);
  out.kind = InterpreterKind::Other;
  if (words.empty()) {
    out.name = "";
    return out;
  }
  std::size_t k = 0;
  std::string_view name = basename_of(words[k]);
  if (name == "env") {
    ++k;
    while (k < words.size()) {
      const std::string_view w = words[k];
      if (w == "-S" || w == "-i" || w == "-" || w == "--ignore-environment" ||
          w.starts_with("--split-string") || w == "-0" || w == "--null") {
        ++k;
      } else if (w == "-u" || w == "-C" || w == "--unset" || w == "--chdir") {
        k += 2;
      } else if (w.starts_with("-") || w.find('=') != std::string_view::npos) {
        ++k;
      } else {
        break;
      }
    }
    if (k >= words.size()) {
      out.name = "env";
      return out;
    }
    name = basename_of(words[k]);
  }
  if (name == "busybox" && k + 1 < words.size()) {
    const std::string_view applet = words[k + 1];
    if (applet == "sh" || applet == "ash") {
      out.kind = InterpreterKind::Shell;
      out.name = std::string(applet);
      return out;
    }
  }
  out.name = std::string(name);
  if (is_shell_name(name)) {
    out.kind = InterpreterKind::Shell;
  }
  return out;
}

}  // namespace packguard::analyzers
