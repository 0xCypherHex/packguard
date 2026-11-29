// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

#include <packguard/diff/version_compare.hpp>

namespace packguard::diff {

namespace {

// ASCII classification only: the package managers' comparisons are defined
// in the C locale.
constexpr bool is_digit(int c) noexcept {
  return c >= '0' && c <= '9';
}
constexpr bool is_alpha(int c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
constexpr bool is_alnum(int c) noexcept {
  return is_digit(c) || is_alpha(c);
}

// The byte at `i`, or 0 past the end (the C implementations' terminator).
int at(std::string_view s, std::size_t i) noexcept {
  return i < s.size() ? static_cast<unsigned char>(s[i]) : 0;
}

// dpkg lib/dpkg/version.c: order().
int dpkg_order(int c) noexcept {
  if (is_digit(c)) {
    return 0;
  }
  if (is_alpha(c)) {
    return c;
  }
  if (c == '~') {
    return -1;
  }
  if (c != 0) {
    return c + 256;
  }
  return 0;
}

struct DebianVersion {
  std::uint32_t epoch{0};
  std::string_view upstream;
  std::string_view revision;
};

// dpkg parseversion(), keeping only its hard errors: a version that dpkg
// merely warns about (no leading digit, unusual characters) still compares.
std::optional<DebianVersion> parse_debian(std::string_view s) noexcept {
  if (s.empty()) {
    return std::nullopt;
  }
  for (const char c : s) {
    const auto u = static_cast<unsigned char>(c);
    if (u <= 0x20 || u >= 0x7f) {
      return std::nullopt;  // dpkg: "version string has embedded spaces" / invalid bytes
    }
  }
  DebianVersion v;
  std::string_view rest = s;
  if (const std::size_t colon = s.find(':'); colon != std::string_view::npos) {
    const std::string_view epoch = s.substr(0, colon);
    if (epoch.empty() || epoch.size() > 9) {
      return std::nullopt;  // empty, or beyond dpkg's INT_MAX epoch
    }
    std::uint32_t value = 0;
    for (const char c : epoch) {
      if (!is_digit(c)) {
        return std::nullopt;  // "epoch in version is not number"
      }
      value = value * 10U + static_cast<std::uint32_t>(c - '0');
    }
    v.epoch = value;
    rest = s.substr(colon + 1);
  }
  if (const std::size_t hyphen = rest.rfind('-'); hyphen != std::string_view::npos) {
    v.upstream = rest.substr(0, hyphen);
    v.revision = rest.substr(hyphen + 1);
    if (v.revision.empty()) {
      return std::nullopt;  // "revision number is empty"
    }
  } else {
    v.upstream = rest;
  }
  if (v.upstream.empty()) {
    return std::nullopt;  // "version number is empty"
  }
  return v;
}

struct ArchVersion {
  std::string_view epoch;
  std::string_view version;
  std::optional<std::string_view> release;
};

// libalpm version.c: parseEVR().
ArchVersion parse_arch(std::string_view s) noexcept {
  ArchVersion v;
  std::size_t k = 0;
  while (k < s.size() && is_digit(static_cast<unsigned char>(s[k]))) {
    ++k;
  }
  std::optional<std::size_t> hyphen;
  if (const std::size_t p = s.rfind('-'); p != std::string_view::npos && p >= k) {
    hyphen = p;
  }
  std::size_t version_start = 0;
  if (k < s.size() && s[k] == ':') {
    v.epoch = k == 0 ? std::string_view("0") : s.substr(0, k);
    version_start = k + 1;
  } else {
    v.epoch = "0";
  }
  if (hyphen.has_value()) {
    v.version = s.substr(version_start, *hyphen - version_start);
    v.release = s.substr(*hyphen + 1);
  } else {
    v.version = s.substr(version_start);
  }
  return v;
}

int sign(int v) noexcept {
  return v < 0 ? -1 : (v > 0 ? 1 : 0);
}

}  // namespace

int dpkg_verrevcmp(std::string_view a, std::string_view b) noexcept {
  std::size_t i = 0;
  std::size_t j = 0;
  while (i < a.size() || j < b.size()) {
    int first_diff = 0;
    while ((i < a.size() && !is_digit(at(a, i))) || (j < b.size() && !is_digit(at(b, j)))) {
      const int ac = dpkg_order(at(a, i));
      const int bc = dpkg_order(at(b, j));
      if (ac != bc) {
        return ac - bc;
      }
      ++i;
      ++j;
    }
    while (at(a, i) == '0') {
      ++i;
    }
    while (at(b, j) == '0') {
      ++j;
    }
    while (is_digit(at(a, i)) && is_digit(at(b, j))) {
      if (first_diff == 0) {
        first_diff = at(a, i) - at(b, j);
      }
      ++i;
      ++j;
    }
    if (is_digit(at(a, i))) {
      return 1;
    }
    if (is_digit(at(b, j))) {
      return -1;
    }
    if (first_diff != 0) {
      return first_diff;
    }
  }
  return 0;
}

int alpm_rpmvercmp(std::string_view a, std::string_view b) noexcept {
  if (a == b) {
    return 0;
  }
  std::size_t one = 0;
  std::size_t two = 0;
  std::size_t ptr1 = 0;
  std::size_t ptr2 = 0;
  while (one < a.size() && two < b.size()) {
    while (one < a.size() && !is_alnum(at(a, one))) {
      ++one;
    }
    while (two < b.size() && !is_alnum(at(b, two))) {
      ++two;
    }
    if (one >= a.size() || two >= b.size()) {
      break;
    }
    // Different separator lengths end the comparison.
    if ((one - ptr1) != (two - ptr2)) {
      return (one - ptr1) < (two - ptr2) ? -1 : 1;
    }
    ptr1 = one;
    ptr2 = two;
    bool isnum = false;
    if (is_digit(at(a, ptr1))) {
      while (ptr1 < a.size() && is_digit(at(a, ptr1))) {
        ++ptr1;
      }
      while (ptr2 < b.size() && is_digit(at(b, ptr2))) {
        ++ptr2;
      }
      isnum = true;
    } else {
      while (ptr1 < a.size() && is_alpha(at(a, ptr1))) {
        ++ptr1;
      }
      while (ptr2 < b.size() && is_alpha(at(b, ptr2))) {
        ++ptr2;
      }
    }
    if (one == ptr1) {
      return -1;  // cannot happen: the first string has a non-empty segment
    }
    // Segments of different types: numeric is always newer than alpha.
    if (two == ptr2) {
      return isnum ? 1 : -1;
    }
    std::string_view sa = a.substr(one, ptr1 - one);
    std::string_view sb = b.substr(two, ptr2 - two);
    if (isnum) {
      while (!sa.empty() && sa.front() == '0') {
        sa.remove_prefix(1);
      }
      while (!sb.empty() && sb.front() == '0') {
        sb.remove_prefix(1);
      }
      if (sa.size() > sb.size()) {
        return 1;
      }
      if (sb.size() > sa.size()) {
        return -1;
      }
    }
    if (const int rc = sa.compare(sb); rc != 0) {
      return rc < 0 ? -1 : 1;
    }
    one = ptr1;
    two = ptr2;
  }
  if (one >= a.size() && two >= b.size()) {
    return 0;
  }
  // A remaining alpha string never beats an empty string.
  if ((one >= a.size() && !is_alpha(at(b, two))) || is_alpha(at(a, one))) {
    return -1;
  }
  return 1;
}

std::optional<int> compare_debian_versions(std::string_view a, std::string_view b) {
  const auto va = parse_debian(a);
  const auto vb = parse_debian(b);
  if (!va.has_value() || !vb.has_value()) {
    return std::nullopt;
  }
  if (va->epoch != vb->epoch) {
    return va->epoch > vb->epoch ? 1 : -1;
  }
  if (const int rc = dpkg_verrevcmp(va->upstream, vb->upstream); rc != 0) {
    return sign(rc);
  }
  return sign(dpkg_verrevcmp(va->revision, vb->revision));
}

std::optional<int> compare_arch_versions(std::string_view a, std::string_view b) {
  if (a.empty() || b.empty()) {
    return std::nullopt;
  }
  if (a == b) {
    return 0;
  }
  const ArchVersion va = parse_arch(a);
  const ArchVersion vb = parse_arch(b);
  int ret = alpm_rpmvercmp(va.epoch, vb.epoch);
  if (ret == 0) {
    ret = alpm_rpmvercmp(va.version, vb.version);
    if (ret == 0 && va.release.has_value() && vb.release.has_value()) {
      ret = alpm_rpmvercmp(*va.release, *vb.release);
    }
  }
  return ret;
}

}  // namespace packguard::diff
