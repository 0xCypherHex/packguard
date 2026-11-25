// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <packguard/rules/policy.hpp>

namespace packguard::rules {

std::string_view to_string(Profile profile) noexcept {
  switch (profile) {
    case Profile::Permissive:
      return "permissive";
    case Profile::Balanced:
      return "balanced";
    case Profile::Strict:
      return "strict";
  }
  return "invalid";
}

std::optional<Profile> parse_profile(std::string_view text) noexcept {
  for (const Profile p : {Profile::Permissive, Profile::Balanced, Profile::Strict}) {
    if (to_string(p) == text) {
      return p;
    }
  }
  return std::nullopt;
}

bool is_valid_package_name(std::string_view name) noexcept {
  if (name.empty() || name.size() > kMaxPackageNameLength) {
    return false;
  }
  if (name.front() == '-' || name.front() == '.') {
    return false;
  }
  for (const char c : name) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '@' || c == '.' ||
                    c == '_' || c == '+' || c == '-';
    if (!ok) {
      return false;
    }
  }
  return true;
}

bool is_valid_user_name(std::string_view name) noexcept {
  if (name.empty() || name.size() > 32) {
    return false;
  }
  const char first = name.front();
  if (!((first >= 'a' && first <= 'z') || first == '_')) {
    return false;
  }
  for (const char c : name) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
    if (!ok) {
      return false;
    }
  }
  return true;
}

}  // namespace packguard::rules
