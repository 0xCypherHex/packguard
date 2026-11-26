// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Parsers for package metadata files (Debian control, Arch .PKGINFO) and a
// deliberately minimal PKGBUILD name extractor. All input is hostile.

#include <algorithm>
#include <string>
#include <vector>

#include <packguard/ingestion/ingest.hpp>
#include <packguard/rules/policy.hpp>

namespace packguard::ingestion {

namespace {

Unexpected<Error> bad(std::string_view file, std::string_view what) {
  return fail(ErrorCode::ContainerMalformed, std::string(file) + ": " + std::string(what));
}

std::string_view trim(std::string_view s) noexcept {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
    s.remove_suffix(1);
  }
  return s;
}

std::string lower(std::string_view s) {
  std::string out{s};
  std::transform(out.begin(), out.end(), out.begin(), [](char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
  });
  return out;
}

bool is_token(std::string_view s) noexcept {
  return !s.empty() && s.size() <= kMaxMetadataValueBytes &&
         std::all_of(s.begin(), s.end(), [](char c) { return c > 0x20 && c < 0x7f; });
}

// Debian policy 5.6.1: at least two characters, [a-z0-9][a-z0-9+.-]+.
bool is_debian_package_name(std::string_view s) noexcept {
  if (s.size() < 2 || !rules::is_valid_package_name(s)) {
    return false;
  }
  const auto alnum = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };
  if (!alnum(s.front())) {
    return false;
  }
  return std::all_of(s.begin(), s.end(),
                     [&](char c) { return alnum(c) || c == '+' || c == '.' || c == '-'; });
}

template <typename F>
void for_each_line(std::string_view text, F&& f) {
  std::size_t pos = 0;
  while (pos < text.size()) {
    const std::size_t nl = text.find('\n', pos);
    const std::size_t end = nl == std::string_view::npos ? text.size() : nl;
    if (!f(text.substr(pos, end - pos))) {
      return;
    }
    if (nl == std::string_view::npos) {
      return;
    }
    pos = nl + 1;
  }
}

}  // namespace

Result<PackageMetadata> parse_deb_control(std::string_view text) {
  constexpr std::string_view kFile = "control";
  if (text.find('\0') != std::string_view::npos) {
    return bad(kFile, "contains NUL bytes");
  }
  struct Field {
    std::string name;
    std::string value;
    bool multiline{false};
  };
  std::vector<Field> fields;
  std::optional<Error> error;

  for_each_line(text, [&](std::string_view line) {
    if (trim(line).empty()) {
      return fields.empty();  // first blank line after a field ends the paragraph
    }
    if (line.front() == '#') {
      return true;
    }
    if (line.front() == ' ' || line.front() == '\t') {
      if (fields.empty()) {
        error = Error{ErrorCode::ContainerMalformed, "control: continuation line without a field"};
        return false;
      }
      fields.back().multiline = true;
      return true;
    }
    const std::size_t colon = line.find(':');
    if (colon == std::string_view::npos || colon == 0) {
      error = Error{ErrorCode::ContainerMalformed, "control: line is not a 'Field: value' pair"};
      return false;
    }
    const std::string_view name = line.substr(0, colon);
    if (!std::all_of(name.begin(), name.end(), [](char c) { return c > 0x20 && c < 0x7f; }) ||
        name.front() == '-') {
      error = Error{ErrorCode::ContainerMalformed, "control: invalid field name"};
      return false;
    }
    std::string lname = lower(name);
    if (std::any_of(fields.begin(), fields.end(),
                    [&](const Field& f) { return f.name == lname; })) {
      error = Error{ErrorCode::ContainerMalformed, "control: duplicate field '" + lname + "'"};
      return false;
    }
    fields.push_back(Field{std::move(lname), std::string(trim(line.substr(colon + 1))), false});
    return true;
  });
  if (error.has_value()) {
    return fail(std::move(*error));
  }

  const auto single = [&](std::string_view key) -> Result<std::string> {
    for (const Field& f : fields) {
      if (f.name == key) {
        if (f.multiline) {
          return bad(kFile, "field '" + std::string(key) + "' must be a single line");
        }
        return f.value;
      }
    }
    return bad(kFile, "required field '" + std::string(key) + "' is missing");
  };

  PackageMetadata md;
  auto package = single("package");
  if (!package) {
    return fail(std::move(package).error());
  }
  if (!is_debian_package_name(*package)) {
    return bad(kFile, "Package field is not a valid Debian package name");
  }
  md.name = std::move(*package);
  auto version = single("version");
  if (!version) {
    return fail(std::move(version).error());
  }
  if (!is_token(*version)) {
    return bad(kFile, "Version field contains invalid characters");
  }
  md.version = std::move(*version);
  auto arch = single("architecture");
  if (!arch) {
    return fail(std::move(arch).error());
  }
  if (!is_token(*arch)) {
    return bad(kFile, "Architecture field contains invalid characters");
  }
  md.architecture = std::move(*arch);
  return md;
}

Result<PackageMetadata> parse_pkginfo(std::string_view text) {
  constexpr std::string_view kFile = ".PKGINFO";
  if (text.find('\0') != std::string_view::npos) {
    return bad(kFile, "contains NUL bytes");
  }
  PackageMetadata md;
  std::optional<Error> error;
  for_each_line(text, [&](std::string_view line) {
    if (line.empty() || line.front() == '#') {
      return true;
    }
    const std::size_t sep = line.find(" = ");
    if (sep == std::string_view::npos || sep == 0) {
      error = Error{ErrorCode::ContainerMalformed, ".PKGINFO: line is not 'key = value'"};
      return false;
    }
    const std::string_view key = line.substr(0, sep);
    const std::string_view value = line.substr(sep + 3);
    if (!std::all_of(key.begin(), key.end(), [](char c) {
          return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
        })) {
      error = Error{ErrorCode::ContainerMalformed, ".PKGINFO: invalid key"};
      return false;
    }
    std::optional<std::string>* slot = nullptr;
    bool name_rule = false;
    if (key == "pkgname") {
      slot = &md.name;
      name_rule = true;
    } else if (key == "pkgver") {
      slot = &md.version;
    } else if (key == "arch") {
      slot = &md.architecture;
    }
    if (slot == nullptr) {
      return true;
    }
    if (slot->has_value()) {
      error = Error{ErrorCode::ContainerMalformed,
                    ".PKGINFO: duplicate '" + std::string(key) + "' entry"};
      return false;
    }
    const bool valid = name_rule ? rules::is_valid_package_name(value) : is_token(value);
    if (!valid) {
      error = Error{ErrorCode::ContainerMalformed,
                    ".PKGINFO: invalid value for '" + std::string(key) + "'"};
      return false;
    }
    *slot = std::string(value);
    return true;
  });
  if (error.has_value()) {
    return fail(std::move(*error));
  }
  if (!md.name.has_value()) {
    return bad(kFile, "required entry 'pkgname' is missing");
  }
  if (!md.version.has_value()) {
    return bad(kFile, "required entry 'pkgver' is missing");
  }
  return md;
}

PackageMetadata parse_pkgbuild_metadata(std::string_view text) {
  PackageMetadata md;
  std::vector<std::string_view> names;
  std::vector<std::string_view> versions;
  for_each_line(text, [&](std::string_view line) {
    if (line.starts_with("pkgname=")) {
      names.push_back(line.substr(8));
    } else if (line.starts_with("pkgver=")) {
      versions.push_back(line.substr(7));
    }
    return true;
  });
  const auto simple_value = [](std::string_view v) -> std::optional<std::string> {
    // Strip a trailing " # comment" and surrounding whitespace.
    if (const auto hash = v.find(" #"); hash != std::string_view::npos) {
      v = v.substr(0, hash);
    }
    v = trim(v);
    if (v.size() >= 2 &&
        ((v.front() == '\'' && v.back() == '\'') || (v.front() == '"' && v.back() == '"'))) {
      v = v.substr(1, v.size() - 2);
    }
    // Anything that could involve shell evaluation is not a simple value.
    if (v.empty() || v.find_first_of("$`\\'\"()[]{};&|<>*?! \t") != std::string_view::npos) {
      return std::nullopt;
    }
    return std::string(v);
  };
  if (names.size() == 1) {
    if (auto n = simple_value(names.front()); n.has_value() && rules::is_valid_package_name(*n)) {
      md.name = std::move(n);
    }
  }
  if (versions.size() == 1) {
    if (auto v = simple_value(versions.front()); v.has_value() && is_token(*v)) {
      md.version = std::move(v);
    }
  }
  return md;
}

}  // namespace packguard::ingestion
