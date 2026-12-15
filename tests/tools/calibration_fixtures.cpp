// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// packguard_calibration_fixtures --spec <fixtures.toml> --elf <payload>
//                                --arch <debian-arch> --out <directory>
//
// Builds the calibration fixtures described by
// tests/data/calibration/fixtures.toml into <directory>, one
// <name>_1.0-1_<arch>.deb per [[fixture]], plus SHA256SUMS. The packages are
// written in memory with libarchive (tests/corpus/corpus_builder): fixed
// mtimes, root:root ownership, a deterministic pseudo-random blob and the
// ELF payload that CMake builds, so every run yields byte-identical files
// without dpkg-deb, openssl or Python. Nothing in the fixtures is executed.
//
// The spec is parsed strictly: an unknown key, a missing key, a malformed
// mode or path, or an unknown placeholder is an error (exit status 1), so a
// typo can never silently produce a different fixture.

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <iterator>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <toml++/toml.hpp>

#include <packguard/core/result.hpp>
#include <packguard/core/sha256.hpp>

#include "corpus_builder.hpp"

namespace fs = std::filesystem;
namespace corpus = packguard::corpus;
using packguard::ErrorCode;
using packguard::fail;
using packguard::ok;
using packguard::Result;

namespace {

constexpr std::string_view kVersion = "1.0-1";
constexpr std::uint64_t kBlobSeed = 0x5041434B47554152ULL;  // "PACKGUAR"
constexpr std::size_t kBlobBytesPerLine = 57;               // 76 base64 characters
constexpr std::size_t kMaxBlobLines = 100'000;
constexpr std::uint64_t kMaxZerosSize = 256ULL * 1024 * 1024;

struct FileSpec {
  std::string path;
  unsigned mode{0644};
  std::string content;
};

struct ScriptSpec {
  std::string name;
  std::string text;
};

struct FixtureSpec {
  std::string name;
  std::string architecture{"all"};
  corpus::Codec data_codec{corpus::Codec::Xz};
  std::size_t truncate_tail{0};
  std::vector<ScriptSpec> scripts;
  std::vector<FileSpec> files;
};

struct Inputs {
  std::string elf;          // the payload ELF
  std::string native_arch;  // the host's Debian architecture
};

Result<std::string> read_file(const fs::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return fail(ErrorCode::IoOpenFailed, "cannot open " + path.string());
  }
  std::string data{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  if (in.bad()) {
    return fail(ErrorCode::IoReadFailed, "cannot read " + path.string());
  }
  return data;
}

Result<void> write_file(const fs::path& path, std::string_view content) {
  const fs::path tmp = path.string() + ".tmp";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.flush();
    if (!out) {
      return fail(ErrorCode::IoWriteFailed, "cannot write " + tmp.string());
    }
  }
  if (::chmod(tmp.c_str(), 0644) != 0) {
    return fail(packguard::Error::from_errno(ErrorCode::IoWriteFailed, "chmod " + tmp.string(),
                                             errno));
  }
  std::error_code ec;
  fs::rename(tmp, path, ec);
  if (ec) {
    return fail(ErrorCode::IoWriteFailed, "rename " + tmp.string() + ": " + ec.message());
  }
  return ok();
}

std::string base64(std::string_view data) {
  static constexpr std::string_view kAlphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve((data.size() + 2) / 3 * 4);
  std::size_t i = 0;
  for (; i + 3 <= data.size(); i += 3) {
    const std::uint32_t v = (std::uint32_t{static_cast<unsigned char>(data[i])} << 16U) |
                            (std::uint32_t{static_cast<unsigned char>(data[i + 1])} << 8U) |
                            std::uint32_t{static_cast<unsigned char>(data[i + 2])};
    out += kAlphabet[(v >> 18U) & 63U];
    out += kAlphabet[(v >> 12U) & 63U];
    out += kAlphabet[(v >> 6U) & 63U];
    out += kAlphabet[v & 63U];
  }
  if (i < data.size()) {
    std::uint32_t v = std::uint32_t{static_cast<unsigned char>(data[i])} << 16U;
    const bool two = i + 1 < data.size();
    if (two) {
      v |= std::uint32_t{static_cast<unsigned char>(data[i + 1])} << 8U;
    }
    out += kAlphabet[(v >> 18U) & 63U];
    out += kAlphabet[(v >> 12U) & 63U];
    out += two ? kAlphabet[(v >> 6U) & 63U] : '=';
    out += '=';
  }
  return out;
}

// N lines of 76 base64 characters (57 pseudo-random bytes each), joined by
// newlines, without a trailing newline: the shape `base64` gives a binary.
std::string blob(std::size_t lines) {
  const std::string encoded = base64(corpus::pseudo_random(lines * kBlobBytesPerLine, kBlobSeed));
  std::string out;
  out.reserve(encoded.size() + lines);
  for (std::size_t i = 0; i < encoded.size(); i += 76) {
    if (i != 0) {
      out += '\n';
    }
    out.append(encoded, i, 76);
  }
  return out;
}

Result<std::size_t> parse_count(std::string_view text, std::size_t max, const std::string& what) {
  std::size_t n = 0;
  const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), n);
  if (ec != std::errc{} || ptr != text.data() + text.size() || n == 0 || n > max) {
    return fail(ErrorCode::PolicyInvalidValue, what + ": invalid count '" + std::string(text) + "'");
  }
  return n;
}

// Replaces every "@BLOB:N@" placeholder; any other '@...@' token that
// starts like a placeholder is an error.
Result<std::string> expand_placeholders(std::string_view text, const std::string& what) {
  std::string out;
  std::size_t pos = 0;
  for (;;) {
    const std::size_t at = text.find("@BLOB:", pos);
    if (at == std::string_view::npos) {
      out.append(text.substr(pos));
      return out;
    }
    const std::size_t end = text.find('@', at + 6);
    if (end == std::string_view::npos) {
      return fail(ErrorCode::PolicyInvalidValue, what + ": unterminated @BLOB placeholder");
    }
    auto lines = parse_count(text.substr(at + 6, end - at - 6), kMaxBlobLines, what);
    if (!lines) {
      return fail(std::move(lines).error());
    }
    out.append(text.substr(pos, at - pos));
    out += blob(*lines);
    pos = end + 1;
  }
}

Result<unsigned> parse_mode(std::string_view text, const std::string& what) {
  unsigned mode = 0;
  const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), mode, 8);
  if (text.size() != 4 || ec != std::errc{} || ptr != text.data() + text.size() || mode > 07777) {
    return fail(ErrorCode::PolicyInvalidValue,
                what + ": mode must be four octal digits, got '" + std::string(text) + "'");
  }
  return mode;
}

bool valid_relative_path(std::string_view path) {
  if (path.empty() || path.front() == '/' || path.back() == '/') {
    return false;
  }
  std::size_t start = 0;
  while (start <= path.size()) {
    const std::size_t slash = path.find('/', start);
    const std::string_view part =
        path.substr(start, slash == std::string_view::npos ? std::string_view::npos : slash - start);
    if (part.empty() || part == "." || part == "..") {
      return false;
    }
    if (slash == std::string_view::npos) {
      break;
    }
    start = slash + 1;
  }
  return std::all_of(path.begin(), path.end(), [](char c) {
    return static_cast<unsigned char>(c) > 0x20 && static_cast<unsigned char>(c) < 0x7F;
  });
}

bool valid_package_name(std::string_view name) {
  return name.size() >= 2 && std::isalnum(static_cast<unsigned char>(name.front())) != 0 &&
         std::all_of(name.begin(), name.end(), [](char c) {
           return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '+' ||
                  c == '.';
         });
}

Result<void> check_keys(const toml::table& t, std::initializer_list<std::string_view> allowed,
                        const std::string& what) {
  for (const auto& [key, value] : t) {
    static_cast<void>(value);
    if (std::find(allowed.begin(), allowed.end(), key.str()) == allowed.end()) {
      return fail(ErrorCode::PolicyUnknownKey,
                  what + ": unknown key '" + std::string(key.str()) + "'");
    }
  }
  return ok();
}

Result<std::string> require_string(const toml::table& t, std::string_view key,
                                   const std::string& what) {
  const auto* v = t.get_as<std::string>(key);
  if (v == nullptr) {
    return fail(ErrorCode::PolicyInvalidValue,
                what + ": missing or non-string key '" + std::string(key) + "'");
  }
  return v->get();
}

Result<FileSpec> parse_file(const toml::table& t, const Inputs& in, const std::string& what) {
  if (auto r = check_keys(t, {"path", "mode", "text", "payload", "size", "lines"}, what); !r) {
    return fail(std::move(r).error());
  }
  FileSpec f;
  auto path = require_string(t, "path", what);
  if (!path) {
    return fail(std::move(path).error());
  }
  if (!valid_relative_path(*path)) {
    return fail(ErrorCode::PolicyInvalidValue, what + ": invalid path '" + *path + "'");
  }
  f.path = std::move(*path);
  if (t.contains("mode")) {
    auto mode_text = require_string(t, "mode", what);
    if (!mode_text) {
      return fail(std::move(mode_text).error());
    }
    auto mode = parse_mode(*mode_text, what);
    if (!mode) {
      return fail(std::move(mode).error());
    }
    f.mode = *mode;
  }
  const bool has_text = t.contains("text");
  const bool has_payload = t.contains("payload");
  if (has_text == has_payload) {
    return fail(ErrorCode::PolicyInvalidValue, what + ": exactly one of text and payload");
  }
  if (has_text) {
    if (t.contains("size") || t.contains("lines")) {
      return fail(ErrorCode::PolicyInvalidValue, what + ": size/lines need a payload");
    }
    auto text = require_string(t, "text", what);
    if (!text) {
      return fail(std::move(text).error());
    }
    auto expanded = expand_placeholders(*text, what);
    if (!expanded) {
      return fail(std::move(expanded).error());
    }
    f.content = std::move(*expanded);
    return f;
  }
  auto payload = require_string(t, "payload", what);
  if (!payload) {
    return fail(std::move(payload).error());
  }
  const auto* size = t.get_as<std::int64_t>("size");
  const auto* lines = t.get_as<std::int64_t>("lines");
  if (*payload == "elf" && size == nullptr && lines == nullptr) {
    f.content = in.elf;
  } else if (*payload == "zeros" && size != nullptr && lines == nullptr && size->get() > 0 &&
             static_cast<std::uint64_t>(size->get()) <= kMaxZerosSize) {
    f.content.assign(static_cast<std::size_t>(size->get()), '\0');
  } else if (*payload == "blob" && lines != nullptr && size == nullptr && lines->get() > 0 &&
             static_cast<std::uint64_t>(lines->get()) <= kMaxBlobLines) {
    f.content = blob(static_cast<std::size_t>(lines->get())) + "\n";
  } else {
    return fail(ErrorCode::PolicyInvalidValue,
                what + ": payload must be \"elf\", \"zeros\" with size, or \"blob\" with lines");
  }
  return f;
}

Result<ScriptSpec> parse_script(const toml::table& t, const std::string& what) {
  if (auto r = check_keys(t, {"name", "text"}, what); !r) {
    return fail(std::move(r).error());
  }
  auto name = require_string(t, "name", what);
  if (!name) {
    return fail(std::move(name).error());
  }
  if (*name != "preinst" && *name != "postinst" && *name != "prerm" && *name != "postrm") {
    return fail(ErrorCode::PolicyInvalidValue, what + ": unknown maintainer script '" + *name + "'");
  }
  auto text = require_string(t, "text", what);
  if (!text) {
    return fail(std::move(text).error());
  }
  auto expanded = expand_placeholders(*text, what);
  if (!expanded) {
    return fail(std::move(expanded).error());
  }
  return ScriptSpec{std::move(*name), std::move(*expanded)};
}

Result<FixtureSpec> parse_fixture(const toml::table& t, const Inputs& in, std::size_t index) {
  std::string what = "fixture #" + std::to_string(index + 1);
  if (auto r = check_keys(t,
                          {"name", "origin", "architecture", "data_codec", "truncate_tail",
                           "script", "file"},
                          what);
      !r) {
    return fail(std::move(r).error());
  }
  FixtureSpec fx;
  auto name = require_string(t, "name", what);
  if (!name) {
    return fail(std::move(name).error());
  }
  if (!valid_package_name(*name)) {
    return fail(ErrorCode::PolicyInvalidValue, what + ": invalid package name '" + *name + "'");
  }
  fx.name = std::move(*name);
  what += " (" + fx.name + ")";
  if (auto origin = require_string(t, "origin", what); !origin) {
    return fail(std::move(origin).error());
  }
  if (t.contains("architecture")) {
    auto arch = require_string(t, "architecture", what);
    if (!arch) {
      return fail(std::move(arch).error());
    }
    if (*arch == "native") {
      fx.architecture = in.native_arch;
    } else if (*arch != "all") {
      return fail(ErrorCode::PolicyInvalidValue, what + ": architecture is \"all\" or \"native\"");
    }
  }
  if (t.contains("data_codec")) {
    auto codec = require_string(t, "data_codec", what);
    if (!codec) {
      return fail(std::move(codec).error());
    }
    if (*codec == "gzip") {
      fx.data_codec = corpus::Codec::Gzip;
    } else if (*codec != "xz") {
      return fail(ErrorCode::PolicyInvalidValue, what + ": data_codec is \"xz\" or \"gzip\"");
    }
  }
  if (t.contains("truncate_tail")) {
    const auto* n = t.get_as<std::int64_t>("truncate_tail");
    if (n == nullptr || n->get() <= 0) {
      return fail(ErrorCode::PolicyInvalidValue, what + ": truncate_tail must be positive");
    }
    fx.truncate_tail = static_cast<std::size_t>(n->get());
  }
  std::set<std::string> seen;
  if (const auto* scripts = t.get_as<toml::array>("script"); scripts != nullptr) {
    for (std::size_t i = 0; i < scripts->size(); ++i) {
      const auto* st = scripts->get_as<toml::table>(i);
      if (st == nullptr) {
        return fail(ErrorCode::PolicyInvalidValue, what + ": [[fixture.script]] is not a table");
      }
      auto s = parse_script(*st, what + " script #" + std::to_string(i + 1));
      if (!s) {
        return fail(std::move(s).error());
      }
      if (!seen.insert("control/" + s->name).second) {
        return fail(ErrorCode::PolicyInvalidValue, what + ": duplicate script " + s->name);
      }
      fx.scripts.push_back(std::move(*s));
    }
  } else if (t.contains("script")) {
    return fail(ErrorCode::PolicyInvalidValue, what + ": script must be an array of tables");
  }
  if (const auto* files = t.get_as<toml::array>("file"); files != nullptr) {
    for (std::size_t i = 0; i < files->size(); ++i) {
      const auto* ft = files->get_as<toml::table>(i);
      if (ft == nullptr) {
        return fail(ErrorCode::PolicyInvalidValue, what + ": [[fixture.file]] is not a table");
      }
      auto f = parse_file(*ft, in, what + " file #" + std::to_string(i + 1));
      if (!f) {
        return fail(std::move(f).error());
      }
      if (!seen.insert("data/" + f->path).second) {
        return fail(ErrorCode::PolicyInvalidValue, what + ": duplicate file " + f->path);
      }
      fx.files.push_back(std::move(*f));
    }
  } else if (t.contains("file")) {
    return fail(ErrorCode::PolicyInvalidValue, what + ": file must be an array of tables");
  }
  return fx;
}

Result<std::vector<FixtureSpec>> load_spec(const fs::path& path, const Inputs& in) {
  auto text = read_file(path);
  if (!text) {
    return fail(std::move(text).error());
  }
  toml::table root;
  try {
    root = toml::parse(*text, path.string());
  } catch (const toml::parse_error& e) {
    std::ostringstream msg;
    msg << e;
    return fail(ErrorCode::PolicyParseError, msg.str());
  }
  if (auto r = check_keys(root, {"schema_version", "fixture"}, path.string()); !r) {
    return fail(std::move(r).error());
  }
  const auto* version = root.get_as<std::int64_t>("schema_version");
  if (version == nullptr || version->get() != 1) {
    return fail(ErrorCode::PolicyInvalidValue, path.string() + ": schema_version must be 1");
  }
  const auto* fixtures = root.get_as<toml::array>("fixture");
  if (fixtures == nullptr || fixtures->empty()) {
    return fail(ErrorCode::PolicyInvalidValue, path.string() + ": no [[fixture]] entries");
  }
  std::vector<FixtureSpec> out;
  std::set<std::string> names;
  for (std::size_t i = 0; i < fixtures->size(); ++i) {
    const auto* t = fixtures->get_as<toml::table>(i);
    if (t == nullptr) {
      return fail(ErrorCode::PolicyInvalidValue, path.string() + ": [[fixture]] is not a table");
    }
    auto fx = parse_fixture(*t, in, i);
    if (!fx) {
      return fail(std::move(fx).error());
    }
    if (!names.insert(fx->name).second) {
      return fail(ErrorCode::PolicyInvalidValue, path.string() + ": duplicate fixture " + fx->name);
    }
    out.push_back(std::move(*fx));
  }
  return out;
}

std::string control_text(const FixtureSpec& fx) {
  return "Package: " + fx.name + "\nVersion: " + std::string(kVersion) +
         "\nArchitecture: " + fx.architecture +
         "\nMaintainer: PackGuard QA <qa@example.invalid>\nDescription: PackGuard calibration "
         "fixture " +
         fx.name + "\n Synthetic package for scanner calibration; never install it.\n";
}

std::string build_fixture(const FixtureSpec& fx) {
  corpus::DebSpec deb;
  deb.data_codec = fx.data_codec;
  deb.control.push_back(corpus::dir("./", 0755));
  deb.control.push_back(corpus::file("./control", control_text(fx), 0644));
  for (const ScriptSpec& s : fx.scripts) {
    deb.control.push_back(corpus::file("./" + s.name, s.text, 0755));
  }
  deb.data.push_back(corpus::dir("./", 0755));
  std::set<std::string> dirs;
  for (const FileSpec& f : fx.files) {
    for (std::size_t slash = f.path.find('/'); slash != std::string::npos;
         slash = f.path.find('/', slash + 1)) {
      const std::string d = f.path.substr(0, slash + 1);
      if (dirs.insert(d).second) {
        deb.data.push_back(corpus::dir("./" + d, 0755));
      }
    }
    deb.data.push_back(corpus::file("./" + f.path, f.content, f.mode));
  }
  std::string bytes = corpus::build_deb(deb);
  if (fx.truncate_tail != 0) {
    if (fx.truncate_tail >= bytes.size()) {
      throw std::runtime_error(fx.name + ": truncate_tail exceeds the package size");
    }
    bytes.resize(bytes.size() - fx.truncate_tail);
  }
  return bytes;
}

std::string_view arg_value(int argc, char** argv, std::string_view flag) {
  for (int i = 1; i + 1 < argc; ++i) {
    if (flag == argv[i]) {
      return argv[i + 1];
    }
  }
  return {};
}

}  // namespace

int main(int argc, char** argv) {
  const std::string_view spec = arg_value(argc, argv, "--spec");
  const std::string_view elf = arg_value(argc, argv, "--elf");
  const std::string_view arch = arg_value(argc, argv, "--arch");
  const std::string_view out_dir = arg_value(argc, argv, "--out");
  if (argc != 9 || spec.empty() || elf.empty() || arch.empty() || out_dir.empty()) {
    std::cerr << "usage: packguard_calibration_fixtures --spec <fixtures.toml> --elf <payload> "
                 "--arch <debian-arch> --out <directory>\n";
    return 1;
  }
  try {
    Inputs in;
    in.native_arch = std::string(arch);
    if (!valid_package_name(in.native_arch)) {
      std::cerr << "packguard_calibration_fixtures: invalid architecture '" << arch << "'\n";
      return 1;
    }
    auto payload = read_file(fs::path(elf));
    if (!payload) {
      std::cerr << "packguard_calibration_fixtures: " << payload.error().message << '\n';
      return 1;
    }
    if (payload->size() < 64 || payload->compare(0, 4, "\x7f" "ELF") != 0) {
      std::cerr << "packguard_calibration_fixtures: " << elf << " is not an ELF file\n";
      return 1;
    }
    in.elf = std::move(*payload);
    auto fixtures = load_spec(fs::path(spec), in);
    if (!fixtures) {
      std::cerr << "packguard_calibration_fixtures: " << fixtures.error().message << '\n';
      return 1;
    }
    const fs::path out{out_dir};
    fs::create_directories(out);
    if (::chmod(out.c_str(), 0755) != 0) {
      std::cerr << "packguard_calibration_fixtures: chmod " << out << ": " << std::strerror(errno)
                << '\n';
      return 1;
    }
    std::string sums;
    for (const FixtureSpec& fx : *fixtures) {
      const std::string name = fx.name + "_" + std::string(kVersion) + "_" + fx.architecture + ".deb";
      const std::string bytes = build_fixture(fx);
      auto digest = packguard::sha256_buffer(std::string_view(bytes));
      if (!digest) {
        std::cerr << "packguard_calibration_fixtures: " << digest.error().message << '\n';
        return 1;
      }
      if (auto r = write_file(out / name, bytes); !r) {
        std::cerr << "packguard_calibration_fixtures: " << r.error().message << '\n';
        return 1;
      }
      sums += digest->to_hex() + "  " + name + "\n";
    }
    if (auto r = write_file(out / "SHA256SUMS", sums); !r) {
      std::cerr << "packguard_calibration_fixtures: " << r.error().message << '\n';
      return 1;
    }
    std::cout << "built " << fixtures->size() << " calibration fixtures in " << out.string()
              << '\n';
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "packguard_calibration_fixtures: " << e.what() << '\n';
    return 1;
  }
}
