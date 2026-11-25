// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Reproducible builder for the synthetic adversarial corpus. Archives are
// produced in memory with libarchive's *write* API, with fixed timestamps,
// owners and pseudo-random data, so every build yields byte-identical
// fixtures. Nothing here is executable: the "ELF" payload is a bare 64-byte
// ELF identification header without code, and device nodes are archive
// entries only (no device is ever created on disk).
#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace packguard::corpus {

enum class MemberType : std::uint8_t {
  File,
  Directory,
  Symlink,
  Hardlink,
  CharDevice,
  BlockDevice,
  Fifo
};

struct Member {
  std::string path;
  MemberType type{MemberType::File};
  std::string content;  // File
  std::string link;     // Symlink target / Hardlink target
  unsigned mode{0644};
  unsigned major{0};
  unsigned minor{0};
};

enum class Codec : std::uint8_t { None, Gzip, Xz, Zstd, Bzip2 };

[[nodiscard]] Member file(std::string path, std::string content, unsigned mode = 0644);
[[nodiscard]] Member dir(std::string path, unsigned mode = 0755);
[[nodiscard]] Member symlink(std::string path, std::string target);
[[nodiscard]] Member hardlink(std::string path, std::string target);
[[nodiscard]] Member char_device(std::string path, unsigned major, unsigned minor);
[[nodiscard]] Member fifo(std::string path);

// A (compressed) tar stream in pax-restricted format, like bsdtar/makepkg.
[[nodiscard]] std::string build_tar(const std::vector<Member>& members, Codec codec);

// An SVR4/GNU-style ar archive of regular members.
[[nodiscard]] std::string build_ar(const std::vector<std::pair<std::string, std::string>>& members);

struct DebSpec {
  std::vector<Member> control;
  std::vector<Member> data;
  Codec control_codec{Codec::Xz};
  Codec data_codec{Codec::Xz};
};

[[nodiscard]] std::string build_deb(const DebSpec& spec);
[[nodiscard]] std::string build_arch(const std::vector<Member>& members, Codec codec);

[[nodiscard]] std::string control_file(const std::string& name,
                                       const std::string& version = "1.0-1",
                                       const std::string& arch = "amd64");
[[nodiscard]] std::string pkginfo(const std::string& name, const std::string& version = "1.0-1",
                                  const std::string& arch = "x86_64");
// 64-byte ELF64 little-endian identification + header, no program content.
[[nodiscard]] std::string minimal_elf();
// Deterministic incompressible bytes (xorshift64*).
[[nodiscard]] std::string pseudo_random(std::size_t size, std::uint64_t seed);

struct Fixture {
  std::string name;  // file name, e.g. "zipslip.deb"
  std::string bytes;
};

// The standard adversarial corpus (see tests/corpus/README.md).
[[nodiscard]] std::vector<Fixture> standard_corpus();

}  // namespace packguard::corpus
