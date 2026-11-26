// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <span>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/ingestion/magic_bytes.hpp>

#include "corpus_builder.hpp"
#include "test_support.hpp"

using namespace packguard;
using namespace packguard::ingestion;

namespace {

std::span<const std::byte> bytes(const std::string& s) {
  return std::as_bytes(std::span<const char>(s.data(), s.size()));
}

std::string with_tar_magic(std::string header) {
  header.resize(512, '\0');
  header.replace(257, 6, std::string("ustar\0", 6));
  return header;
}

}  // namespace

TEST_CASE("Magic bytes identify every supported signature", "[magic]") {
  CHECK(identify_magic(bytes("")) == MagicType::Empty);
  CHECK(identify_magic(bytes(corpus::build_ar({{"debian-binary", "2.0\n"}}))) ==
        MagicType::DebPackage);
  CHECK(identify_magic(bytes(corpus::build_ar({{"other", "x"}}))) == MagicType::ArArchive);
  CHECK(identify_magic(bytes(std::string("!<arch>\ndebian-binary   ", 24))) ==
        MagicType::DebPackage);
  CHECK(identify_magic(bytes(std::string("\x28\xb5\x2f\xfd\x00", 5))) == MagicType::Zstd);
  CHECK(identify_magic(bytes(std::string("\x50\x2a\x4d\x18\x00", 5))) == MagicType::Zstd);
  CHECK(identify_magic(bytes(std::string("\xfd"
                                         "7zXZ\x00",
                                         6))) == MagicType::Xz);
  CHECK(identify_magic(bytes(std::string("\x1f\x8b\x08", 3))) == MagicType::Gzip);
  CHECK(identify_magic(bytes("BZh9")) == MagicType::Bzip2);
  CHECK(identify_magic(bytes("BZhx")) == MagicType::Unknown);
  CHECK(identify_magic(bytes(std::string("\x04\x22\x4d\x18", 4))) == MagicType::Lz4);
  CHECK(identify_magic(bytes("LZIP\x01")) == MagicType::Lzip);
  CHECK(identify_magic(bytes(std::string("\x1f\x9d\x90", 3))) == MagicType::Compress);
  CHECK(identify_magic(bytes("LRZI")) == MagicType::Lrzip);
  CHECK(identify_magic(bytes(std::string("\x89LZO\x00\r\n\x1a\n", 9))) == MagicType::Lzop);
  CHECK(identify_magic(bytes(corpus::minimal_elf())) == MagicType::Elf);
  CHECK(identify_magic(bytes(with_tar_magic("#!/bin/sh"))) == MagicType::Tar);
  CHECK(identify_magic(bytes(std::string("\x89PNG\r\n\x1a\n", 8))) == MagicType::Png);
  CHECK(identify_magic(bytes(std::string("\xff\xd8\xff\xe0", 4))) == MagicType::Jpeg);
  CHECK(identify_magic(bytes("GIF89a")) == MagicType::Gif);
  CHECK(identify_magic(bytes("%PDF-1.7")) == MagicType::Pdf);
  CHECK(identify_magic(bytes(std::string("PK\x03\x04", 4))) == MagicType::Zip);
  CHECK(identify_magic(bytes(std::string("RIFF\x10\x00\x00\x00WEBPVP8 ", 16))) == MagicType::Webp);
  CHECK(identify_magic(bytes("#!/usr/bin/python3\n")) == MagicType::Script);
  CHECK(identify_magic(bytes("plain text")) == MagicType::Unknown);
}

TEST_CASE("An ELF header needs valid class, encoding and version", "[magic]") {
  std::string elf = corpus::minimal_elf();
  CHECK(is_elf_header(bytes(elf)));
  std::string bad_class = elf;
  bad_class[4] = 3;
  CHECK_FALSE(is_elf_header(bytes(bad_class)));
  std::string bad_version = elf;
  bad_version[6] = 0;
  CHECK_FALSE(is_elf_header(bytes(bad_version)));
  CHECK_FALSE(
      is_elf_header(bytes(std::string("\x7f"
                                      "ELF",
                                      4))));

  const std::string carrier = "\x89PNG\r\n\x1a\n" + std::string(40, 'x') + elf;
  const auto pos = find_embedded_elf(bytes(carrier), 1);
  REQUIRE(pos.has_value());
  CHECK(*pos == 48);
  CHECK_FALSE(find_embedded_elf(bytes(elf), 1).has_value());
}

TEST_CASE("Content classification of regular files", "[magic]") {
  CHECK(classify_content(bytes(""), 0) == ContentKind::Empty);
  CHECK(classify_content(bytes(corpus::minimal_elf()), 64) == ContentKind::Elf);
  CHECK(classify_content(bytes("#!/bin/sh\n"), 10) == ContentKind::Script);
  CHECK(classify_content(bytes("hello"), 5) == ContentKind::Data);
  // A sparse file whose head is all zeros is data, not empty.
  CHECK(classify_content(bytes(std::string(16, '\0')), 1 << 20) == ContentKind::Data);
}

TEST_CASE("File name extensions are used only to detect contradictions", "[magic]") {
  for (const char* data_name : {"README.txt", "a/b/c.conf", "logo.PNG", "x.json", "fix.patch",
                                "doc.pdf", "app.desktop", "archive.tar", "f.svg"}) {
    INFO(data_name);
    CHECK(extension_implies_data(data_name));
  }
  for (const char* other : {"libfoo.so.1", "libbar.so", "tool", ".bashrc", "run.sh", "x.py",
                            "dir.d/", "noext.", "a.1", "module.ko"}) {
    INFO(other);
    CHECK_FALSE(extension_implies_data(other));
  }
}

TEST_CASE("Compression is derived from names only for comparison", "[magic]") {
  CHECK(arch_compression_from_name("a-1-1-x86_64.pkg.tar.zst") == Compression::Zstd);
  CHECK(arch_compression_from_name("a-1-1-any.pkg.tar") == Compression::None);
  CHECK(arch_compression_from_name("a.pkg.tar.lz") == Compression::Lzip);
  CHECK(arch_compression_from_name("a.pkg.tar.Z") == Compression::Compress);
  CHECK_FALSE(arch_compression_from_name("a.pkg.tar.lrz").has_value());
  CHECK_FALSE(arch_compression_from_name("a.tar.zst").has_value());

  CHECK(deb_member_compression("control.tar.zst", "control") == Compression::Zstd);
  CHECK(deb_member_compression("control.tar", "control") == Compression::None);
  CHECK_FALSE(deb_member_compression("control.tar.bz2", "control").has_value());
  CHECK(deb_member_compression("data.tar.bz2", "data") == Compression::Bzip2);
  CHECK(deb_member_compression("data.tar.lzma", "data") == Compression::Lzma);
  CHECK_FALSE(deb_member_compression("data.tar.zip", "data").has_value());
  CHECK_FALSE(deb_member_compression("data.tarx", "data").has_value());
}

TEST_CASE("identify_package trusts magic bytes, not the extension", "[magic]") {
  const std::string deb = corpus::build_ar({{"debian-binary", "2.0\n"}});
  auto ok_deb = identify_package(bytes(deb), ArtifactKind::DebPackage, "x.deb");
  REQUIRE(ok_deb.has_value());
  CHECK(ok_deb->format == PackageFormat::Deb);

  auto elf_as_deb =
      identify_package(bytes(corpus::minimal_elf()), ArtifactKind::DebPackage, "x.deb");
  REQUIRE_FALSE(elf_as_deb.has_value());
  CHECK(elf_as_deb.error().code == ErrorCode::ContainerMalformed);
  CHECK(elf_as_deb.error().message.find("CONT-MAGIC-001") != std::string::npos);

  auto arch_as_deb = identify_package(bytes(std::string("\x28\xb5\x2f\xfd", 4)),
                                      ArtifactKind::DebPackage, "x.deb");
  REQUIRE_FALSE(arch_as_deb.has_value());
  CHECK(arch_as_deb.error().code == ErrorCode::ContainerMalformed);

  auto xz_named_zst = identify_package(bytes(std::string("\xfd"
                                                         "7zXZ\x00",
                                                         6)),
                                       ArtifactKind::ArchPackage, "x.pkg.tar.zst");
  REQUIRE(xz_named_zst.has_value());
  CHECK(xz_named_zst->compression == Compression::Xz);  // contradiction becomes a finding later

  auto lrzip = identify_package(bytes("LRZI...."), ArtifactKind::ArchPackage, "x.pkg.tar.lrz");
  REQUIRE_FALSE(lrzip.has_value());
  CHECK(lrzip.error().code == ErrorCode::ContainerUnsupported);

  auto empty = identify_package(bytes(""), ArtifactKind::ArchPackage, "x.pkg.tar.zst");
  REQUIRE_FALSE(empty.has_value());
  CHECK(empty.error().code == ErrorCode::ContainerMalformed);
}

TEST_CASE("PKGBUILD targets are opened without following symlinks", "[magic][pkgbuild]") {
  test::TempDir dir;
  const auto good = dir / "good";
  const auto linked = dir / "linked";
  const auto nested = dir / "nested";
  for (const auto& d : {good, linked, nested}) {
    std::filesystem::create_directory(d);
  }
  test::write_file(good / "PKGBUILD", "pkgname=x\n");
  test::write_file(linked / "real", "pkgname=x\n");
  std::filesystem::create_symlink("real", linked / "PKGBUILD");
  std::filesystem::create_directory(nested / "PKGBUILD");

  const auto open_dir = [](const std::filesystem::path& p) {
    return UniqueFd{::open(p.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
  };
  {
    UniqueFd fd = open_dir(good);
    CHECK(open_pkgbuild(fd.get(), true, "good/PKGBUILD").has_value());
  }
  for (const auto& bad : {linked, nested}) {
    UniqueFd fd = open_dir(bad);
    auto r = open_pkgbuild(fd.get(), true, "bad/PKGBUILD");
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::ContainerMalformed);
  }
  {
    UniqueFd fd = open_dir(dir.path());
    auto r = open_pkgbuild(fd.get(), true, "missing/PKGBUILD");
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::ContainerMalformed);
  }

  CHECK(require_text_pkgbuild(bytes("pkgname=x\n"), "PKGBUILD").has_value());
  auto elf = require_text_pkgbuild(bytes(corpus::minimal_elf()), "PKGBUILD");
  REQUIRE_FALSE(elf.has_value());
  CHECK(elf.error().code == ErrorCode::ContainerMalformed);
  auto nul = require_text_pkgbuild(bytes(std::string("pkg\0name", 8)), "PKGBUILD");
  CHECK_FALSE(nul.has_value());
}
