// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// packguard_corpus_gen <output-directory>
//
// Writes the standard adversarial corpus (see README.md in this directory):
// .deb and .pkg.tar.* fixtures plus PKGBUILD build directories. The output
// is byte-for-byte reproducible.

#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

#include "corpus_builder.hpp"

namespace fs = std::filesystem;

namespace {

void write_file(const fs::path& path, const std::string& content, mode_t mode = 0644) {
  {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!out) {
      throw std::runtime_error("cannot write " + path.string());
    }
  }
  if (::chmod(path.c_str(), mode) != 0) {
    throw std::runtime_error("chmod " + path.string() + ": " + std::strerror(errno));
  }
}

void make_dir(const fs::path& path) {
  fs::create_directories(path);
  if (::chmod(path.c_str(), 0755) != 0) {
    throw std::runtime_error("chmod " + path.string() + ": " + std::strerror(errno));
  }
}

void make_symlink(const fs::path& target, const fs::path& link) {
  std::error_code ec;
  fs::remove(link, ec);
  fs::create_symlink(target, link);
}

constexpr const char* kPkgbuild =
    "# Maintainer: PackGuard Test Suite <tests@packguard.invalid>\n"
    "pkgname=packguard-fixture\n"
    "pkgver=1.0\n"
    "pkgrel=1\n"
    "arch=('any')\n"
    "source=('fix.patch')\n"
    "sha256sums=('SKIP')\n"
    "package() {\n"
    "  install -Dm644 /dev/null \"$pkgdir/usr/share/packguard-fixture/empty\"\n"
    "}\n";

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::cerr << "usage: packguard_corpus_gen <output-directory>\n";
    return 1;
  }
  try {
    const fs::path out{argv[1]};
    make_dir(out);
    for (const auto& fixture : packguard::corpus::standard_corpus()) {
      write_file(out / fixture.name, fixture.bytes);
    }

    const fs::path clean = out / "pkgbuild-clean";
    make_dir(clean);
    write_file(clean / "PKGBUILD", kPkgbuild);
    write_file(clean / "fix.patch", "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n");

    const fs::path escape = out / "pkgbuild-escape";
    make_dir(escape);
    write_file(escape / "PKGBUILD", kPkgbuild);
    make_symlink("/etc/shadow", escape / "fix.patch");

    const fs::path disguised = out / "pkgbuild-disguised";
    make_dir(disguised);
    write_file(disguised / "PKGBUILD", kPkgbuild);
    write_file(disguised / "fix.patch", packguard::corpus::minimal_elf(), 0755);

    const fs::path linked = out / "pkgbuild-symlinked";
    make_dir(linked);
    write_file(linked / "real-PKGBUILD", kPkgbuild);
    make_symlink("real-PKGBUILD", linked / "PKGBUILD");

    write_file(out / ".stamp", "ok\n");
  } catch (const std::exception& e) {
    std::cerr << "packguard_corpus_gen: " << e.what() << '\n';
    return 1;
  }
  return 0;
}
