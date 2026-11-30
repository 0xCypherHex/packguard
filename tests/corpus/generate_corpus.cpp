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

#include <packguard/core/sha256.hpp>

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
    const auto family = packguard::corpus::family_fixture();
    write_file(out / family.name, family.bytes);
    // Phase 4C: version-upgrade pairs for `packguard diff`.
    for (const auto& fixture : packguard::corpus::upgrade_corpus()) {
      write_file(out / fixture.name, fixture.bytes);
    }

    // Phase 5A: package-manager hook fixtures (caches, database, local builds).
    for (const auto& fixture : packguard::corpus::hook_corpus()) {
      const fs::path path = out / fixture.name;
      for (fs::path d = path.parent_path(); d != out; d = d.parent_path()) {
        make_dir(d);
      }
      write_file(path, fixture.bytes);
    }
    // A baseline APT must not trust: group-writable.
    if (::chmod((out / "hook/apt-cache-insecure/packguard-fixture_1.0-1_amd64.deb").c_str(),
                0664) != 0) {
      throw std::runtime_error("chmod of the insecure hook fixture failed");
    }
    make_dir(out / "hook" / "empty-cache");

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

    // Phase 3: PKGBUILD script analysis.
    namespace scripts = packguard::corpus::scripts;
    const fs::path benign = out / "pkgbuild-benign";
    make_dir(benign);
    write_file(benign / "PKGBUILD", scripts::benign_pkgbuild());
    write_file(benign / "fix.patch", "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n");
    const fs::path curl = out / "pkgbuild-curl";
    make_dir(curl);
    write_file(curl / "PKGBUILD", scripts::curl_pkgbuild());
    const fs::path unparsable = out / "pkgbuild-unparsable";
    make_dir(unparsable);
    write_file(unparsable / "PKGBUILD", scripts::unparsable_pkgbuild());

    // Phase 4A: supply chain.
    const fs::path insecure = out / "pkgbuild-insecure-source";
    make_dir(insecure);
    write_file(insecure / "PKGBUILD", scripts::insecure_source_pkgbuild());
    write_file(insecure / "local.patch", "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n");
    const fs::path takeover = out / "pkgbuild-takeover";
    make_dir(takeover);
    write_file(takeover / "PKGBUILD", scripts::takeover_pkgbuild());

    // A policy whose allowlist pins AST-PERSIST-001 to the SHA-256 of the
    // postinst member of postinst-preload.deb (not of the .deb itself).
    const auto digest = packguard::sha256_buffer(scripts::preload_postinst());
    if (!digest) {
      throw std::runtime_error("sha256 failed");
    }
    write_file(out / "policy-allow-preload.toml",
               "# Generated by packguard_corpus_gen\n"
               "schema_version = 1\n\n"
               "[policy]\nprofile = \"balanced\"\n\n"
               "[sandbox]\nworker_user = \"_packguard\"\nallow_nobody_fallback = true\n\n"
               "[[allowlist]]\nrule_id = \"AST-PERSIST-001\"\nsha256 = \"" +
                   digest->to_hex() +
                   "\"\npackage_name = \"packguard-fixture\"\n"
                   "reason = \"Reviewed: the preload entry is expected (test fixture).\"\n");

    // Phase 4A: ELF-HARD-001 pinned to the SHA-256 of the executable-stack
    // binary inside elf-execstack.deb (the member, not the .deb).
    const auto elf_digest = packguard::sha256_buffer(packguard::corpus::elf_fixtures::exec_stack());
    if (!elf_digest) {
      throw std::runtime_error("sha256 failed");
    }
    write_file(out / "policy-allow-execstack.toml",
               "# Generated by packguard_corpus_gen\n"
               "schema_version = 1\n\n"
               "[policy]\nprofile = \"balanced\"\n\n"
               "[sandbox]\nworker_user = \"_packguard\"\nallow_nobody_fallback = true\n\n"
               "[[allowlist]]\nrule_id = \"ELF-HARD-001\"\nsha256 = \"" +
                   elf_digest->to_hex() +
                   "\"\npackage_name = \"packguard-fixture\"\n"
                   "reason = \"Reviewed: the executable stack is expected (test fixture).\"\n");

    // Phase 4B: AST-PERSIST-001 reported for the Perl postinst of
    // postinst-perl-preload.deb, pinned to that member's SHA-256.
    const auto perl_digest = packguard::sha256_buffer(scripts::perl_preload_postinst());
    if (!perl_digest) {
      throw std::runtime_error("sha256 failed");
    }
    write_file(out / "policy-allow-perl-preload.toml",
               "# Generated by packguard_corpus_gen\n"
               "schema_version = 1\n\n"
               "[policy]\nprofile = \"balanced\"\n\n"
               "[sandbox]\nworker_user = \"_packguard\"\nallow_nobody_fallback = true\n\n"
               "[[allowlist]]\nrule_id = \"AST-PERSIST-001\"\nsha256 = \"" +
                   perl_digest->to_hex() +
                   "\"\npackage_name = \"packguard-fixture\"\n"
                   "reason = \"Reviewed: the Perl postinst preload entry is expected (test "
                   "fixture).\"\n");

    // Phase 4C: DIFF-ELF-001 (the NX regression of upgrade-execstack-v2.deb)
    // pinned to the SHA-256 of the new binary member.
    const auto diff_digest =
        packguard::sha256_buffer(packguard::corpus::elf_fixtures::exec_stack());
    if (!diff_digest) {
      throw std::runtime_error("sha256 failed");
    }
    write_file(out / "policy-allow-diff-elf.toml",
               "# Generated by packguard_corpus_gen\n"
               "schema_version = 1\n\n"
               "[policy]\nprofile = \"balanced\"\n\n"
               "[sandbox]\nworker_user = \"_packguard\"\nallow_nobody_fallback = true\n\n"
               "[[allowlist]]\nrule_id = \"DIFF-ELF-001\"\nsha256 = \"" +
                   diff_digest->to_hex() +
                   "\"\npackage_name = \"packguard-fixture\"\n"
                   "reason = \"Reviewed: the executable stack of version 2 is expected (test "
                   "fixture).\"\n");

    // Phase 5A: a standalone allowlist file pinning FS-PERM-001 to the
    // setuid binary of setuid.deb (the member, minimal_elf()).
    const auto setuid_digest = packguard::sha256_buffer(packguard::corpus::minimal_elf());
    if (!setuid_digest) {
      throw std::runtime_error("sha256 failed");
    }
    write_file(out / "allowlist-setuid.toml",
               "# Generated by packguard_corpus_gen\n"
               "schema_version = 1\n\n"
               "[[allowlist]]\nrule_id = \"FS-PERM-001\"\nsha256 = \"" +
                   setuid_digest->to_hex() +
                   "\"\npackage_name = \"packguard-fixture\"\n"
                   "reason = \"Reviewed: the setuid helper is expected (test fixture).\"\n");

    write_file(out / ".stamp", "ok\n");
  } catch (const std::exception& e) {
    std::cerr << "packguard_corpus_gen: " << e.what() << '\n';
    return 1;
  }
  return 0;
}
