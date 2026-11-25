// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// In-process tests of the ingestion layer (the code Worker A runs).

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <map>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/ingestion/ingest.hpp>

#include "corpus_builder.hpp"
#include "test_support.hpp"

using namespace packguard;
using namespace packguard::ingestion;
namespace corpus = packguard::corpus;

namespace {

std::span<const std::byte> bytes(const std::string& s) {
  return std::as_bytes(std::span<const char>(s.data(), s.size()));
}

std::string fixture(const std::string& name) {
  for (auto& f : corpus::standard_corpus()) {
    if (f.name == name) {
      return std::move(f.bytes);
    }
  }
  FAIL("no fixture " << name);
  return {};
}

Result<PackageManifest> ingest(const std::string& data, const std::string& name,
                               MemoryBlobSink& sink, rules::Limits limits = {},
                               std::optional<Sha256Digest> expected = std::nullopt) {
  MemoryByteSource source(bytes(data));
  IngestOptions options;
  options.kind = name.ends_with(".deb") ? ArtifactKind::DebPackage : ArtifactKind::ArchPackage;
  options.artifact_name = name;
  options.limits = limits;
  options.expected_sha256 = expected;
  return ingest_package(source, options, sink);
}

void expect_error(const Result<PackageManifest>& r, ErrorCode code, std::string_view needle = {}) {
  REQUIRE_FALSE(r.has_value());
  INFO(r.error().describe());
  CHECK(r.error().code == code);
  if (!needle.empty()) {
    CHECK(r.error().message.find(needle) != std::string::npos);
  }
}

const ManifestEntry* find_entry(const PackageManifest& m, std::string_view path) {
  for (const auto& e : m.entries) {
    if (e.path == path) {
      return &e;
    }
  }
  return nullptr;
}

std::string deb_with_members(std::vector<std::pair<std::string, std::string>> members) {
  return corpus::build_ar(members);
}

std::string control_tar(const std::string& control_text) {
  return corpus::build_tar({corpus::file("./control", control_text)}, corpus::Codec::Xz);
}

std::string data_tar() {
  return corpus::build_tar({corpus::dir("./"), corpus::file("./usr/x", "x")}, corpus::Codec::Xz);
}

}  // namespace

TEST_CASE("The corpus builder is reproducible", "[ingestion][corpus]") {
  const auto a = corpus::standard_corpus();
  const auto b = corpus::standard_corpus();
  REQUIRE(a.size() == b.size());
  for (std::size_t i = 0; i < a.size(); ++i) {
    INFO(a[i].name);
    CHECK(a[i].bytes == b[i].bytes);
  }
}

TEST_CASE("A clean .deb yields a complete manifest", "[ingestion][deb]") {
  const std::string deb = fixture("clean.deb");
  MemoryBlobSink sink;
  auto m = ingest(deb, "clean.deb", sink, {}, test::digest_of(deb));
  REQUIRE(m.has_value());
  CHECK(m->format == PackageFormat::Deb);
  CHECK(m->deb_format_version == "2.0");
  REQUIRE(m->members.size() == 3);
  CHECK(m->members[0].role == ArMemberRole::DebianBinary);
  CHECK(m->members[1].role == ArMemberRole::ControlTar);
  CHECK(m->members[2].role == ArMemberRole::DataTar);
  CHECK(m->compression == Compression::Xz);
  CHECK(m->metadata.name == "packguard-fixture");
  CHECK(m->metadata.version == "1.0-1");
  CHECK(m->metadata.architecture == "amd64");
  CHECK(m->artifact_sha256 == test::digest_of(deb));
  CHECK(m->compressed_bytes == deb.size());
  CHECK(m->script_entries.empty());
  REQUIRE(m->elf_candidates.size() == 1);
  CHECK(m->entries[m->elf_candidates[0]].path == "./usr/bin/hello");
  REQUIRE(m->metadata_files.size() == 2);
  CHECK(m->entries[m->metadata_files[0]].stream == EntryStream::DebControl);

  const ManifestEntry* readme = find_entry(*m, "./usr/share/doc/hello/README");
  REQUIRE(readme != nullptr);
  CHECK(readme->stream == EntryStream::DebData);
  CHECK(readme->sha256 == test::digest_of("Hello, world.\n"));
  CHECK(readme->content == ContentKind::Data);
  const auto index = static_cast<std::uint32_t>(readme - m->entries.data());
  CHECK(sink.blobs().at(index) == "Hello, world.\n");

  const ManifestEntry* link = find_entry(*m, "./usr/bin/hello-link");
  REQUIRE(link != nullptr);
  CHECK(link->type == EntryType::Symlink);
  CHECK(link->link_target == "hello");
  CHECK_FALSE(link->has_blob);
  CHECK(validate_manifest(*m, rules::Limits{}.max_extracted_bytes).has_value());
}

TEST_CASE("Every non-bomb corpus fixture ingests into a valid manifest", "[ingestion][corpus]") {
  for (const auto& f : corpus::standard_corpus()) {
    if (f.name.starts_with("bomb") || f.name == "elf-named.deb") {
      continue;
    }
    INFO(f.name);
    MemoryBlobSink sink;
    auto m = ingest(f.bytes, f.name, sink);
    REQUIRE(m.has_value());
    CHECK(m->metadata.name == "packguard-fixture");
    CHECK(validate_manifest(*m, rules::Limits{}.max_extracted_bytes).has_value());
  }
}

TEST_CASE("Install-time scripts are listed in the manifest", "[ingestion]") {
  MemoryBlobSink deb_sink;
  auto deb = ingest(fixture("postinst.deb"), "postinst.deb", deb_sink);
  REQUIRE(deb.has_value());
  REQUIRE(deb->script_entries.size() == 1);
  CHECK(display_path(deb->entries[deb->script_entries[0]]) == "control/postinst");

  MemoryBlobSink arch_sink;
  auto arch = ingest(fixture("install.pkg.tar.zst"), "install.pkg.tar.zst", arch_sink);
  REQUIRE(arch.has_value());
  REQUIRE(arch->script_entries.size() == 1);
  CHECK(arch->entries[arch->script_entries[0]].path == ".INSTALL");
  CHECK(arch->metadata_files.size() == 3);  // .PKGINFO, .BUILDINFO, .MTREE
}

TEST_CASE("Arch packages: decompressor chosen by magic bytes", "[ingestion][arch]") {
  for (const char* name : {"clean.pkg.tar.zst", "clean.pkg.tar.xz", "clean.pkg.tar.gz",
                           "clean.pkg.tar", "mislabeled.pkg.tar.zst"}) {
    INFO(name);
    MemoryBlobSink sink;
    auto m = ingest(fixture(name), name, sink);
    REQUIRE(m.has_value());
    CHECK(m->format == PackageFormat::Arch);
    CHECK(m->metadata.version == "1.0-1");
  }
  MemoryBlobSink sink;
  auto mislabeled = ingest(fixture("mislabeled.pkg.tar.zst"), "mislabeled.pkg.tar.zst", sink);
  REQUIRE(mislabeled.has_value());
  CHECK(mislabeled->compression == Compression::Xz);
}

TEST_CASE("Decompression bombs abort in real time with CONT-BOMB-001", "[ingestion][bomb]") {
  for (const char* name : {"bomb.deb", "bomb.pkg.tar.zst"}) {
    INFO(name);
    MemoryBlobSink sink;
    auto r = ingest(fixture(name), name, sink);
    expect_error(r, ErrorCode::ContainerDecompressionBomb, "CONT-BOMB-001");
    CHECK(r.error().message.find("max_compression_ratio") != std::string::npos);
    // Aborted long before the 16 MiB payload was materialised.
    std::size_t stored = 0;
    for (const auto& [index, blob] : sink.blobs()) {
      stored += blob.size();
    }
    CHECK(stored < 4U * 1024U * 1024U);
  }

  // The same archives are fine under a generous ratio...
  rules::Limits generous;
  generous.max_compression_ratio = 10'000;
  for (const char* name : {"bomb.deb", "bomb.pkg.tar.zst"}) {
    MemoryBlobSink sink;
    CHECK(ingest(fixture(name), name, sink, generous).has_value());
  }
  // ...but not under a smaller absolute budget.
  rules::Limits small = generous;
  small.max_extracted_bytes = rules::kMiB;
  MemoryBlobSink sink;
  auto r = ingest(fixture("bomb.pkg.tar.zst"), "bomb.pkg.tar.zst", sink, small);
  expect_error(r, ErrorCode::ContainerDecompressionBomb, "max_extracted_bytes");
}

TEST_CASE("A digest mismatch (artifact swapped after hashing) fails closed", "[ingestion]") {
  MemoryBlobSink sink;
  auto r = ingest(fixture("clean.deb"), "clean.deb", sink, {}, test::digest_of("something else"));
  expect_error(r, ErrorCode::ContainerMalformed, "changed between hashing and analysis");
}

TEST_CASE("Structurally invalid Debian packages fail closed", "[ingestion][deb][failclosed]") {
  const std::string control = control_tar(corpus::control_file("demo"));
  const std::string data = data_tar();
  struct Case {
    const char* what;
    std::string bytes;
    std::string_view needle;
  };
  const std::vector<Case> cases = {
      {"debian-binary not first",
       deb_with_members(
           {{"control.tar.xz", control}, {"debian-binary", "2.0\n"}, {"data.tar.xz", data}}),
       "debian-binary"},
      {"unsupported format version",
       deb_with_members(
           {{"debian-binary", "3.0\n"}, {"control.tar.xz", control}, {"data.tar.xz", data}}),
       "format version"},
      {"data before control",
       deb_with_members(
           {{"debian-binary", "2.0\n"}, {"data.tar.xz", data}, {"control.tar.xz", control}}),
       "data member before"},
      {"duplicate data",
       deb_with_members({{"debian-binary", "2.0\n"},
                         {"control.tar.xz", control},
                         {"data.tar.xz", data},
                         {"data.tar.xz", data}}),
       "duplicate data"},
      {"unknown member",
       deb_with_members({{"debian-binary", "2.0\n"},
                         {"control.tar.xz", control},
                         {"evil", "x"},
                         {"data.tar.xz", data}}),
       "unexpected ar member"},
      {"missing data", deb_with_members({{"debian-binary", "2.0\n"}, {"control.tar.xz", control}}),
       "missing data"},
      {"content does not match member suffix",
       deb_with_members(
           {{"debian-binary", "2.0\n"},
            {"control.tar.xz", control},
            {"data.tar.xz", corpus::build_tar({corpus::file("./x", "x")}, corpus::Codec::Gzip)}}),
       ""},
      {"bzip2 control member",
       deb_with_members(
           {{"debian-binary", "2.0\n"}, {"control.tar.bz2", control}, {"data.tar.xz", data}}),
       "unsupported control member compression"},
      {"no control file",
       deb_with_members({{"debian-binary", "2.0\n"},
                         {"control.tar.xz",
                          corpus::build_tar({corpus::file("./md5sums", "")}, corpus::Codec::Xz)},
                         {"data.tar.xz", data}}),
       "no regular 'control' file"},
      {"invalid package name",
       deb_with_members({{"debian-binary", "2.0\n"},
                         {"control.tar.xz", control_tar(corpus::control_file("Bad_Name"))},
                         {"data.tar.xz", data}}),
       "Package field"},
  };
  for (const Case& c : cases) {
    INFO(c.what);
    MemoryBlobSink sink;
    expect_error(ingest(c.bytes, "demo.deb", sink), ErrorCode::ContainerMalformed, c.needle);
  }

  // Underscore members are ignored by dpkg and accepted.
  MemoryBlobSink sink;
  auto signed_deb = ingest(deb_with_members({{"debian-binary", "2.0\n"},
                                             {"control.tar.xz", control},
                                             {"data.tar.xz", data},
                                             {"_gpgorigin", "sig"}}),
                           "demo.deb", sink);
  REQUIRE(signed_deb.has_value());
  CHECK(signed_deb->members.back().role == ArMemberRole::Ignored);

  // Truncated archives.
  const std::string whole = fixture("clean.deb");
  for (const std::size_t cut : {std::size_t{70}, whole.size() / 2, whole.size() - 3}) {
    INFO("truncated at " << cut);
    MemoryBlobSink s;
    auto r = ingest(whole.substr(0, cut), "clean.deb", s);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().category() == ErrorCategory::Container);
  }
  MemoryBlobSink s;
  expect_error(ingest(corpus::minimal_elf(), "elf.deb", s), ErrorCode::ContainerMalformed,
               "CONT-MAGIC-001");
}

TEST_CASE("Invalid Arch packages fail closed", "[ingestion][arch][failclosed]") {
  MemoryBlobSink s1;
  expect_error(ingest(corpus::build_arch({corpus::file("usr/x", "x")}, corpus::Codec::Zstd),
                      "x.pkg.tar.zst", s1),
               ErrorCode::ContainerMalformed, ".PKGINFO");
  MemoryBlobSink s2;
  expect_error(ingest(corpus::build_arch(
                          {corpus::file(".PKGINFO", "pkgname = a\npkgname = b\npkgver = 1\n")},
                          corpus::Codec::Zstd),
                      "x.pkg.tar.zst", s2),
               ErrorCode::ContainerMalformed, "duplicate");
  MemoryBlobSink s3;
  const std::string long_name(4100, 'a');
  expect_error(ingest(corpus::build_arch({corpus::file(".PKGINFO", corpus::pkginfo("a")),
                                          corpus::file(long_name, "x")},
                                         corpus::Codec::Zstd),
                      "x.pkg.tar.zst", s3),
               ErrorCode::ContainerMalformed, "longer than");
  MemoryBlobSink s4;
  expect_error(ingest(corpus::build_ar({{"debian-binary", "2.0\n"}}), "x.pkg.tar.zst", s4),
               ErrorCode::ContainerMalformed, "CONT-MAGIC-001");
}

TEST_CASE("Debian control parser", "[ingestion][metadata]") {
  auto ok = parse_deb_control(
      "Package: hello\nVersion: 2.10-3\nArchitecture: amd64\nDescription: x\n long\n .\n more\n\n"
      "Package: ignored-second-paragraph\n");
  REQUIRE(ok.has_value());
  CHECK(ok->name == "hello");
  CHECK(ok->version == "2.10-3");
  CHECK(ok->architecture == "amd64");
  CHECK(parse_deb_control("package: lower\nversion: 1\narchitecture: all\n").has_value());

  for (const char* bad :
       {"Version: 1\nArchitecture: all\n", "Package: a b\nVersion: 1\nArchitecture: all\n",
        "Package: x\nPackage: y\nVersion: 1\nArchitecture: all\n", " leading continuation\n",
        "Package hello\n", "Package: hello\n continued\nVersion: 1\nArchitecture: all\n",
        "Package: hello\nVersion: 1 2\nArchitecture: all\n", "Package: hello\nVersion: 1\n"}) {
    INFO(bad);
    auto r = parse_deb_control(bad);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::ContainerMalformed);
  }
  CHECK_FALSE(parse_deb_control(std::string("Package: a\0b\n", 13)).has_value());
}

TEST_CASE(".PKGINFO parser", "[ingestion][metadata]") {
  auto ok = parse_pkginfo(corpus::pkginfo("libfoo@2", "1:2.0-1", "any"));
  REQUIRE(ok.has_value());
  CHECK(ok->name == "libfoo@2");
  CHECK(ok->version == "1:2.0-1");
  CHECK(ok->architecture == "any");
  for (const char* bad :
       {"pkgver = 1\n", "pkgname=x\npkgver = 1\n", "pkgname = Bad\npkgver = 1\n",
        "pkgname = a\npkgver = 1\npkgver = 2\n", "PKGNAME = a\n", "pkgname = a\n"}) {
    INFO(bad);
    CHECK_FALSE(parse_pkginfo(bad).has_value());
  }
}

TEST_CASE("PKGBUILD metadata extraction never evaluates shell", "[ingestion][metadata]") {
  CHECK(parse_pkgbuild_metadata("pkgname=demo\npkgver=1.2\n").name == "demo");
  CHECK(parse_pkgbuild_metadata("pkgname='demo'  # comment\n").name == "demo");
  CHECK(parse_pkgbuild_metadata("pkgname=\"demo\"\npkgver=1.2\n").version == "1.2");
  CHECK_FALSE(parse_pkgbuild_metadata("pkgname=$(curl evil)\n").name.has_value());
  CHECK_FALSE(parse_pkgbuild_metadata("pkgname=(a b)\n").name.has_value());
  CHECK_FALSE(parse_pkgbuild_metadata("pkgname=a\npkgname=b\n").name.has_value());
  CHECK_FALSE(parse_pkgbuild_metadata("pkgname=${x}\n").name.has_value());
  CHECK_FALSE(parse_pkgbuild_metadata("  pkgname=indented\n").name.has_value());
}

TEST_CASE("PKGBUILD directories are walked without following links", "[ingestion][pkgbuild]") {
  test::TempDir dir;
  const auto root = dir / "build";
  std::filesystem::create_directories(root / "patches");
  test::write_file(root / "PKGBUILD", "pkgname=demo\npkgver=1\n");
  test::write_file(root / "patches" / "fix.patch", "--- a\n+++ b\n");
  test::write_file(root / "demo.install", "post_install() { :; }\n");
  std::filesystem::create_symlink("/etc/shadow", root / "secret");
  REQUIRE(::mkfifo((root / "pipe").c_str(), 0600) == 0);  // must never be opened (would block)

  UniqueFd fd{::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
  REQUIRE(fd.valid());
  const std::string pkgbuild = test::read_file(root / "PKGBUILD");
  IngestOptions options;
  options.kind = ArtifactKind::Pkgbuild;
  options.artifact_name = "build";
  options.expected_sha256 = test::digest_of(pkgbuild);
  MemoryBlobSink sink;
  auto m = ingest_pkgbuild(fd.get(), true, options, sink);
  REQUIRE(m.has_value());
  CHECK(m->format == PackageFormat::Pkgbuild);
  CHECK(m->metadata.name == "demo");
  CHECK(m->artifact_sha256 == test::digest_of(pkgbuild));

  const ManifestEntry* secret = find_entry(*m, "secret");
  REQUIRE(secret != nullptr);
  CHECK(secret->type == EntryType::Symlink);
  CHECK(secret->link_target == "/etc/shadow");
  const ManifestEntry* pipe = find_entry(*m, "pipe");
  REQUIRE(pipe != nullptr);
  CHECK(pipe->type == EntryType::Fifo);
  const ManifestEntry* patch = find_entry(*m, "patches/fix.patch");
  REQUIRE(patch != nullptr);
  CHECK(patch->sha256 == test::digest_of("--- a\n+++ b\n"));
  // PKGBUILD and demo.install are install-time scripts.
  CHECK(m->script_entries.size() == 2);

  // Expected digest mismatch.
  options.expected_sha256 = test::digest_of("other");
  MemoryBlobSink sink2;
  UniqueFd fd2{::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
  auto mismatch = ingest_pkgbuild(fd2.get(), true, options, sink2);
  REQUIRE_FALSE(mismatch.has_value());
  CHECK(mismatch.error().code == ErrorCode::ContainerMalformed);

  // A lone PKGBUILD file.
  UniqueFd file_fd{::open((root / "PKGBUILD").c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
  options.expected_sha256 = test::digest_of(pkgbuild);
  options.artifact_name = "PKGBUILD";
  MemoryBlobSink sink3;
  auto lone = ingest_pkgbuild(file_fd.get(), false, options, sink3);
  REQUIRE(lone.has_value());
  REQUIRE(lone->entries.size() == 1);
  CHECK(lone->script_entries == std::vector<std::uint32_t>{0});
}

TEST_CASE("PKGBUILD directories exceeding the budget fail closed", "[ingestion][pkgbuild]") {
  test::TempDir dir;
  test::write_file(dir / "PKGBUILD", "pkgname=demo\n");
  test::write_file(dir / "big.bin", std::string(std::size_t{2} * 1024 * 1024, 'x'));
  UniqueFd fd{::open(dir.path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
  IngestOptions options;
  options.kind = ArtifactKind::Pkgbuild;
  options.artifact_name = "build";
  options.limits.max_extracted_bytes = rules::kMiB;
  MemoryBlobSink sink;
  auto r = ingest_pkgbuild(fd.get(), true, options, sink);
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::ContainerLimitExceeded);
}
