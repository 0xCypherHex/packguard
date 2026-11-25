// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/ingestion/manifest.hpp>

#include "test_support.hpp"

using namespace packguard;
using namespace packguard::ingestion;

namespace {

ManifestEntry regular(std::string path, std::string content = "x",
                      EntryStream stream = EntryStream::DebData) {
  ManifestEntry e;
  e.stream = stream;
  e.type = EntryType::Regular;
  e.path = std::move(path);
  e.mode = 0644;
  e.size = content.size();
  e.content = content.empty() ? ContentKind::Empty : ContentKind::Data;
  e.sha256 = test::digest_of(content);
  e.has_blob = true;
  return e;
}

PackageManifest valid_deb() {
  PackageManifest m;
  m.format = PackageFormat::Deb;
  m.compression = Compression::Xz;
  m.artifact_name = "demo_1.0_amd64.deb";
  m.deb_format_version = "2.0";
  m.members = {{"debian-binary", 4, ArMemberRole::DebianBinary, Compression::None},
               {"control.tar.xz", 100, ArMemberRole::ControlTar, Compression::Xz},
               {"data.tar.xz", 100, ArMemberRole::DataTar, Compression::Xz}};
  m.metadata.name = "demo";
  m.metadata.version = "1.0-1";
  m.metadata.architecture = "amd64";
  m.entries.push_back(regular("./control", "Package: demo\n", EntryStream::DebControl));
  m.entries.push_back(regular("./usr/bin/demo"));
  m.metadata_files = {0};
  return m;
}

}  // namespace

TEST_CASE("Member paths are normalised like an extractor would", "[manifest]") {
  CHECK(normalize_member_path("./usr/bin/x") == NormalizedPath{"usr/bin/x", false, false, false});
  CHECK(normalize_member_path("usr//bin/./x/") == NormalizedPath{"usr/bin/x", false, false, false});
  CHECK(normalize_member_path("./") == NormalizedPath{"", false, false, false});
  CHECK(normalize_member_path("/etc/passwd") == NormalizedPath{"etc/passwd", true, false, false});
  CHECK(normalize_member_path("a/../etc/x") == NormalizedPath{"etc/x", false, true, false});
  CHECK(normalize_member_path("../../etc/x") == NormalizedPath{"etc/x", false, true, true});
  CHECK(normalize_member_path("a/../../x") == NormalizedPath{"x", false, true, true});
  CHECK(normalize_member_path("...").path == "...");
}

TEST_CASE("Link targets resolve relative to the link's directory", "[manifest]") {
  CHECK(resolve_link_target("usr/bin/x", "y").path == "usr/bin/y");
  CHECK(resolve_link_target("usr/bin/x", "../lib/y").path == "usr/lib/y");
  const auto escape = resolve_link_target("usr/lib/evil", "../../../../etc");
  CHECK(escape.escapes);
  CHECK(escape.path == "etc");
  // usr/share/a/b lives three levels deep: three ".." reach the root, a fourth escapes.
  const auto stay = resolve_link_target("usr/share/a/b", "../../../var/lib/x");
  CHECK_FALSE(stay.escapes);
  CHECK(stay.path == "var/lib/x");
  CHECK(resolve_link_target("usr/share/a/b", "../../../../var/lib/x").escapes);
  const auto absolute = resolve_link_target("usr/bin/x", "/etc/alternatives/x");
  CHECK(absolute.absolute);
  CHECK(absolute.path == "etc/alternatives/x");
  CHECK(resolve_link_target("x", "y").path == "y");
}

TEST_CASE("Display paths keep traversal visible", "[manifest]") {
  ManifestEntry e = regular("./usr/bin/x");
  CHECK(display_path(e) == "data/usr/bin/x");
  e.path = "../../etc/x";
  CHECK(display_path(e) == "data/../../etc/x");
  e.path = "/etc/x";
  CHECK(display_path(e) == "data//etc/x");
  e.path = "./";
  CHECK(display_path(e) == "data/.");
  e.stream = EntryStream::DebControl;
  e.path = "./postinst";
  CHECK(display_path(e) == "control/postinst");
  e.stream = EntryStream::ArchPackage;
  e.path = ".INSTALL";
  CHECK(display_path(e) == ".INSTALL");
  CHECK(blob_name(7) == "00000007.blob");
}

TEST_CASE("validate_manifest accepts a well-formed manifest", "[manifest]") {
  CHECK(validate_manifest(valid_deb(), 1 << 20).has_value());
}

TEST_CASE("validate_manifest rejects every structural violation", "[manifest][failclosed]") {
  const auto rejects = [](PackageManifest m, std::uint64_t limit = 1 << 20) {
    auto r = validate_manifest(m, limit);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::InternalProtocol);
  };
  {
    auto m = valid_deb();
    m.entries[1].stream = EntryStream::ArchPackage;
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.entries[1].path = std::string("a\0b", 3);
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.entries[1].path = std::string(kMaxEntryPathBytes + 1, 'a');
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.entries[1].sha256.reset();
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.entries[1].mode = 010000;
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.entries[1].type = EntryType::Symlink;  // payload attributes on a link
    m.entries[1].link_target = "x";
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.entries[1].content = ContentKind::Elf;  // ELF not listed as candidate
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.elf_candidates = {1};  // listed but not ELF
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.script_entries = {5};  // out of range
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.metadata_files = {1, 0};  // unsorted
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.metadata.name = "Bad Name";
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.metadata.name.reset();
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.members.erase(m.members.begin() + 1);  // no control member
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.entries[1].size = 2 << 20;  // exceeds the extraction limit
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.artifact_name = "../x.deb";
    rejects(m);
  }
  {
    auto m = valid_deb();
    m.format = PackageFormat::Arch;  // deb streams and ar members in an Arch manifest
    rejects(m);
  }
}
