// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5A: how the hooks find package files — APT archive names (epochs as
// %3a), pacman file and database names, pacman -U operands, baseline trust
// checks, and the upgrade plans for APT records and pacman targets.

#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/orchestrator/package_cache.hpp>

#include "test_support.hpp"

using packguard::ErrorCode;
using packguard::test::TempDir;
using packguard::test::write_file;
using namespace packguard::orchestrator;
namespace fs = std::filesystem;

namespace {

HookTransaction apt_tx(const std::string& input) {
  auto r = parse_hook_transaction(input, HookFlavor::Apt);
  REQUIRE(r.has_value());
  return std::move(*r);
}

void make_dir(const fs::path& p, mode_t mode = 0755) {
  fs::create_directories(p);
  REQUIRE(::chmod(p.c_str(), mode) == 0);
}

}  // namespace

TEST_CASE("APT archive file names follow QuoteString", "[hook][cache][apt]") {
  CHECK(apt_quote("1:2.0-1", "_:") == "1%3a2.0-1");
  CHECK(apt_quote("a b%\x7f", "") == "a%20b%25%7f");
  CHECK(apt_archive_filename("bind9-host", "1:9.18.28-0ubuntu0.24.04.1", "amd64") ==
        "bind9-host_1%3a9.18.28-0ubuntu0.24.04.1_amd64.deb");
  CHECK(apt_archive_filename("libc6", "2.39-0ubuntu8.3", "amd64") ==
        "libc6_2.39-0ubuntu8.3_amd64.deb");
  CHECK(apt_archive_filename("python3", "3.12.3-0ubuntu2~24.04", "all") ==
        "python3_3.12.3-0ubuntu2~24.04_all.deb");

  const auto parsed = parse_apt_archive_filename("bind9-host_1%3a9.18.28-1_amd64.deb");
  REQUIRE(parsed.has_value());
  CHECK(*parsed == AptArchiveName{"bind9-host", "1:9.18.28-1", "amd64"});
  CHECK_FALSE(parse_apt_archive_filename("upgrade-clean-v2.deb").has_value());
  CHECK_FALSE(parse_apt_archive_filename("a_b.deb").has_value());
  CHECK_FALSE(parse_apt_archive_filename("a_1_amd64.tar").has_value());
  CHECK_FALSE(parse_apt_archive_filename("a_1%3_amd64.deb").has_value());
  CHECK_FALSE(parse_apt_archive_filename("A_1_amd64.deb").has_value());
}

TEST_CASE("pacman file and database names are parsed from the right", "[hook][cache][pacman]") {
  auto f = parse_pacman_filename("gnome-shell-1:46.1-1-x86_64.pkg.tar.zst");
  REQUIRE(f.has_value());
  CHECK(*f == PacmanFileName{"gnome-shell", "1:46.1-1", "x86_64"});
  f = parse_pacman_filename("lib32-glibc-2.40+r16-1.1-x86_64.pkg.tar.xz");
  REQUIRE(f.has_value());
  CHECK(f->package == "lib32-glibc");
  CHECK(f->version == "2.40+r16-1.1");
  CHECK(parse_pacman_filename("python-pip-24.0-1-any.pkg.tar")->architecture == "any");
  CHECK_FALSE(parse_pacman_filename("zstd-1.5.6-1-x86_64.pkg.tar.zst.sig").has_value());
  CHECK_FALSE(parse_pacman_filename("zstd-1.5.6-x86_64.pkg.tar.zst").has_value());
  CHECK_FALSE(parse_pacman_filename("zstd-1.5.6-r1-x86_64.pkg.tar.zst").has_value());
  CHECK_FALSE(parse_pacman_filename("-1-1-any.pkg.tar.zst").has_value());
  CHECK_FALSE(parse_pacman_filename("zstd.deb").has_value());

  const auto db = parse_pacman_db_entry("lib32-glibc-2.40+r16-1");
  REQUIRE(db.has_value());
  CHECK(db->first == "lib32-glibc");
  CHECK(db->second == "2.40+r16-1");
  CHECK_FALSE(parse_pacman_db_entry("ALPM_DB_VERSION").has_value());
  CHECK_FALSE(parse_pacman_db_entry("foo-1").has_value());
}

TEST_CASE("Installed pacman versions come from the local database", "[hook][cache][pacman]") {
  TempDir dir;
  make_dir(dir / "local" / "foo-1.0-1");
  make_dir(dir / "local" / "foo-bar-2:3.0-2");
  write_file(dir / "local" / "ALPM_DB_VERSION", "9\n");
  CHECK(pacman_installed_version(dir.path(), "foo").value() == std::optional<std::string>("1.0-1"));
  CHECK(pacman_installed_version(dir.path(), "foo-bar").value() ==
        std::optional<std::string>("2:3.0-2"));
  CHECK_FALSE(pacman_installed_version(dir.path(), "bar").value().has_value());
  // No database at all: nothing is installed.
  CHECK_FALSE(pacman_installed_version(dir / "missing", "foo").value().has_value());
  // A corrupt database listing a package twice: unknown, never guessed.
  make_dir(dir / "local" / "foo-1.1-1");
  CHECK_FALSE(pacman_installed_version(dir.path(), "foo").value().has_value());
}

TEST_CASE("Cached pacman packages are listed newest first", "[hook][cache][pacman]") {
  TempDir a;
  TempDir b;
  write_file(a / "foo-1.0-1-x86_64.pkg.tar.zst", "1");
  write_file(a / "foo-1.0-1-x86_64.pkg.tar.zst.sig", "sig");
  write_file(b / "foo-1:0.5-1-x86_64.pkg.tar.zst", "epoch");
  write_file(a / "foo-1.10-1-x86_64.pkg.tar.zst", "10");
  write_file(a / "foo-bar-9.0-1-x86_64.pkg.tar.zst", "other package");
  const auto cached = pacman_cached_packages({a.path(), b.path(), a / "missing"}, "foo");
  REQUIRE(cached.has_value());
  REQUIRE(cached->size() == 3);
  CHECK((*cached)[0].name.version == "1:0.5-1");  // the epoch wins
  CHECK((*cached)[1].name.version == "1.10-1");
  CHECK((*cached)[2].name.version == "1.0-1");
}

TEST_CASE("pacman -U operands are separated from options and their values",
          "[hook][cache][pacman]") {
  const std::vector<std::string> argv = {"pacman",
                                         "-U",
                                         "--noconfirm",
                                         "--root",
                                         "/mnt/x.pkg.tar.zst",
                                         "-b",
                                         "/db/y.pkg.tar.zst",
                                         "-r/mnt",
                                         "--cachedir=/c/z.pkg.tar.zst",
                                         "./foo-1-1-any.pkg.tar.zst",
                                         "https://example.invalid/bar-1-1-any.pkg.tar.zst",
                                         "notes.txt",
                                         "--",
                                         "-dash-1-1-any.pkg.tar.zst"};
  CHECK(pacman_file_operands(argv) ==
        std::vector<std::string>{"./foo-1-1-any.pkg.tar.zst", "-dash-1-1-any.pkg.tar.zst"});
  CHECK(pacman_file_operands({"pacman", "-Syu", "linux", "glibc"}).empty());
  CHECK(pacman_file_operands({"pacman", "-Ub", "/db", "a-1-1-any.pkg.tar"}) ==
        std::vector<std::string>{"a-1-1-any.pkg.tar"});
}

TEST_CASE("The parent is consulted only when it is pacman", "[hook][cache][pacman]") {
  // The test runner is not pacman: nothing is taken from its command line.
  CHECK(parent_pacman_package_files(::getppid()).empty());
  CHECK(parent_pacman_package_files(::getpid()).empty());
  CHECK(parent_pacman_package_files(1).empty());
}

TEST_CASE("Only root-owned, unwritable cached files serve as baselines", "[hook][cache][trust]") {
  TempDir dir;
  const fs::path cache = dir / "cache";
  make_dir(cache);
  const fs::path file = cache / "demo_1.0-1_amd64.deb";
  write_file(file, "deb", 0644);
  CHECK_FALSE(untrusted_baseline_reason(file).has_value());

  REQUIRE(::chmod(file.c_str(), 0664) == 0);
  CHECK(untrusted_baseline_reason(file).value().find("group- or world-writable") !=
        std::string::npos);
  REQUIRE(::chmod(file.c_str(), 0646) == 0);
  CHECK(untrusted_baseline_reason(file).has_value());
  REQUIRE(::chmod(file.c_str(), 0644) == 0);

  REQUIRE(::chmod(cache.c_str(), 0775) == 0);
  CHECK(untrusted_baseline_reason(file).value().find("its directory") != std::string::npos);
  REQUIRE(::chmod(cache.c_str(), 01777) == 0);  // sticky does not make a cache trustworthy
  CHECK(untrusted_baseline_reason(file).has_value());
  REQUIRE(::chmod(cache.c_str(), 0755) == 0);

  const fs::path link = cache / "link_1.0-1_amd64.deb";
  REQUIRE(::symlink(file.c_str(), link.c_str()) == 0);
  CHECK(untrusted_baseline_reason(link).value().find("symbolic link") != std::string::npos);
  CHECK(untrusted_baseline_reason(cache / "missing.deb").has_value());
  CHECK(untrusted_baseline_reason(cache).has_value());  // a directory
}

TEST_CASE("APT upgrade plans find the installed version's cached file", "[hook][cache][apt]") {
  TempDir dir;
  const fs::path cache = dir / "archives";
  make_dir(cache);
  const fs::path candidate = dir / "demo_2.0-1_amd64.deb";
  write_file(candidate, "new");
  AptPlanOptions opts;
  opts.cache_dirs = {cache};
  const std::string header = "VERSION 3\nAPT::Architecture=amd64\n\n";
  const auto plan_for = [&](const std::string& line) {
    const auto tx = apt_tx(header + line + "\n");
    REQUIRE(tx.targets.size() == 1);
    return plan_apt_target(tx.targets[0], tx, opts);
  };
  const std::string upgrade = "demo 1:1.0-1 amd64 none < 1:2.0-1 amd64 none " + candidate.string();

  SECTION("no cached copy: full scan") {
    const UpgradePlan p = plan_for(upgrade);
    CHECK_FALSE(p.baseline.has_value());
    CHECK(p.baseline_note.find("no cached copy of the installed version 1:1.0-1") !=
          std::string::npos);
    CHECK(p.expected_package == std::optional<std::string>("demo"));
    CHECK(p.label == "demo 1:2.0-1");
  }
  SECTION("the cached copy, with the epoch quoted") {
    const fs::path base = cache / "demo_1%3a1.0-1_amd64.deb";
    write_file(base, "old");
    const UpgradePlan p = plan_for(upgrade);
    REQUIRE(p.baseline.has_value());
    CHECK(p.baseline->path == base);
    CHECK(p.baseline->package == "demo");
    CHECK(p.baseline->version == "1:1.0-1");
    CHECK(p.baseline->architecture == std::optional<std::string>("amd64"));
    CHECK(p.baseline_note.empty());
  }
  SECTION("an untrusted cached copy is not used, and no other name is tried") {
    write_file(cache / "demo_1%3a1.0-1_amd64.deb", "old", 0666);
    const UpgradePlan p = plan_for(upgrade);
    CHECK_FALSE(p.baseline.has_value());
    CHECK(p.baseline_note.find("is not trusted") != std::string::npos);
  }
  SECTION("fresh installs, reinstalls and --no-baseline scan in full") {
    write_file(cache / "demo_1%3a1.0-1_amd64.deb", "old");
    CHECK(plan_for("demo - - none < 1:2.0-1 amd64 none " + candidate.string())
              .baseline_note.find("fresh install") != std::string::npos);
    CHECK(plan_for("demo 1:1.0-1 amd64 none = 1:1.0-1 amd64 none " + candidate.string())
              .baseline_note.find("reinstall") != std::string::npos);
    opts.use_baseline = false;
    const UpgradePlan p = plan_for(upgrade);
    CHECK_FALSE(p.baseline.has_value());
    CHECK(p.baseline_note.find("--no-baseline") != std::string::npos);
  }
  SECTION("the candidate itself is never its own baseline") {
    const fs::path in_cache = cache / "demo_1%3a1.0-1_amd64.deb";
    write_file(in_cache, "same");
    const UpgradePlan p =
        plan_for("demo 1:1.0-1 amd64 none < 1:2.0-1 amd64 none " + in_cache.string());
    CHECK_FALSE(p.baseline.has_value());
    CHECK(p.baseline_note.find("candidate itself") != std::string::npos);
  }
  SECTION("v2 tries the candidate's architecture, APT::Architecture, then all") {
    write_file(cache / "demo_1.0-1_all.deb", "old");
    const auto tx = apt_tx("VERSION 2\nAPT::Architecture=amd64\n\ndemo 1.0-1 < 2.0-1 " +
                           candidate.string() + "\n");
    const UpgradePlan p = plan_apt_target(tx.targets[0], tx, opts);
    REQUIRE(p.baseline.has_value());
    CHECK(p.baseline->architecture == std::optional<std::string>("all"));
  }
  SECTION("v1 and unstructured lines carry no installed version") {
    const auto v1 = apt_tx(candidate.string() + "\n");
    const UpgradePlan p = plan_apt_target(v1.targets[0], v1, opts);
    CHECK_FALSE(p.baseline.has_value());
    CHECK_FALSE(p.expected_package.has_value());
    CHECK(p.baseline_note.find("version 1") != std::string::npos);
  }
}

TEST_CASE("pacman names resolve to the files about to be installed", "[hook][cache][pacman]") {
  TempDir dir;
  const fs::path cache = dir / "pkg";
  make_dir(cache);
  make_dir(dir / "db" / "local");
  PacmanPlanOptions opts;
  opts.cache_dirs = {cache};
  opts.dbpath = dir / "db";
  HookTarget target{"foo", std::nullopt, std::nullopt};
  target.package_name = "foo";

  SECTION("an unresolvable name fails closed") {
    const auto r = plan_pacman_target(target, opts);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::CliUnsupportedArtifact);
    CHECK(r.error().message.find("cannot locate") != std::string::npos);
  }
  SECTION("an upgrade picks the newer cached file and the installed one as baseline") {
    make_dir(dir / "db" / "local" / "foo-1.0-1");
    write_file(cache / "foo-0.9-1-x86_64.pkg.tar.zst", "older");
    write_file(cache / "foo-1.0-1-x86_64.pkg.tar.zst", "installed");
    write_file(cache / "foo-1.1-1-x86_64.pkg.tar.zst", "new");
    const auto r = plan_pacman_target(target, opts);
    REQUIRE(r.has_value());
    REQUIRE(r->size() == 1);
    const UpgradePlan& p = (*r)[0];
    CHECK(p.candidate == cache / "foo-1.1-1-x86_64.pkg.tar.zst");
    REQUIRE(p.baseline.has_value());
    CHECK(p.baseline->path == cache / "foo-1.0-1-x86_64.pkg.tar.zst");
    CHECK(p.baseline->version == "1.0-1");
    CHECK(p.baseline->architecture == std::optional<std::string>("x86_64"));
    CHECK(p.expected_package == std::optional<std::string>("foo"));
    CHECK(p.label == "foo 1.1-1");
  }
  SECTION("a fresh install analyses every cached version") {
    write_file(cache / "foo-1.0-1-x86_64.pkg.tar.zst", "a");
    write_file(cache / "foo-1.1-1-x86_64.pkg.tar.zst", "b");
    const auto r = plan_pacman_target(target, opts);
    REQUIRE(r.has_value());
    CHECK(r->size() == 2);
    for (const UpgradePlan& p : *r) {
      CHECK_FALSE(p.baseline.has_value());
      CHECK(p.baseline_note.find("fresh install") != std::string::npos);
    }
  }
  SECTION("files named on the parent pacman -U command line take precedence") {
    make_dir(dir / "db" / "local" / "foo-1.0-1");
    write_file(cache / "foo-1.0-1-x86_64.pkg.tar.zst", "installed");
    write_file(cache / "foo-9.0-1-x86_64.pkg.tar.zst", "cached, not being installed");
    const fs::path local = dir / "build" / "foo-2.0-1-x86_64.pkg.tar.zst";
    make_dir(dir / "build");
    write_file(local, "local build");
    opts.parent_files = {local, dir / "build" / "other-1-1-any.pkg.tar.zst"};
    const auto r = plan_pacman_target(target, opts);
    REQUIRE(r.has_value());
    REQUIRE(r->size() == 1);
    CHECK((*r)[0].candidate == local);
    REQUIRE((*r)[0].baseline.has_value());
    CHECK((*r)[0].baseline->version == "1.0-1");
  }
  SECTION("too many cached candidates fail closed") {
    for (int i = 0; i < 9; ++i) {
      write_file(cache / ("foo-1." + std::to_string(i) + "-1-any.pkg.tar.zst"), "x");
    }
    const auto r = plan_pacman_target(target, opts);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().message.find("paccache") != std::string::npos);
  }
  SECTION("an explicit path is analysed whatever its name") {
    write_file(dir / "odd.pkg.tar.zst", "x");
    HookTarget path_target{(dir / "odd.pkg.tar.zst").string(), dir / "odd.pkg.tar.zst",
                           std::nullopt};
    const auto r = plan_pacman_target(path_target, opts);
    REQUIRE(r.has_value());
    REQUIRE(r->size() == 1);
    CHECK_FALSE((*r)[0].expected_package.has_value());
    CHECK((*r)[0].baseline_note.find("does not follow") != std::string::npos);
  }
}
