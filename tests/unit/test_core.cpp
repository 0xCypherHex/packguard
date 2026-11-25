// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/core/artifact.hpp>
#include <packguard/core/exit_codes.hpp>
#include <packguard/core/file_io.hpp>
#include <packguard/core/finding.hpp>
#include <packguard/rules/policy.hpp>

#include "test_support.hpp"

using packguard::Category;
using packguard::Confidence;
using packguard::ErrorCode;
using packguard::ExitCode;
using packguard::Severity;

TEST_CASE("Exit codes are the documented constants", "[exit]") {
  CHECK(packguard::to_int(ExitCode::Clean) == 0);
  CHECK(packguard::to_int(ExitCode::OperationalError) == 1);
  CHECK(packguard::to_int(ExitCode::SecurityAbort) == 2);
  CHECK(packguard::to_int(ExitCode::Medium) == 10);
  CHECK(packguard::to_int(ExitCode::High) == 20);
  CHECK(packguard::to_int(ExitCode::Critical) == 30);

  CHECK(packguard::exit_code_for(std::optional<Severity>{}) == ExitCode::Clean);
  CHECK(packguard::exit_code_for(Severity::Info) == ExitCode::Clean);
  CHECK(packguard::exit_code_for(Severity::Low) == ExitCode::Clean);
  CHECK(packguard::exit_code_for(Severity::Medium) == ExitCode::Medium);
  CHECK(packguard::exit_code_for(Severity::High) == ExitCode::High);
  CHECK(packguard::exit_code_for(Severity::Critical) == ExitCode::Critical);
  CHECK(packguard::exit_code_for(static_cast<Severity>(42)) == ExitCode::SecurityAbort);
}

TEST_CASE("Exit-code aggregation lets errors dominate findings", "[exit]") {
  using packguard::worst_exit_code;
  CHECK(worst_exit_code(ExitCode::Clean, ExitCode::Medium) == ExitCode::Medium);
  CHECK(worst_exit_code(ExitCode::High, ExitCode::Medium) == ExitCode::High);
  CHECK(worst_exit_code(ExitCode::Critical, ExitCode::OperationalError) ==
        ExitCode::OperationalError);
  CHECK(worst_exit_code(ExitCode::SecurityAbort, ExitCode::Critical) == ExitCode::SecurityAbort);
  CHECK(worst_exit_code(ExitCode::OperationalError, ExitCode::SecurityAbort) ==
        ExitCode::SecurityAbort);
  CHECK(worst_exit_code(ExitCode::Clean, ExitCode::Clean) == ExitCode::Clean);
}

TEST_CASE("Enum string round trips", "[finding]") {
  for (const Category c : {Category::Container, Category::Script, Category::Filesystem,
                           Category::Elf, Category::SupplyChain, Category::Diff}) {
    CHECK(packguard::parse_category(packguard::to_string(c)) == c);
  }
  for (const Severity s :
       {Severity::Info, Severity::Low, Severity::Medium, Severity::High, Severity::Critical}) {
    CHECK(packguard::parse_severity(packguard::to_string(s)) == s);
  }
  for (const Confidence c : {Confidence::Low, Confidence::Medium, Confidence::High}) {
    CHECK(packguard::parse_confidence(packguard::to_string(c)) == c);
  }
  CHECK_FALSE(packguard::parse_severity("CRITICAL").has_value());
  CHECK_FALSE(packguard::parse_category("").has_value());
  CHECK(Severity::Critical > Severity::High);
  CHECK(Severity::Low > Severity::Info);
}

TEST_CASE("Rule id grammar", "[finding]") {
  CHECK(packguard::is_valid_rule_id("PG-SCRIPT-001"));
  CHECK(packguard::is_valid_rule_id("A"));
  CHECK(packguard::is_valid_rule_id("PG_ELF.RPATH-2"));
  CHECK(packguard::is_valid_rule_id(std::string(64, 'A')));
  CHECK_FALSE(packguard::is_valid_rule_id(std::string(65, 'A')));
  CHECK_FALSE(packguard::is_valid_rule_id(""));
  CHECK_FALSE(packguard::is_valid_rule_id("1PG"));
  CHECK_FALSE(packguard::is_valid_rule_id("-PG"));
  CHECK_FALSE(packguard::is_valid_rule_id("pg-script-001"));
  CHECK_FALSE(packguard::is_valid_rule_id("PG*"));
  CHECK_FALSE(packguard::is_valid_rule_id("PG SCRIPT"));
}

TEST_CASE("A well-formed finding validates", "[finding]") {
  const auto f = packguard::test::make_finding("PG-SCRIPT-001", Severity::High);
  CHECK(packguard::validate_finding(f).has_value());
  auto no_location = f;
  no_location.location.reset();
  CHECK(packguard::validate_finding(no_location).has_value());
  auto unknown_column = f;
  unknown_column.location = packguard::SourceLocation{3, 0};
  CHECK(packguard::validate_finding(unknown_column).has_value());
}

TEST_CASE("Package and user name grammars", "[policy]") {
  using packguard::rules::is_valid_package_name;
  using packguard::rules::is_valid_user_name;
  CHECK(is_valid_package_name("libstdc++6"));
  CHECK(is_valid_package_name("lib32-glibc"));
  CHECK(is_valid_package_name("python3.12"));
  CHECK(is_valid_package_name("@scope"));
  CHECK_FALSE(is_valid_package_name(""));
  CHECK_FALSE(is_valid_package_name("Foo"));
  CHECK_FALSE(is_valid_package_name(".hidden"));
  CHECK_FALSE(is_valid_package_name("-x"));
  CHECK_FALSE(is_valid_package_name("a/b"));
  CHECK_FALSE(is_valid_package_name(std::string(257, 'a')));
  CHECK(is_valid_user_name("_packguard"));
  CHECK(is_valid_user_name("nobody"));
  CHECK_FALSE(is_valid_user_name("Root"));
  CHECK_FALSE(is_valid_user_name("1user"));
  CHECK_FALSE(is_valid_user_name(std::string(33, 'a')));
}

TEST_CASE("Atomic file writes", "[io]") {
  packguard::test::TempDir dir;
  const auto target = dir / "report.json";

  REQUIRE(packguard::write_file_atomic(target, "first\n").has_value());
  CHECK(packguard::test::read_file(target) == "first\n");
  REQUIRE(packguard::write_file_atomic(target, "second\n").has_value());
  CHECK(packguard::test::read_file(target) == "second\n");

  struct stat st {};
  REQUIRE(::stat(target.c_str(), &st) == 0);
  CHECK((st.st_mode & 0022) == 0);  // never group/world-writable

  // No temporary files are left behind.
  std::size_t entries = 0;
  for (const auto& e : std::filesystem::directory_iterator(dir.path())) {
    static_cast<void>(e);
    ++entries;
  }
  CHECK(entries == 1);

  SECTION("failure leaves no temporary file") {
    std::filesystem::create_directory(dir / "subdir");
    const auto r = packguard::write_file_atomic(dir / "subdir", "x");  // rename onto a dir
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::IoWriteFailed);
    std::size_t after = 0;
    for (const auto& e : std::filesystem::directory_iterator(dir.path())) {
      static_cast<void>(e);
      ++after;
    }
    CHECK(after == 2);  // report.json + subdir
  }
  SECTION("missing directory") {
    const auto r = packguard::write_file_atomic(dir / "nope" / "x.json", "x");
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::IoWriteFailed);
  }
}

TEST_CASE("Bounded reads", "[io]") {
  packguard::test::TempDir dir;
  const auto file = dir / "f";
  packguard::test::write_file(file, "0123456789");
  CHECK(packguard::read_regular_file(file, 10).value() == "0123456789");
  const auto too_big = packguard::read_regular_file(file, 9);
  REQUIRE_FALSE(too_big.has_value());
  CHECK(too_big.error().code == ErrorCode::IoTooLarge);

  const auto link = dir / "link";
  REQUIRE(::symlink("f", link.c_str()) == 0);
  CHECK(packguard::open_regular_file(link, packguard::SymlinkPolicy::Follow).has_value());
  const auto refused = packguard::open_regular_file(link, packguard::SymlinkPolicy::Refuse);
  REQUIRE_FALSE(refused.has_value());
  CHECK(refused.error().code == ErrorCode::IoNotRegularFile);
}

TEST_CASE("UniqueFd closes and releases", "[io]") {
  packguard::test::TempDir dir;
  packguard::test::write_file(dir / "f", "x");
  int raw = -1;
  {
    auto fd = packguard::open_regular_file(dir / "f");
    REQUIRE(fd.has_value());
    raw = fd->get();
    CHECK(raw >= 0);
  }
  // The descriptor was closed when the UniqueFd went out of scope.
  CHECK(::fcntl(raw, F_GETFD) == -1);

  auto fd = packguard::open_regular_file(dir / "f");
  REQUIRE(fd.has_value());
  packguard::UniqueFd moved = std::move(*fd);
  CHECK_FALSE(fd->valid());  // NOLINT(bugprone-use-after-move)
  CHECK(moved.valid());
  CHECK(moved.close() == 0);
  CHECK_FALSE(moved.valid());
}
