// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <memory>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/core/exit_codes.hpp>
#include <packguard/core/result.hpp>

using packguard::BadResultAccess;
using packguard::Error;
using packguard::ErrorCategory;
using packguard::ErrorCode;
using packguard::fail;
using packguard::Result;

namespace {

Result<int> parse_positive(int v) {
  if (v <= 0) {
    return fail(ErrorCode::CliInvalidArgument, "not positive");
  }
  return v;
}

Result<void> check_even(int v) {
  if (v % 2 != 0) {
    return fail(ErrorCode::CliInvalidArgument, "odd");
  }
  return packguard::ok();
}

}  // namespace

TEST_CASE("Result holds a value", "[result]") {
  const Result<int> r = parse_positive(5);
  REQUIRE(r.has_value());
  REQUIRE(static_cast<bool>(r));
  CHECK(r.value() == 5);
  CHECK(*r == 5);
  CHECK(r.value_or(-1) == 5);
  CHECK_THROWS_AS(r.error(), BadResultAccess);
}

TEST_CASE("Result holds an error", "[result]") {
  const Result<int> r = parse_positive(-3);
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::CliInvalidArgument);
  CHECK(r.error().message == "not positive");
  CHECK(r.value_or(42) == 42);
  CHECK_THROWS_AS(r.value(), BadResultAccess);
  CHECK_THROWS_AS(*r, BadResultAccess);
}

TEST_CASE("BadResultAccess message carries the original error", "[result]") {
  const Result<int> r = parse_positive(0);
  try {
    static_cast<void>(r.value());
    FAIL("value() should have thrown");
  } catch (const BadResultAccess& e) {
    CHECK(std::string(e.what()).find("cli_invalid_argument: not positive") != std::string::npos);
  }
}

TEST_CASE("Result supports move-only payloads", "[result]") {
  Result<std::unique_ptr<int>> r = std::make_unique<int>(7);
  REQUIRE(r.has_value());
  std::unique_ptr<int> p = std::move(r).value();
  REQUIRE(p != nullptr);
  CHECK(*p == 7);
}

TEST_CASE("Result monadic operations", "[result]") {
  SECTION("and_then chains successes and short-circuits errors") {
    auto doubled = parse_positive(4).and_then([](int v) -> Result<int> { return v * 2; });
    REQUIRE(doubled.has_value());
    CHECK(*doubled == 8);

    bool called = false;
    auto failed = parse_positive(-1).and_then([&](int v) -> Result<int> {
      called = true;
      return v;
    });
    CHECK_FALSE(called);
    REQUIRE_FALSE(failed.has_value());
    CHECK(failed.error().message == "not positive");
  }
  SECTION("transform maps values, including to void") {
    auto s = parse_positive(3).transform([](int v) { return std::to_string(v); });
    REQUIRE(s.has_value());
    CHECK(*s == "3");

    int seen = 0;
    Result<void> v = parse_positive(9).transform([&](int x) { seen = x; });
    CHECK(v.has_value());
    CHECK(seen == 9);
  }
  SECTION("or_else recovers from errors") {
    auto recovered = parse_positive(-1).or_else([](const Error&) -> Result<int> { return 1; });
    REQUIRE(recovered.has_value());
    CHECK(*recovered == 1);
  }
  SECTION("transform_error changes the error type") {
    auto r = parse_positive(-1).transform_error([](const Error& e) { return e.message; });
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == "not positive");
  }
}

TEST_CASE("Result<void>", "[result]") {
  CHECK(check_even(2).has_value());
  CHECK_NOTHROW(check_even(2).value());
  const Result<void> odd = check_even(3);
  REQUIRE_FALSE(odd.has_value());
  CHECK(odd.error().message == "odd");
  CHECK_THROWS_AS(odd.value(), BadResultAccess);
  CHECK_THROWS_AS(packguard::ok().error(), BadResultAccess);

  auto chained = check_even(2).and_then([]() -> Result<int> { return 10; });
  REQUIRE(chained.has_value());
  CHECK(*chained == 10);
  auto short_circuit = check_even(1).and_then([]() -> Result<int> { return 10; });
  CHECK_FALSE(short_circuit.has_value());
}

TEST_CASE("Result with a custom error type", "[result]") {
  Result<int, std::string> r = packguard::Unexpected<std::string>("boom");
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error() == "boom");
  CHECK_THROWS_AS(r.value(), BadResultAccess);
}

TEST_CASE("Every error code maps to its category and exit code", "[result][exit]") {
  struct Row {
    ErrorCode code;
    ErrorCategory category;
    packguard::ExitCode exit;
  };
  using packguard::ExitCode;
  const Row rows[] = {
      {ErrorCode::CliUsage, ErrorCategory::Cli, ExitCode::OperationalError},
      {ErrorCode::CliInvalidArgument, ErrorCategory::Cli, ExitCode::OperationalError},
      {ErrorCode::CliUnsupportedArtifact, ErrorCategory::Cli, ExitCode::OperationalError},
      {ErrorCode::IoNotFound, ErrorCategory::Io, ExitCode::OperationalError},
      {ErrorCode::IoPermissionDenied, ErrorCategory::Io, ExitCode::OperationalError},
      {ErrorCode::IoOpenFailed, ErrorCategory::Io, ExitCode::OperationalError},
      {ErrorCode::IoReadFailed, ErrorCategory::Io, ExitCode::OperationalError},
      {ErrorCode::IoWriteFailed, ErrorCategory::Io, ExitCode::OperationalError},
      {ErrorCode::IoNotRegularFile, ErrorCategory::Io, ExitCode::OperationalError},
      {ErrorCode::IoTooLarge, ErrorCategory::Io, ExitCode::OperationalError},
      {ErrorCode::PolicyParseError, ErrorCategory::Policy, ExitCode::OperationalError},
      {ErrorCode::PolicyInvalidValue, ErrorCategory::Policy, ExitCode::OperationalError},
      {ErrorCode::PolicyUnknownKey, ErrorCategory::Policy, ExitCode::OperationalError},
      {ErrorCode::PolicyInsecurePermissions, ErrorCategory::Policy, ExitCode::OperationalError},
      {ErrorCode::SandboxUserNotFound, ErrorCategory::Sandbox, ExitCode::SecurityAbort},
      {ErrorCode::SandboxPrivDropFailed, ErrorCategory::Sandbox, ExitCode::SecurityAbort},
      {ErrorCode::SandboxVerificationFailed, ErrorCategory::Sandbox, ExitCode::SecurityAbort},
      {ErrorCode::ContainerMalformed, ErrorCategory::Container, ExitCode::SecurityAbort},
      {ErrorCode::ContainerUnsupported, ErrorCategory::Container, ExitCode::SecurityAbort},
      {ErrorCode::ContainerDecompressionBomb, ErrorCategory::Container, ExitCode::SecurityAbort},
      {ErrorCode::ContainerLimitExceeded, ErrorCategory::Container, ExitCode::SecurityAbort},
      {ErrorCode::TimeoutExpired, ErrorCategory::Timeout, ExitCode::SecurityAbort},
      {ErrorCode::InternalCrypto, ErrorCategory::Internal, ExitCode::SecurityAbort},
      {ErrorCode::InternalInvariant, ErrorCategory::Internal, ExitCode::SecurityAbort},
      {ErrorCode::InternalProtocol, ErrorCategory::Internal, ExitCode::SecurityAbort},
      {ErrorCode::InternalAnalyzerUnavailable, ErrorCategory::Internal, ExitCode::SecurityAbort},
  };
  for (const Row& row : rows) {
    INFO(packguard::to_string(row.code));
    const Error e{row.code, "x"};
    CHECK(e.category() == row.category);
    CHECK(packguard::exit_code_for(e) == row.exit);
    CHECK_FALSE(packguard::to_string(row.code).empty());
    CHECK(packguard::exit_code_for(e) != ExitCode::Clean);  // errors never exit 0
  }
}

TEST_CASE("Error::from_errno appends strerror text", "[result]") {
  const Error e = Error::from_errno(ErrorCode::IoOpenFailed, "open /x", ENOENT);
  CHECK(e.code == ErrorCode::IoOpenFailed);
  CHECK(e.message.starts_with("open /x: "));
  CHECK(e.message.size() > std::string("open /x: ").size());
  CHECK(e.describe() == "io_open_failed: " + e.message);
}
