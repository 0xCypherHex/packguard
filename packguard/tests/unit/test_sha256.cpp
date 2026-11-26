// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <sys/stat.h>

#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/core/sha256.hpp>

#include "test_support.hpp"

using packguard::ErrorCode;
using packguard::Sha256Digest;
using packguard::Sha256Hasher;

// Test vectors from FIPS 180-2 / NIST CAVP.
TEST_CASE("SHA-256 known-answer vectors", "[sha256]") {
  CHECK(packguard::sha256_buffer(std::string_view{}).value().to_hex() ==
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  CHECK(packguard::sha256_buffer("abc").value().to_hex() ==
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  CHECK(packguard::sha256_buffer("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
            .value()
            .to_hex() == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

TEST_CASE("Streaming SHA-256 equals one-shot hashing", "[sha256]") {
  // One million 'a' characters, fed in irregular chunks.
  auto hasher = Sha256Hasher::create();
  REQUIRE(hasher.has_value());
  const std::string chunk(997, 'a');
  std::size_t fed = 0;
  while (fed < 1'000'000) {
    const std::size_t n = std::min<std::size_t>(chunk.size(), 1'000'000 - fed);
    REQUIRE(hasher->update(std::string_view(chunk).substr(0, n)).has_value());
    fed += n;
  }
  const auto digest = hasher->finalize();
  REQUIRE(digest.has_value());
  CHECK(digest->to_hex() == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

TEST_CASE("Hasher refuses use after finalize", "[sha256]") {
  auto hasher = Sha256Hasher::create();
  REQUIRE(hasher.has_value());
  REQUIRE(hasher->finalize().has_value());
  const auto again = hasher->update("x");
  REQUIRE_FALSE(again.has_value());
  CHECK(again.error().code == ErrorCode::InternalInvariant);
  CHECK_FALSE(hasher->finalize().has_value());
}

TEST_CASE("Hasher refuses use after move", "[sha256]") {
  auto hasher = Sha256Hasher::create();
  REQUIRE(hasher.has_value());
  Sha256Hasher moved = std::move(*hasher);
  CHECK_FALSE(hasher->update("x").has_value());  // NOLINT(bugprone-use-after-move)
  CHECK(moved.update("x").has_value());
}

TEST_CASE("Sha256Digest hex round trip and validation", "[sha256]") {
  const std::string hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
  const auto d = Sha256Digest::from_hex(hex);
  REQUIRE(d.has_value());
  CHECK(d->to_hex() == hex);

  std::string upper = hex;
  for (char& c : upper) {
    if (c >= 'a' && c <= 'f') {
      c = static_cast<char>(c - 'a' + 'A');
    }
  }
  const auto du = Sha256Digest::from_hex(upper);
  REQUIRE(du.has_value());
  CHECK(*du == *d);
  CHECK(du->to_hex() == hex);  // always rendered lowercase

  CHECK_FALSE(Sha256Digest::from_hex("").has_value());
  CHECK_FALSE(Sha256Digest::from_hex(hex.substr(0, 63)).has_value());
  CHECK_FALSE(Sha256Digest::from_hex(hex + "0").has_value());
  CHECK_FALSE(Sha256Digest::from_hex("g" + hex.substr(1)).has_value());
  CHECK_FALSE(Sha256Digest::from_hex(" " + hex.substr(1)).has_value());
  CHECK_FALSE(Sha256Digest::from_hex("sha256:" + hex).has_value());
  CHECK(packguard::is_sha256_hex(hex));
  CHECK_FALSE(packguard::is_sha256_hex(hex.substr(1)));
}

TEST_CASE("sha256_file hashes regular files and rejects others", "[sha256][io]") {
  packguard::test::TempDir dir;
  const auto file = dir / "data.bin";
  packguard::test::write_file(file, "abc");
  const auto digest = packguard::sha256_file(file);
  REQUIRE(digest.has_value());
  CHECK(digest->to_hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

  SECTION("missing file") {
    const auto r = packguard::sha256_file(dir / "missing");
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::IoNotFound);
  }
  SECTION("directory") {
    const auto r = packguard::sha256_file(dir.path());
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::IoNotRegularFile);
  }
  SECTION("FIFO is refused without blocking") {
    const auto fifo = dir / "fifo";
    REQUIRE(::mkfifo(fifo.c_str(), 0600) == 0);
    const auto r = packguard::sha256_file(fifo);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::IoNotRegularFile);
  }
  SECTION("size limit") {
    const auto r = packguard::sha256_file(file, 2);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::IoTooLarge);
    CHECK(packguard::sha256_file(file, 3).has_value());
  }
  SECTION("large file across chunk boundaries") {
    const std::string big(200'000, 'a');
    const auto big_file = dir / "big.bin";
    packguard::test::write_file(big_file, big);
    CHECK(packguard::sha256_file(big_file).value() == packguard::sha256_buffer(big).value());
  }
}
