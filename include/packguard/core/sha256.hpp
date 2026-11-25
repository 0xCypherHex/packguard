// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Streaming SHA-256 backed by OpenSSL's EVP interface.
#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include <packguard/core/result.hpp>

// Forward declaration of OpenSSL's opaque digest context (EVP_MD_CTX) so that
// this header does not leak <openssl/evp.h> into every translation unit.
struct evp_md_ctx_st;

namespace packguard {

inline constexpr std::size_t kSha256DigestSize = 32;
inline constexpr std::size_t kSha256HexSize = 2 * kSha256DigestSize;

class Sha256Digest {
 public:
  using Bytes = std::array<std::uint8_t, kSha256DigestSize>;

  constexpr Sha256Digest() noexcept = default;
  constexpr explicit Sha256Digest(const Bytes& bytes) noexcept : bytes_(bytes) {}

  // Parses exactly 64 hexadecimal characters (either case). Anything else —
  // prefixes, whitespace, "sha256:" tags — is rejected.
  [[nodiscard]] static Result<Sha256Digest> from_hex(std::string_view hex);

  // Lowercase hexadecimal representation (64 characters).
  [[nodiscard]] std::string to_hex() const;

  [[nodiscard]] constexpr const Bytes& bytes() const noexcept { return bytes_; }

  friend constexpr bool operator==(const Sha256Digest&, const Sha256Digest&) noexcept = default;
  friend constexpr auto operator<=>(const Sha256Digest&, const Sha256Digest&) noexcept = default;

 private:
  Bytes bytes_{};
};

// Returns true iff `hex` is exactly 64 hexadecimal characters.
[[nodiscard]] bool is_sha256_hex(std::string_view hex) noexcept;

class Sha256Hasher {
 public:
  [[nodiscard]] static Result<Sha256Hasher> create();

  Sha256Hasher(Sha256Hasher&&) noexcept = default;
  Sha256Hasher& operator=(Sha256Hasher&&) noexcept = default;
  Sha256Hasher(const Sha256Hasher&) = delete;
  Sha256Hasher& operator=(const Sha256Hasher&) = delete;
  ~Sha256Hasher() = default;

  [[nodiscard]] Result<void> update(std::span<const std::byte> data);
  [[nodiscard]] Result<void> update(std::string_view data);

  // Produces the digest. The hasher cannot be updated or finalised again.
  [[nodiscard]] Result<Sha256Digest> finalize();

 private:
  struct ContextDeleter {
    void operator()(evp_md_ctx_st* ctx) const noexcept;
  };
  using ContextPtr = std::unique_ptr<evp_md_ctx_st, ContextDeleter>;

  explicit Sha256Hasher(ContextPtr ctx) noexcept : ctx_(std::move(ctx)) {}

  ContextPtr ctx_;
  bool finalized_{false};
};

[[nodiscard]] Result<Sha256Digest> sha256_buffer(std::span<const std::byte> data);
[[nodiscard]] Result<Sha256Digest> sha256_buffer(std::string_view data);

// Hashes from the current offset of `fd` until EOF. Fails with IoTooLarge if
// more than `max_bytes` would be consumed. The descriptor is not closed.
[[nodiscard]] Result<Sha256Digest> sha256_fd(
    int fd, std::uint64_t max_bytes = std::numeric_limits<std::uint64_t>::max());

// Opens `path` (following symlinks), requires a regular file, and hashes it.
[[nodiscard]] Result<Sha256Digest> sha256_file(
    const std::filesystem::path& path,
    std::uint64_t max_bytes = std::numeric_limits<std::uint64_t>::max());

}  // namespace packguard
