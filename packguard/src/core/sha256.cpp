// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <unistd.h>

#include <array>
#include <cerrno>
#include <string>

#include <openssl/evp.h>

#include <packguard/core/file_io.hpp>
#include <packguard/core/sha256.hpp>

namespace packguard {

namespace {

constexpr std::size_t kHashChunk = std::size_t{64} * 1024U;
constexpr std::string_view kHexDigits = "0123456789abcdef";

int hex_value(char c) noexcept {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

}  // namespace

bool is_sha256_hex(std::string_view hex) noexcept {
  if (hex.size() != kSha256HexSize) {
    return false;
  }
  for (const char c : hex) {
    if (hex_value(c) < 0) {
      return false;
    }
  }
  return true;
}

Result<Sha256Digest> Sha256Digest::from_hex(std::string_view hex) {
  if (!is_sha256_hex(hex)) {
    return fail(ErrorCode::PolicyInvalidValue,
                "expected exactly 64 hexadecimal characters for a SHA-256 digest");
  }
  Bytes bytes{};
  for (std::size_t i = 0; i < kSha256DigestSize; ++i) {
    const int hi = hex_value(hex[2 * i]);
    const int lo = hex_value(hex[2 * i + 1]);
    bytes[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return Sha256Digest{bytes};
}

std::string Sha256Digest::to_hex() const {
  std::string out;
  out.reserve(kSha256HexSize);
  for (const std::uint8_t b : bytes_) {
    out.push_back(kHexDigits[b >> 4U]);
    out.push_back(kHexDigits[b & 0x0FU]);
  }
  return out;
}

void Sha256Hasher::ContextDeleter::operator()(evp_md_ctx_st* ctx) const noexcept {
  EVP_MD_CTX_free(ctx);
}

Result<Sha256Hasher> Sha256Hasher::create() {
  ContextPtr ctx{EVP_MD_CTX_new()};
  if (!ctx) {
    return fail(ErrorCode::InternalCrypto, "EVP_MD_CTX_new failed");
  }
  if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
    return fail(ErrorCode::InternalCrypto, "EVP_DigestInit_ex(SHA-256) failed");
  }
  return Sha256Hasher{std::move(ctx)};
}

Result<void> Sha256Hasher::update(std::span<const std::byte> data) {
  if (!ctx_ || finalized_) {
    return fail(ErrorCode::InternalInvariant, "SHA-256 hasher used after finalize or move");
  }
  if (data.empty()) {
    return ok();
  }
  if (EVP_DigestUpdate(ctx_.get(), data.data(), data.size()) != 1) {
    return fail(ErrorCode::InternalCrypto, "EVP_DigestUpdate failed");
  }
  return ok();
}

Result<void> Sha256Hasher::update(std::string_view data) {
  return update(std::as_bytes(std::span<const char>(data.data(), data.size())));
}

Result<Sha256Digest> Sha256Hasher::finalize() {
  if (!ctx_ || finalized_) {
    return fail(ErrorCode::InternalInvariant, "SHA-256 hasher finalized twice or after move");
  }
  finalized_ = true;
  std::array<unsigned char, EVP_MAX_MD_SIZE> md{};
  unsigned int len = 0;
  if (EVP_DigestFinal_ex(ctx_.get(), md.data(), &len) != 1) {
    return fail(ErrorCode::InternalCrypto, "EVP_DigestFinal_ex failed");
  }
  if (len != kSha256DigestSize) {
    return fail(ErrorCode::InternalCrypto, "unexpected SHA-256 digest length");
  }
  Sha256Digest::Bytes bytes{};
  for (std::size_t i = 0; i < kSha256DigestSize; ++i) {
    bytes[i] = md[i];
  }
  return Sha256Digest{bytes};
}

Result<Sha256Digest> sha256_buffer(std::span<const std::byte> data) {
  auto hasher = Sha256Hasher::create();
  if (!hasher) {
    return fail(std::move(hasher).error());
  }
  if (auto r = hasher->update(data); !r) {
    return fail(std::move(r).error());
  }
  return hasher->finalize();
}

Result<Sha256Digest> sha256_buffer(std::string_view data) {
  return sha256_buffer(std::as_bytes(std::span<const char>(data.data(), data.size())));
}

Result<Sha256Digest> sha256_fd(int fd, std::uint64_t max_bytes) {
  auto hasher = Sha256Hasher::create();
  if (!hasher) {
    return fail(std::move(hasher).error());
  }
  std::array<std::byte, kHashChunk> buf{};
  std::uint64_t total = 0;
  for (;;) {
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return fail(Error::from_errno(ErrorCode::IoReadFailed, "read while hashing", errno));
    }
    if (n == 0) {
      break;
    }
    const auto got = static_cast<std::uint64_t>(n);
    if (got > max_bytes - total) {
      return fail(ErrorCode::IoTooLarge,
                  "input exceeds the hashing limit of " + std::to_string(max_bytes) + " bytes");
    }
    total += got;
    if (auto r =
            hasher->update(std::span<const std::byte>(buf.data(), static_cast<std::size_t>(n)));
        !r) {
      return fail(std::move(r).error());
    }
  }
  return hasher->finalize();
}

Result<Sha256Digest> sha256_file(const std::filesystem::path& path, std::uint64_t max_bytes) {
  auto fd = open_regular_file(path);
  if (!fd) {
    return fail(std::move(fd).error());
  }
  auto digest = sha256_fd(fd->get(), max_bytes);
  if (!digest) {
    Error e = std::move(digest).error();
    e.message = path.string() + ": " + e.message;
    return fail(std::move(e));
  }
  return digest;
}

}  // namespace packguard
