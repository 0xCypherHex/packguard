// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstring>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/sandbox/cancellation.hpp>
#include <packguard/sandbox/ipc.hpp>

#include "test_support.hpp"

using namespace packguard;
using namespace packguard::sandbox::ipc;

namespace {

std::vector<std::byte> bytes_of(std::string_view s) {
  const auto* p = reinterpret_cast<const std::byte*>(s.data());
  return {p, p + s.size()};
}

std::vector<std::byte> header(std::uint8_t version, std::uint8_t type, std::uint16_t reserved,
                              std::uint32_t length, std::uint32_t magic = kFrameMagic) {
  std::vector<std::byte> h;
  for (int i = 0; i < 4; ++i) {
    h.push_back(static_cast<std::byte>((magic >> (8 * i)) & 0xffU));
  }
  h.push_back(static_cast<std::byte>(version));
  h.push_back(static_cast<std::byte>(type));
  h.push_back(static_cast<std::byte>(reserved & 0xffU));
  h.push_back(static_cast<std::byte>(reserved >> 8));
  for (int i = 0; i < 4; ++i) {
    h.push_back(static_cast<std::byte>((length >> (8 * i)) & 0xffU));
  }
  return h;
}

Deadline soon() {
  return Clock::now() + std::chrono::seconds(5);
}

ingestion::PackageManifest sample_manifest(std::size_t entries, std::size_t path_len = 20) {
  ingestion::PackageManifest m;
  m.format = ingestion::PackageFormat::Arch;
  m.compression = ingestion::Compression::Zstd;
  m.artifact_name = "x-1-1-any.pkg.tar.zst";
  m.artifact_sha256 = test::digest_of("artifact");
  m.metadata.name = "x";
  m.metadata.version = "1-1";
  m.compressed_bytes = 123;
  m.uncompressed_bytes = 456;
  for (std::size_t i = 0; i < entries; ++i) {
    ingestion::ManifestEntry e;
    e.stream = ingestion::EntryStream::ArchPackage;
    e.type = i % 3 == 0 ? ingestion::EntryType::Symlink : ingestion::EntryType::Regular;
    e.path = "usr/" + std::string(path_len, 'p') + std::to_string(i);
    e.mode = 0644;
    if (e.type == ingestion::EntryType::Symlink) {
      e.link_target = "target" + std::to_string(i);
    } else {
      e.size = i;
      e.content = i == 0 ? ingestion::ContentKind::Empty : ingestion::ContentKind::Data;
      e.sha256 = test::digest_of(std::to_string(i));
      e.has_blob = true;
    }
    m.entries.push_back(std::move(e));
  }
  m.metadata_files = {1};
  return m;
}

}  // namespace

TEST_CASE("Frames round-trip through packetisation at every size class", "[ipc]") {
  for (const std::size_t size :
       {std::size_t{0}, std::size_t{1}, kMaxPacketSize - kFrameHeaderSize,
        kMaxPacketSize - kFrameHeaderSize + 1, kMaxPacketSize * 3 + 17, kMaxFramePayload}) {
    INFO(size);
    std::vector<std::byte> payload(size);
    for (std::size_t i = 0; i < size; ++i) {
      payload[i] = static_cast<std::byte>(i * 31U);
    }
    auto packets = packetize(FrameType::ManifestEntries, payload);
    REQUIRE(packets.has_value());
    FrameAssembler assembler;
    std::optional<Frame> frame;
    for (std::size_t i = 0; i < packets->size(); ++i) {
      CHECK((*packets)[i].size() <= kMaxPacketSize);
      auto r = assembler.feed((*packets)[i]);
      REQUIRE(r.has_value());
      if (i + 1 < packets->size()) {
        CHECK_FALSE(r->has_value());
      } else {
        frame = std::move(*r);
      }
    }
    REQUIRE(frame.has_value());
    CHECK(frame->type == FrameType::ManifestEntries);
    CHECK(frame->payload == payload);
    CHECK(assembler.idle());
  }
  std::vector<std::byte> too_big(kMaxFramePayload + 1);
  auto r = packetize(FrameType::WorkerResponse, too_big);
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::InternalProtocol);
}

TEST_CASE("The frame assembler rejects malformed packets", "[ipc][failclosed]") {
  const auto rejects = [](const std::vector<std::byte>& packet) {
    FrameAssembler a;
    auto r = a.feed(packet);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().code == ErrorCode::InternalProtocol);
  };
  rejects(bytes_of("short"));
  rejects(header(kProtocolVersion, 5, 0, 0, 0xdeadbeef));  // magic
  rejects(header(2, 5, 0, 0));                             // version
  rejects(header(kProtocolVersion, 0, 0, 0));              // type
  rejects(header(kProtocolVersion, 9, 0, 0));              // type
  rejects(header(kProtocolVersion, 5, 1, 0));              // reserved
  rejects(
      header(kProtocolVersion, 5, 0, static_cast<std::uint32_t>(kMaxFramePayload + 1)));  // length
  {
    auto p = header(kProtocolVersion, 5, 0, 2);
    p.push_back(std::byte{1});
    p.push_back(std::byte{2});
    p.push_back(std::byte{3});  // longer than declared
    rejects(p);
  }
  {
    FrameAssembler a;
    auto p = header(kProtocolVersion, 5, 0, 10);
    REQUIRE(a.feed(p).has_value());
    auto r = a.feed({});  // empty continuation
    CHECK_FALSE(r.has_value());
  }
  std::vector<std::byte> huge(kMaxPacketSize + 1);
  rejects(huge);
}

TEST_CASE("Frames travel over a SEQPACKET socketpair", "[ipc]") {
  auto pair = make_socket_pair();
  REQUIRE(pair.has_value());
  const std::vector<std::byte> payload(100'000, std::byte{0x5a});
  REQUIRE(send_frame(pair->child.get(), FrameType::WorkerResponse, bytes_of("first"), soon())
              .has_value());
  // A 100 kB frame exceeds the default socket buffer only in packets; send
  // and receive must interleave, so do it from a child process.
  const pid_t pid = ::fork();
  REQUIRE(pid >= 0);
  if (pid == 0) {
    const bool sent =
        static_cast<bool>(send_frame(pair->child.get(), FrameType::ManifestEntries, payload));
    ::_exit(sent ? 0 : 1);
  }
  auto first = recv_frame(pair->parent.get(), soon());
  REQUIRE(first.has_value());
  CHECK(first->payload == bytes_of("first"));
  auto second = recv_frame(pair->parent.get(), soon());
  REQUIRE(second.has_value());
  CHECK(second->type == FrameType::ManifestEntries);
  CHECK(second->payload == payload);
  int status = 0;
  REQUIRE(::waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status));
  CHECK(WEXITSTATUS(status) == 0);

  // End of stream before a frame.
  pair->child.reset();
  auto eof = recv_frame(pair->parent.get(), soon());
  REQUIRE_FALSE(eof.has_value());
  CHECK(eof.error().code == ErrorCode::InternalProtocol);
}

TEST_CASE("Receiving honours deadlines and cancellation", "[ipc]") {
  auto pair = make_socket_pair();
  REQUIRE(pair.has_value());
  const auto start = Clock::now();
  auto r = recv_frame(pair->parent.get(), Clock::now() + std::chrono::milliseconds(200));
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().code == ErrorCode::TimeoutExpired);
  CHECK(Clock::now() - start >= std::chrono::milliseconds(150));

  sandbox::request_cancellation();
  auto c = recv_frame(pair->parent.get(), soon());
  sandbox::reset_cancellation();
  REQUIRE_FALSE(c.has_value());
  CHECK(c.error().code == ErrorCode::SandboxInterrupted);
}

TEST_CASE("Oversized packets and passed descriptors are protocol errors", "[ipc][failclosed]") {
  auto pair = make_socket_pair();
  REQUIRE(pair.has_value());
  std::vector<std::byte> big(kMaxPacketSize + 100);
  int sndbuf = 1 << 20;
  REQUIRE(::setsockopt(pair->child.get(), SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) == 0);
  REQUIRE(::send(pair->child.get(), big.data(), big.size(), 0) == static_cast<ssize_t>(big.size()));
  auto r = recv_packet(pair->parent.get(), soon());
  REQUIRE_FALSE(r.has_value());
  CHECK(r.error().message.find("oversized packet") != std::string::npos);

  // SCM_RIGHTS: the kernel discards the descriptor and flags MSG_CTRUNC.
  UniqueFd devnull{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
  REQUIRE(devnull.valid());
  std::array<char, CMSG_SPACE(sizeof(int))> control{};
  char data = 'x';
  struct iovec iov {};
  iov.iov_base = &data;
  iov.iov_len = 1;
  struct msghdr msg {};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = control.data();
  msg.msg_controllen = control.size();
  struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN(sizeof(int));
  const int passed = devnull.get();
  std::memcpy(CMSG_DATA(cmsg), &passed, sizeof(int));
  REQUIRE(::sendmsg(pair->child.get(), &msg, 0) == 1);
  auto fd_msg = recv_packet(pair->parent.get(), soon());
  REQUIRE_FALSE(fd_msg.has_value());
  CHECK(fd_msg.error().message.find("ancillary data") != std::string::npos);
}

TEST_CASE("Worker requests round-trip and are bounds-checked", "[ipc][codec]") {
  WorkerRequest req;
  req.role = WorkerRole::StaticAnalysis;
  req.artifact_kind = ArtifactKind::Pkgbuild;
  req.artifact_is_directory = true;
  req.artifact_name = "build";
  req.build_root = "/home/u/build";
  req.artifact_sha256 = test::digest_of("x");
  req.limits.max_memory_mb = 512;
  auto encoded = encode(req);
  auto decoded = decode_worker_request(encoded);
  REQUIRE(decoded.has_value());
  CHECK(*decoded == req);

  // Trailing bytes, truncation, out-of-range limits and roles are rejected.
  auto trailing = encoded;
  trailing.push_back(std::byte{0});
  CHECK_FALSE(decode_worker_request(trailing).has_value());
  CHECK_FALSE(decode_worker_request(std::span(encoded).first(encoded.size() - 1)).has_value());
  auto bad_role = encoded;
  bad_role[0] = std::byte{9};
  CHECK_FALSE(decode_worker_request(bad_role).has_value());
  auto diff = encoded;
  diff[1] = static_cast<std::byte>(ArtifactKind::PackageDiff);
  CHECK_FALSE(decode_worker_request(diff).has_value());
  WorkerRequest bad_limits = req;
  bad_limits.limits.max_compression_ratio = 0;
  CHECK_FALSE(decode_worker_request(encode(bad_limits)).has_value());
}

TEST_CASE("Sandbox reports and responses round-trip", "[ipc][codec]") {
  SandboxReport report;
  report.privileges_dropped = true;
  report.uid = 65534;
  report.gid = 65534;
  report.namespaces_isolated = true;
  report.landlock_abi = 6;
  report.seccomp_enforced = true;
  report.degradations = {"a", "b"};
  auto decoded = decode_sandbox_report(encode(report));
  REQUIRE(decoded.has_value());
  CHECK(*decoded == report);

  WorkerResponse response;
  Finding f = test::make_finding("CONT-DEV-001", Severity::Critical);
  f.location.reset();
  response.findings = {f, test::make_finding("CONT-MAGIC-001", Severity::High)};
  auto r = decode_worker_response(encode(response));
  REQUIRE(r.has_value());
  REQUIRE(r->findings.size() == 2);
  CHECK(r->findings[0].rule_id == "CONT-DEV-001");
  CHECK_FALSE(r->findings[0].location.has_value());
  CHECK(r->findings[1].location == SourceLocation{12, 5});
  CHECK(r->findings[1].artifact_sha256 == f.artifact_sha256);
  CHECK(r->findings[1].score_weight == 1.0);

  WorkerResponse error;
  error.error = Error{ErrorCode::ContainerDecompressionBomb, "CONT-BOMB-001: boom"};
  auto e = decode_worker_response(encode(error));
  REQUIRE(e.has_value());
  REQUIRE(e->error.has_value());
  CHECK(e->error->code == ErrorCode::ContainerDecompressionBomb);

  // An error response that also carries findings is malformed.
  WorkerResponse both = error;
  both.findings = {f};
  CHECK_FALSE(decode_worker_response(encode(both)).has_value());

  // Enumerations out of range.
  auto enc = encode(response);
  // Byte layout: bool(0) | u32 count | str rule_id(u32 len + bytes) | category ...
  const std::size_t category_at = 1 + 4 + 4 + std::string("CONT-DEV-001").size();
  enc[category_at] = std::byte{77};
  CHECK_FALSE(decode_worker_response(enc).has_value());
  CHECK_FALSE(error_code_from_wire(255).has_value());
  CHECK(error_code_from_wire(0) == ErrorCode::CliUsage);
}

TEST_CASE("Manifests stream as a header plus bounded entry batches", "[ipc][codec]") {
  for (const auto& [count, path_len] :
       {std::pair{std::size_t{0}, std::size_t{10}}, std::pair{std::size_t{7}, std::size_t{10}},
        std::pair{std::size_t{3000}, std::size_t{3000}}}) {
    INFO(count);
    const auto manifest = sample_manifest(count, path_len);
    const auto frames = encode_manifest(manifest);
    REQUIRE(!frames.empty());
    CHECK(frames.front().type == FrameType::ManifestHeader);
    if (count * path_len > kManifestBatchBytes) {
      CHECK(frames.size() > 2);  // split into several batches
    }
    ManifestDecoder decoder;
    for (const Frame& f : frames) {
      CHECK(f.payload.size() <= kMaxFramePayload);
      REQUIRE(decoder.feed(f).has_value());
    }
    REQUIRE(decoder.complete());
    auto decoded = decoder.take();
    REQUIRE(decoded.has_value());
    CHECK(*decoded == manifest);
  }

  const auto frames = encode_manifest(sample_manifest(10));
  {
    ManifestDecoder d;  // entries before header
    CHECK_FALSE(d.feed(frames[1]).has_value());
  }
  {
    ManifestDecoder d;  // more entries than announced
    REQUIRE(d.feed(frames[0]).has_value());
    REQUIRE(d.feed(frames[1]).has_value());
    CHECK_FALSE(d.feed(frames[1]).has_value());
  }
  {
    ManifestDecoder d;  // incomplete
    REQUIRE(d.feed(frames[0]).has_value());
    CHECK_FALSE(d.complete());
    CHECK_FALSE(d.take().has_value());
  }
  {
    ManifestDecoder d;  // corrupted entry type
    REQUIRE(d.feed(frames[0]).has_value());
    Frame bad = frames[1];
    bad.payload[5] = std::byte{42};  // u32 count | stream | type
    CHECK_FALSE(d.feed(bad).has_value());
  }
}
