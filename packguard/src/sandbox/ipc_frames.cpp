// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <cstring>
#include <string>

#include <packguard/sandbox/cancellation.hpp>
#include <packguard/sandbox/ipc.hpp>

namespace packguard::sandbox::ipc {

namespace {

Unexpected<Error> protocol(std::string what) {
  return fail(ErrorCode::InternalProtocol, "IPC protocol violation: " + what);
}

void put_u32(std::vector<std::byte>& out, std::uint32_t v) {
  for (int i = 0; i < 4; ++i) {
    out.push_back(static_cast<std::byte>((v >> (8 * i)) & 0xffU));
  }
}

std::uint32_t get_u32(std::span<const std::byte> b, std::size_t at) noexcept {
  std::uint32_t v = 0;
  for (std::size_t i = 0; i < 4; ++i) {
    v |= static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[at + i])) << (8 * i);
  }
  return v;
}

bool valid_type(std::uint8_t t) noexcept {
  return t >= static_cast<std::uint8_t>(FrameType::WorkerRequest) &&
         t <= static_cast<std::uint8_t>(FrameType::RulePack);
}

// Waits until `fd` is ready for `events` or the deadline passes.
Result<void> wait_ready(int fd, short events, std::optional<Deadline> deadline) {
  for (;;) {
    if (cancellation_requested()) {
      return fail(ErrorCode::SandboxInterrupted, "scan cancelled by signal");
    }
    int timeout_ms = -1;
    if (deadline.has_value()) {
      const auto now = Clock::now();
      if (now >= *deadline) {
        return fail(ErrorCode::TimeoutExpired, "IPC deadline expired");
      }
      const auto left =
          std::chrono::duration_cast<std::chrono::milliseconds>(*deadline - now).count() + 1;
      timeout_ms = static_cast<int>(std::min<long long>(left, INT_MAX));
    }
    struct pollfd pfd {};
    pfd.fd = fd;
    pfd.events = events;
    const int rc = ::poll(&pfd, 1, timeout_ms);
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      return fail(Error::from_errno(ErrorCode::InternalProtocol, "poll on IPC socket", errno));
    }
    if (rc == 0) {
      continue;  // re-evaluates the deadline
    }
    // POLLHUP/POLLERR: let the subsequent I/O call report the precise state.
    return ok();
  }
}

}  // namespace

std::string_view to_string(FrameType type) noexcept {
  switch (type) {
    case FrameType::WorkerRequest:
      return "worker-request";
    case FrameType::ManifestHeader:
      return "manifest-header";
    case FrameType::ManifestEntries:
      return "manifest-entries";
    case FrameType::SandboxReport:
      return "sandbox-report";
    case FrameType::WorkerResponse:
      return "worker-response";
    case FrameType::WorkerFindings:
      return "worker-findings";
    case FrameType::RulePack:
      return "rule-pack";
  }
  return "invalid";
}

Result<SocketPair> make_socket_pair() {
  std::array<int, 2> fds{-1, -1};
  if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds.data()) != 0) {
    return fail(
        Error::from_errno(ErrorCode::SandboxSetupFailed, "socketpair(AF_UNIX, SEQPACKET)", errno));
  }
  return SocketPair{UniqueFd{fds[0]}, UniqueFd{fds[1]}};
}

Result<std::vector<std::vector<std::byte>>> packetize(FrameType type,
                                                      std::span<const std::byte> payload) {
  if (payload.size() > kMaxFramePayload) {
    return fail(ErrorCode::InternalProtocol, "IPC frame of " + std::to_string(payload.size()) +
                                                 " bytes exceeds the " +
                                                 std::to_string(kMaxFramePayload) + "-byte limit");
  }
  std::vector<std::vector<std::byte>> packets;
  std::vector<std::byte> first;
  first.reserve(std::min(kMaxPacketSize, kFrameHeaderSize + payload.size()));
  put_u32(first, kFrameMagic);
  first.push_back(static_cast<std::byte>(kProtocolVersion));
  first.push_back(static_cast<std::byte>(type));
  first.push_back(std::byte{0});
  first.push_back(std::byte{0});
  put_u32(first, static_cast<std::uint32_t>(payload.size()));
  const std::size_t head = std::min(payload.size(), kMaxPacketSize - kFrameHeaderSize);
  if (head > 0) {
    first.resize(kFrameHeaderSize + head);
    std::memcpy(first.data() + kFrameHeaderSize, payload.data(), head);
  }
  packets.push_back(std::move(first));
  for (std::size_t pos = head; pos < payload.size(); pos += kMaxPacketSize) {
    const std::size_t n = std::min(kMaxPacketSize, payload.size() - pos);
    packets.emplace_back(payload.begin() + static_cast<std::ptrdiff_t>(pos),
                         payload.begin() + static_cast<std::ptrdiff_t>(pos + n));
  }
  return packets;
}

Result<std::optional<Frame>> FrameAssembler::feed(std::span<const std::byte> packet) {
  if (packet.size() > kMaxPacketSize) {
    return protocol("packet larger than " + std::to_string(kMaxPacketSize) + " bytes");
  }
  std::span<const std::byte> body;
  if (!in_progress_) {
    if (packet.size() < kFrameHeaderSize) {
      return protocol("truncated frame header");
    }
    if (get_u32(packet, 0) != kFrameMagic) {
      return protocol("bad frame magic");
    }
    if (std::to_integer<std::uint8_t>(packet[4]) != kProtocolVersion) {
      return protocol("unsupported protocol version");
    }
    const auto type = std::to_integer<std::uint8_t>(packet[5]);
    if (!valid_type(type)) {
      return protocol("unknown frame type " + std::to_string(type));
    }
    if (packet[6] != std::byte{0} || packet[7] != std::byte{0}) {
      return protocol("reserved header bits set");
    }
    const std::uint32_t length = get_u32(packet, 8);
    if (length > kMaxFramePayload) {
      return protocol("frame length " + std::to_string(length) + " exceeds the limit");
    }
    type_ = static_cast<FrameType>(type);
    expected_ = length;
    payload_.clear();
    payload_.reserve(std::min<std::size_t>(length, kMaxPacketSize * 4));
    body = packet.subspan(kFrameHeaderSize);
    in_progress_ = true;
  } else {
    if (packet.empty()) {
      return protocol("empty continuation packet");
    }
    body = packet;
  }
  if (body.size() > expected_ - payload_.size()) {
    in_progress_ = false;
    return protocol("frame payload longer than its declared length");
  }
  payload_.insert(payload_.end(), body.begin(), body.end());
  if (payload_.size() == expected_) {
    in_progress_ = false;
    Frame frame;
    frame.type = type_;
    frame.payload = std::move(payload_);
    payload_ = {};
    return std::optional<Frame>{std::move(frame)};
  }
  return std::optional<Frame>{};
}

Result<void> send_packet(int fd, std::span<const std::byte> packet,
                         std::optional<Deadline> deadline) {
  for (;;) {
    if (deadline.has_value()) {
      if (auto r = wait_ready(fd, POLLOUT, deadline); !r) {
        return r;
      }
    }
    const int flags = MSG_NOSIGNAL | (deadline.has_value() ? MSG_DONTWAIT : 0);
    const ssize_t n = ::send(fd, packet.data(), packet.size(), flags);
    if (n >= 0) {
      if (static_cast<std::size_t>(n) != packet.size()) {
        return protocol("short write on a SEQPACKET socket");
      }
      return ok();
    }
    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
      if (errno == EINTR && cancellation_requested()) {
        return fail(ErrorCode::SandboxInterrupted, "scan cancelled by signal");
      }
      continue;
    }
    if (errno == EPIPE || errno == ECONNRESET) {
      return fail(ErrorCode::InternalProtocol, "IPC peer closed the connection");
    }
    return fail(Error::from_errno(ErrorCode::InternalProtocol, "send on IPC socket", errno));
  }
}

Result<std::optional<std::vector<std::byte>>> recv_packet(int fd,
                                                          std::optional<Deadline> deadline) {
  std::vector<std::byte> buf(kMaxPacketSize);
  for (;;) {
    if (deadline.has_value()) {
      if (auto r = wait_ready(fd, POLLIN, deadline); !r) {
        return fail(std::move(r).error());
      }
    }
    struct iovec iov {};
    iov.iov_base = buf.data();
    iov.iov_len = buf.size();
    struct msghdr msg {};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = nullptr;  // any SCM_RIGHTS descriptors are discarded by the kernel
    msg.msg_controllen = 0;
    const int flags = MSG_TRUNC | (deadline.has_value() ? MSG_DONTWAIT : 0);
    const ssize_t n = ::recvmsg(fd, &msg, flags);
    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
        if (errno == EINTR && cancellation_requested()) {
          return fail(ErrorCode::SandboxInterrupted, "scan cancelled by signal");
        }
        continue;
      }
      if (errno == ECONNRESET) {
        return std::optional<std::vector<std::byte>>{};
      }
      return fail(Error::from_errno(ErrorCode::InternalProtocol, "recvmsg on IPC socket", errno));
    }
    if ((msg.msg_flags & MSG_TRUNC) != 0 || static_cast<std::size_t>(n) > buf.size()) {
      return protocol("oversized packet");
    }
    if ((msg.msg_flags & MSG_CTRUNC) != 0) {
      return protocol("unexpected ancillary data (file descriptors)");
    }
    if (n == 0) {
      return std::optional<std::vector<std::byte>>{};
    }
    buf.resize(static_cast<std::size_t>(n));
    return std::optional<std::vector<std::byte>>{std::move(buf)};
  }
}

Result<void> send_frame(int fd, FrameType type, std::span<const std::byte> payload,
                        std::optional<Deadline> deadline) {
  auto packets = packetize(type, payload);
  if (!packets) {
    return fail(std::move(packets).error());
  }
  for (const auto& p : *packets) {
    if (auto r = send_packet(fd, p, deadline); !r) {
      return r;
    }
  }
  return ok();
}

Result<Frame> recv_frame(int fd, std::optional<Deadline> deadline) {
  FrameAssembler assembler;
  for (;;) {
    auto packet = recv_packet(fd, deadline);
    if (!packet) {
      return fail(std::move(packet).error());
    }
    if (!packet->has_value()) {
      return protocol(assembler.idle() ? "connection closed while waiting for a frame"
                                       : "connection closed in the middle of a frame");
    }
    auto frame = assembler.feed(**packet);
    if (!frame) {
      return fail(std::move(frame).error());
    }
    if (frame->has_value()) {
      return std::move(**frame);
    }
  }
}

}  // namespace packguard::sandbox::ipc
