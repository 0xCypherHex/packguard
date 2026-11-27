// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <array>
#include <cstdio>
#include <limits>

#include <packguard/ingestion/file_capability.hpp>

namespace packguard::ingestion {

namespace {

constexpr std::array<std::string_view, kCapLastCap + 1> kCapabilityNames = {
    "cap_chown",
    "cap_dac_override",
    "cap_dac_read_search",
    "cap_fowner",
    "cap_fsetid",
    "cap_kill",
    "cap_setgid",
    "cap_setuid",
    "cap_setpcap",
    "cap_linux_immutable",
    "cap_net_bind_service",
    "cap_net_broadcast",
    "cap_net_admin",
    "cap_net_raw",
    "cap_ipc_lock",
    "cap_ipc_owner",
    "cap_sys_module",
    "cap_sys_rawio",
    "cap_sys_chroot",
    "cap_sys_ptrace",
    "cap_sys_pacct",
    "cap_sys_admin",
    "cap_sys_boot",
    "cap_sys_nice",
    "cap_sys_resource",
    "cap_sys_time",
    "cap_sys_tty_config",
    "cap_mknod",
    "cap_lease",
    "cap_audit_write",
    "cap_audit_control",
    "cap_setfcap",
    "cap_mac_override",
    "cap_mac_admin",
    "cap_syslog",
    "cap_wake_alarm",
    "cap_block_suspend",
    "cap_audit_read",
    "cap_perfmon",
    "cap_bpf",
    "cap_checkpoint_restore",
};

std::uint32_t le32(std::span<const std::byte> v, std::size_t at) noexcept {
  return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(v[at])) |
         static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(v[at + 1])) << 8U |
         static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(v[at + 2])) << 16U |
         static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(v[at + 3])) << 24U;
}

FileCapability malformed(std::uint32_t magic, std::size_t size) noexcept {
  FileCapability c;
  c.well_formed = false;
  c.magic_etc = magic;
  c.raw_size = size > std::numeric_limits<std::uint32_t>::max()
                   ? std::numeric_limits<std::uint32_t>::max()
                   : static_cast<std::uint32_t>(size);
  return c;
}

}  // namespace

FileCapability decode_file_capability(std::span<const std::byte> value) noexcept {
  if (value.size() < 4) {
    return malformed(0, value.size());
  }
  const std::uint32_t magic = le32(value, 0);
  const std::uint32_t revision = magic & kVfsCapRevisionMask;
  std::size_t expected = 0;
  switch (revision) {
    case kVfsCapRevision1:
      expected = 12;
      break;
    case kVfsCapRevision2:
      expected = 20;
      break;
    case kVfsCapRevision3:
      expected = 24;
      break;
    default:
      return malformed(magic, value.size());
  }
  if (value.size() != expected) {
    return malformed(magic, value.size());
  }
  FileCapability c;
  c.magic_etc = magic;
  c.raw_size = static_cast<std::uint32_t>(value.size());
  c.effective = (magic & kVfsCapFlagsEffective) != 0;
  c.permitted = le32(value, 4);
  c.inheritable = le32(value, 8);
  if (revision != kVfsCapRevision1) {
    c.permitted |= static_cast<std::uint64_t>(le32(value, 12)) << 32U;
    c.inheritable |= static_cast<std::uint64_t>(le32(value, 16)) << 32U;
  }
  if (revision == kVfsCapRevision3) {
    c.rootid = le32(value, 20);
  }
  return c;
}

FileCapability merge_file_capabilities(const FileCapability& a, const FileCapability& b) noexcept {
  if (a == b) {
    return a;
  }
  FileCapability c;
  c.well_formed = false;  // conflicting records: which one an extractor applies is undefined
  c.magic_etc = b.magic_etc;
  c.raw_size = b.raw_size;
  c.effective = a.effective || b.effective;
  c.permitted = a.permitted | b.permitted;
  c.inheritable = a.inheritable | b.inheritable;
  c.rootid = b.rootid.has_value() ? b.rootid : a.rootid;
  return c;
}

bool file_capability_consistent(const FileCapability& cap) noexcept {
  if (cap.well_formed) {
    const std::uint32_t revision = cap.magic_etc & kVfsCapRevisionMask;
    const bool size_ok = (revision == kVfsCapRevision1 && cap.raw_size == 12) ||
                         (revision == kVfsCapRevision2 && cap.raw_size == 20) ||
                         (revision == kVfsCapRevision3 && cap.raw_size == 24);
    if (!size_ok || cap.rootid.has_value() != (revision == kVfsCapRevision3) ||
        cap.effective != ((cap.magic_etc & kVfsCapFlagsEffective) != 0)) {
      return false;
    }
    if (revision == kVfsCapRevision1 &&
        ((cap.permitted >> 32U) != 0 || (cap.inheritable >> 32U) != 0)) {
      return false;
    }
  }
  return true;
}

std::string capability_name(unsigned bit) {
  if (bit <= kCapLastCap) {
    return std::string(kCapabilityNames[bit]);
  }
  return "cap_" + std::to_string(bit);
}

std::string describe_capability_mask(std::uint64_t mask) {
  if (mask == 0) {
    return "none";
  }
  std::string out;
  for (unsigned bit = 0; bit < 64; ++bit) {
    if ((mask >> bit) & 1U) {
      if (!out.empty()) {
        out += ',';
      }
      out += capability_name(bit);
    }
  }
  return out;
}

std::string describe_file_capability(const FileCapability& cap) {
  char revision[16];
  std::snprintf(revision, sizeof(revision), "0x%02x", (cap.magic_etc >> 24U) & 0xFFU);
  if (!cap.well_formed && cap.permitted == 0 && cap.inheritable == 0) {
    return "malformed security.capability (revision " + std::string(revision) + ", " +
           std::to_string(cap.raw_size) + " bytes)";
  }
  const std::uint64_t all = cap.permitted | cap.inheritable;
  std::string flags = "=";
  if (cap.effective) {
    flags += 'e';
  }
  if (cap.inheritable != 0) {
    flags += 'i';
  }
  if (cap.permitted != 0) {
    flags += 'p';
  }
  std::string out = describe_capability_mask(all) + flags;
  if (cap.inheritable != 0 && cap.inheritable != cap.permitted) {
    out += " (permitted: " + describe_capability_mask(cap.permitted) +
           "; inheritable: " + describe_capability_mask(cap.inheritable) + ")";
  }
  if (cap.rootid.has_value()) {
    out += " (namespaced, rootid " + std::to_string(*cap.rootid) + ")";
  }
  if (!cap.well_formed) {
    out += " [conflicting security.capability records]";
  }
  return out;
}

}  // namespace packguard::ingestion
