// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Linux file capabilities carried by archive members.
//
// Tar members may carry extended attributes as pax records
// ("SCHILY.xattr.security.capability", also written by bsdtar as
// "LIBARCHIVE.xattr.security.capability"). Extractors that restore xattrs
// (pacman, bsdtar -p, GNU tar --xattrs) then grant the file those
// capabilities on execve() without any setuid bit. The ingestion worker
// (Worker A) decodes the kernel's on-disk format, struct vfs_cap_data from
// <linux/capability.h>, into a FileCapability recorded in the manifest; the
// static-analysis worker judges it (FS-CAP-001).
//
//   magic_etc (le32) = revision (VFS_CAP_REVISION_MASK, 0xFF000000)
//                      | flags (VFS_CAP_FLAGS_EFFECTIVE = 0x000001)
//   revision 1 (12 bytes): permitted[0], inheritable[0]
//   revision 2 (20 bytes): permitted[0], inheritable[0], permitted[1], inheritable[1]
//   revision 3 (24 bytes): revision 2 + rootid (namespaced file capability)
//
// All fields are little-endian regardless of the host. Anything else is
// recorded as malformed (well_formed = false) rather than rejected: a
// malformed or conflicting capability record is itself a finding.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace packguard::ingestion {

inline constexpr std::string_view kCapabilityXattrName = "security.capability";
inline constexpr std::uint32_t kVfsCapRevisionMask = 0xFF000000U;
inline constexpr std::uint32_t kVfsCapFlagsEffective = 0x000001U;
inline constexpr std::uint32_t kVfsCapRevision1 = 0x01000000U;
inline constexpr std::uint32_t kVfsCapRevision2 = 0x02000000U;
inline constexpr std::uint32_t kVfsCapRevision3 = 0x03000000U;
// Largest well-formed record (revision 3). Larger values are malformed.
inline constexpr std::size_t kMaxCapabilityXattrBytes = 24;
// Highest capability number known to this build (CAP_CHECKPOINT_RESTORE).
inline constexpr unsigned kCapLastCap = 40;

struct FileCapability {
  bool well_formed{true};
  std::uint32_t magic_etc{0};  // raw first word (0 when shorter than 4 bytes)
  std::uint32_t raw_size{0};   // size of the xattr value, clamped to 0xFFFFFFFF
  bool effective{false};
  std::uint64_t permitted{0};
  std::uint64_t inheritable{0};
  std::optional<std::uint32_t> rootid;  // revision 3 only

  friend bool operator==(const FileCapability&, const FileCapability&) = default;
};

// Decodes one security.capability value. Never fails: an unknown revision
// or a size that does not match the revision yields well_formed = false
// with no capability bits.
[[nodiscard]] FileCapability decode_file_capability(std::span<const std::byte> value) noexcept;

// Combines several security.capability records found on one member (a pax
// header may carry both SCHILY.xattr and LIBARCHIVE.xattr copies). The
// result grants the union; it is well-formed only if every record is
// well-formed and all of them are identical.
[[nodiscard]] FileCapability merge_file_capabilities(const FileCapability& a,
                                                     const FileCapability& b) noexcept;

// Structural consistency of a FileCapability that crossed a trust boundary.
[[nodiscard]] bool file_capability_consistent(const FileCapability& cap) noexcept;

// "cap_setuid" for bit 7, "cap_41" for unknown bits.
[[nodiscard]] std::string capability_name(unsigned bit);
// Comma-separated names of every bit set in `mask`, "none" when empty.
[[nodiscard]] std::string describe_capability_mask(std::uint64_t mask);
// "cap_net_raw=ep", "cap_setuid,cap_sys_admin=eip (rootid 1000)",
// "malformed security.capability (revision 0x09, 7 bytes)".
[[nodiscard]] std::string describe_file_capability(const FileCapability& cap);

}  // namespace packguard::ingestion
