// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Reproducible builder for the synthetic adversarial corpus. Archives are
// produced in memory with libarchive's *write* API, with fixed timestamps,
// owners and pseudo-random data, so every build yields byte-identical
// fixtures. Nothing here is executable: ELF payloads are built from scratch
// and contain no machine code, and device nodes are archive entries only (no
// device is ever created on disk).
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace packguard::corpus {

enum class MemberType : std::uint8_t {
  File,
  Directory,
  Symlink,
  Hardlink,
  CharDevice,
  BlockDevice,
  Fifo
};

struct Member {
  std::string path;
  MemberType type{MemberType::File};
  std::string content;  // File
  std::string link;     // Symlink target / Hardlink target
  unsigned mode{0644};
  unsigned major{0};
  unsigned minor{0};
  // Phase 4A: numeric owner (uname/gname are left empty when non-zero) and
  // extended attributes written as pax SCHILY.xattr / LIBARCHIVE.xattr records.
  unsigned uid{0};
  unsigned gid{0};
  std::vector<std::pair<std::string, std::string>> xattrs;
};

enum class Codec : std::uint8_t { None, Gzip, Xz, Zstd, Bzip2 };

[[nodiscard]] Member file(std::string path, std::string content, unsigned mode = 0644);
[[nodiscard]] Member dir(std::string path, unsigned mode = 0755);
[[nodiscard]] Member symlink(std::string path, std::string target);
[[nodiscard]] Member hardlink(std::string path, std::string target);
[[nodiscard]] Member char_device(std::string path, unsigned major, unsigned minor);
[[nodiscard]] Member fifo(std::string path);

// A (compressed) tar stream in pax-restricted format, like bsdtar/makepkg.
[[nodiscard]] std::string build_tar(const std::vector<Member>& members, Codec codec);

// An SVR4/GNU-style ar archive of regular members.
[[nodiscard]] std::string build_ar(const std::vector<std::pair<std::string, std::string>>& members);

struct DebSpec {
  std::vector<Member> control;
  std::vector<Member> data;
  Codec control_codec{Codec::Xz};
  Codec data_codec{Codec::Xz};
};

[[nodiscard]] std::string build_deb(const DebSpec& spec);
[[nodiscard]] std::string build_arch(const std::vector<Member>& members, Codec codec);

[[nodiscard]] std::string control_file(const std::string& name,
                                       const std::string& version = "1.0-1",
                                       const std::string& arch = "amd64");
[[nodiscard]] std::string pkginfo(const std::string& name, const std::string& version = "1.0-1",
                                  const std::string& arch = "x86_64");
// --- Phase 4A: programmatic ELF objects --------------------------------------
// Every object is built from scratch, byte for byte: headers, program
// headers, a dynamic section, notes and (optionally) section headers. The
// "code" segment holds ASCII filler, never machine code, so no fixture can
// run. Virtual addresses are file offsets plus `base`.
struct ElfSpec {
  bool is64{true};
  bool big_endian{false};
  std::uint16_t type{3};      // ET_DYN (2 = ET_EXEC, 1 = ET_REL)
  std::uint16_t machine{62};  // EM_X86_64
  std::uint8_t osabi{0};
  std::string interp{"/lib64/ld-linux-x86-64.so.2"};  // empty: no PT_INTERP
  bool dynamic{true};                                 // PT_DYNAMIC (+ its RW PT_LOAD)
  bool gnu_stack{true};                               // PT_GNU_STACK present
  bool exec_stack{false};                             // ... with PF_X
  bool relro{true};                                   // PT_GNU_RELRO over the dynamic section
  bool bind_now{true};                                // DT_FLAGS DF_BIND_NOW + DT_FLAGS_1 DF_1_NOW
  bool pie_flag{true};                      // DT_FLAGS_1 DF_1_PIE (ET_DYN with PT_INTERP only)
  bool wx_text{false};                      // the code segment is RWX instead of R-X
  std::string text{std::string(256, 'P')};  // contents of the code segment
  std::vector<std::string> needed{"libc.so.6"};
  std::string soname;                      // DT_SONAME when non-empty
  std::vector<std::string> rpath;          // one DT_RPATH per string
  std::vector<std::string> runpath;        // one DT_RUNPATH per string
  bool gnu_abi_note{false};                // NT_GNU_ABI_TAG note
  bool go_note{false};                     // Go build-id note ("Go", type 4)
  std::vector<std::string> section_names;  // non-empty: emit a section header table
  std::string after_phdrs;  // raw bytes right after the program header table (UPX l_info)
  std::string trailer;      // raw bytes appended at the end (UPX PackHeader)
  std::uint64_t base{0};    // added to every virtual address (0x400000 for a classic ET_EXEC)
};

[[nodiscard]] std::string build_elf(const ElfSpec& spec);

// A well-formed, fully hardened ELF64 x86-64 PIE (build_elf(ElfSpec{})):
// PT_INTERP, PT_GNU_STACK (RW), PT_GNU_RELRO, BIND_NOW, DF_1_PIE. It has no
// machine code. Phase 2 used a bare 64-byte header; Phase 4A analyses ELF
// files, so the clean fixtures need a clean ELF.
[[nodiscard]] std::string minimal_elf();

// A security.capability xattr value (struct vfs_cap_data, little-endian).
[[nodiscard]] std::string capability_xattr(std::uint64_t permitted, bool effective,
                                           unsigned revision = 2, std::uint32_t rootid = 0);
// Deterministic incompressible bytes (xorshift64*).
[[nodiscard]] std::string pseudo_random(std::size_t size, std::uint64_t seed);

struct Fixture {
  std::string name;  // file name, e.g. "zipslip.deb"
  std::string bytes;
};

// Phase 3 install-time scripts, exact bytes (tests hash them, e.g. for
// member-digest allowlist entries). See tests/corpus/README.md.
namespace scripts {
[[nodiscard]] std::string benign_postinst();  // debhelper-style: ldconfig, deb-systemd-helper, ...
[[nodiscard]] std::string varsplit_postinst();    // c=cu; r=rl; $c$r ... | b""a""s""h
[[nodiscard]] std::string ansic_postinst();       // $'\x63\x75\x72\x6c' download, then executed
[[nodiscard]] std::string base64_postinst();      // echo <b64> | base64 -d | sh
[[nodiscard]] std::string bidi_postinst();        // Trojan Source: U+202E / U+2066 / U+2069
[[nodiscard]] std::string preload_postinst();     // >> /etc/ld.so.preload
[[nodiscard]] std::string sshkey_postinst();      // >> ~/.ssh/authorized_keys
// Phase 4B: Perl maintainer scripts are analysed. perl_postinst() keeps its
// role as "content the analyzers cannot verify": its code is hidden in packed
// hex (eval pack 'H*'), so it stays a coverage gap (exit 2).
[[nodiscard]] std::string perl_postinst();        // eval pack('H*', ...): fail closed
[[nodiscard]] std::string benign_install();       // .INSTALL: systemd-sysusers, caches
[[nodiscard]] std::string cron_install();         // .INSTALL: writes /etc/cron.d
[[nodiscard]] std::string benign_pkgbuild();      // sha256sums/b2sums, build()/package()
[[nodiscard]] std::string curl_pkgbuild();        // hidden curl inside build()
[[nodiscard]] std::string unparsable_pkgbuild();  // unterminated if: coverage gate
// Phase 4A supply chain.
[[nodiscard]] std::string insecure_source_pkgbuild();  // http + raw IP + shortener + SKIP
[[nodiscard]] std::string takeover_pkgbuild();         // provides/replaces sudo, conflicts bash
// Phase 4B Perl maintainer scripts.
[[nodiscard]] std::string perl_debconf_config();   // debconf config state machine: clean
[[nodiscard]] std::string perl_benign_postinst();  // own config file, ldconfig, File::Copy: clean
[[nodiscard]] std::string perl_socket_postinst();  // IO::Socket::INET + eval of what it reads
[[nodiscard]] std::string perl_preload_postinst(); // open '>>' /etc/ld.so.preload (via variables)
[[nodiscard]] std::string perl_curl_postinst();    // system("curl ... | sh")
[[nodiscard]] std::string perl_bidi_postinst();    // Trojan Source inside an analysed Perl script
[[nodiscard]] std::string perl_filter_postinst();  // source filter (Filter::cpp): fail closed
// Phase 4C upgrade pairs (packguard diff).
[[nodiscard]] std::string upgrade_postinst_v1();        // configure hook, no commands
[[nodiscard]] std::string upgrade_postinst_v2();        // the same plus ldconfig
[[nodiscard]] std::string upgrade_download_postinst();  // v2 plus wget ... && sh (download+exec)
[[nodiscard]] std::string upgrade_fetch_postinst_v1();  // curl to a cache file (pre-existing)
[[nodiscard]] std::string upgrade_fetch_postinst_v2();  // the same command two lines lower
[[nodiscard]] std::string upgrade_python_postinst();    // #!/usr/bin/python3: coverage gap
}  // namespace scripts

// Phase 4A fixture payloads (shared by unit tests and the corpus).
namespace elf_fixtures {
[[nodiscard]] std::string exec_stack();      // PT_GNU_STACK RWX
[[nodiscard]] std::string wx_segment();      // RWX PT_LOAD
[[nodiscard]] std::string tmp_runpath();     // DT_RUNPATH /tmp/lib:$ORIGIN/../lib
[[nodiscard]] std::string no_pie();          // ET_EXEC dynamic executable, partial RELRO
[[nodiscard]] std::string upx_packed();      // UPX! markers + high-entropy RWX segment
[[nodiscard]] std::string truncated();       // PT_LOAD beyond the end of the file
[[nodiscard]] std::string go_static();       // static ET_EXEC with a Go build-id note
[[nodiscard]] std::string shared_library();  // ET_DYN with DT_SONAME, no PT_INTERP
// Phase 4C: same structure, different bytes (a rebuilt binary).
[[nodiscard]] std::string hardened_v2();     // fully hardened PIE, other code filler
[[nodiscard]] std::string exec_stack_v2();   // exec_stack() with other code filler
}  // namespace elf_fixtures

// The standard adversarial corpus (see tests/corpus/README.md). Every
// fixture's package is named packguard-fixture.
[[nodiscard]] std::vector<Fixture> standard_corpus();

// Phase 4C: deterministic version-upgrade pairs for `packguard diff`
// (upgrade-<case>-v1/-v2, see tests/corpus/README.md). Kept apart from
// standard_corpus() because one fixture deliberately renames the package.
[[nodiscard]] std::vector<Fixture> upgrade_corpus();

// Phase 5A: package-manager hook fixtures, named with relative paths under
// "hook/": an APT archive cache holding the installed version of the
// upgrade fixtures (plus an epoch pair, a cached file with the wrong version
// and a group-writable one), a pacman cache, a pacman local database entry
// and two local builds for `pacman -U` (one whose file name lies about its
// package). See tests/corpus/README.md.
[[nodiscard]] std::vector<Fixture> hook_corpus();

// Phase 4A calibration fixture "family.deb": package sudo-ldap, which
// legitimately replaces/provides/conflicts with sudo and ships a sudoers.d
// README (no findings expected).
[[nodiscard]] Fixture family_fixture();

}  // namespace packguard::corpus
