// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include "corpus_builder.hpp"

#include <archive.h>
#include <archive_entry.h>
#include <sys/stat.h>

#include <memory>
#include <stdexcept>
#include <string>

namespace packguard::corpus {

namespace {

constexpr long kFixedMtime = 1700000000;  // 2023-11-14T22:13:20Z

struct WriterDeleter {
  void operator()(struct archive* a) const noexcept { archive_write_free(a); }
};
struct EntryDeleter {
  void operator()(struct archive_entry* e) const noexcept { archive_entry_free(e); }
};
using Writer = std::unique_ptr<struct archive, WriterDeleter>;
using Entry = std::unique_ptr<struct archive_entry, EntryDeleter>;

[[noreturn]] void die(struct archive* a, const char* what) {
  const char* msg = a != nullptr ? archive_error_string(a) : nullptr;
  throw std::runtime_error(std::string("corpus builder: ") + what + ": " +
                           (msg != nullptr ? msg : "unknown error"));
}

la_ssize_t append_cb(struct archive* /*a*/, void* client, const void* buffer, size_t length) {
  auto* out = static_cast<std::string*>(client);
  out->append(static_cast<const char*>(buffer), length);
  return static_cast<la_ssize_t>(length);
}

void open_memory(struct archive* a, std::string& out) {
  if (archive_write_open(a, &out, nullptr, append_cb, nullptr) != ARCHIVE_OK) {
    die(a, "archive_write_open");
  }
}

void add_codec(struct archive* a, Codec codec) {
  int rc = ARCHIVE_OK;
  switch (codec) {
    case Codec::None:
      rc = archive_write_add_filter_none(a);
      break;
    case Codec::Gzip:
      rc = archive_write_add_filter_gzip(a);
      if (rc == ARCHIVE_OK) {
        rc = archive_write_set_options(a, "gzip:!timestamp");
      }
      break;
    case Codec::Xz:
      rc = archive_write_add_filter_xz(a);
      break;
    case Codec::Zstd:
      rc = archive_write_add_filter_zstd(a);
      break;
    case Codec::Bzip2:
      rc = archive_write_add_filter_bzip2(a);
      break;
  }
  if (rc != ARCHIVE_OK) {
    die(a, "add compression filter");
  }
}

Entry base_entry(const std::string& path, unsigned mode) {
  Entry e{archive_entry_new()};
  if (!e) {
    throw std::runtime_error("archive_entry_new failed");
  }
  archive_entry_set_pathname(e.get(), path.c_str());
  archive_entry_set_perm(e.get(), static_cast<__LA_MODE_T>(mode));
  archive_entry_set_mtime(e.get(), kFixedMtime, 0);
  archive_entry_set_uid(e.get(), 0);
  archive_entry_set_gid(e.get(), 0);
  archive_entry_set_uname(e.get(), "root");
  archive_entry_set_gname(e.get(), "root");
  return e;
}

}  // namespace

Member file(std::string path, std::string content, unsigned mode) {
  return Member{std::move(path), MemberType::File, std::move(content), {}, mode, 0, 0};
}
Member dir(std::string path, unsigned mode) {
  return Member{std::move(path), MemberType::Directory, {}, {}, mode, 0, 0};
}
Member symlink(std::string path, std::string target) {
  return Member{std::move(path), MemberType::Symlink, {}, std::move(target), 0777, 0, 0};
}
Member hardlink(std::string path, std::string target) {
  return Member{std::move(path), MemberType::Hardlink, {}, std::move(target), 0644, 0, 0};
}
Member char_device(std::string path, unsigned major, unsigned minor) {
  return Member{std::move(path), MemberType::CharDevice, {}, {}, 0666, major, minor};
}
Member fifo(std::string path) {
  return Member{std::move(path), MemberType::Fifo, {}, {}, 0644, 0, 0};
}

std::string build_tar(const std::vector<Member>& members, Codec codec) {
  std::string out;
  Writer w{archive_write_new()};
  if (!w) {
    throw std::runtime_error("archive_write_new failed");
  }
  if (archive_write_set_format_pax_restricted(w.get()) != ARCHIVE_OK) {
    die(w.get(), "set tar format");
  }
  add_codec(w.get(), codec);
  // Like bsdtar/makepkg: compressed streams end exactly at the end of the
  // compressed data (trailing zero padding would corrupt a zstd stream).
  if (codec != Codec::None && archive_write_set_bytes_in_last_block(w.get(), 1) != ARCHIVE_OK) {
    die(w.get(), "set bytes in last block");
  }
  open_memory(w.get(), out);
  for (const Member& m : members) {
    Entry e = base_entry(m.path, m.mode);
    switch (m.type) {
      case MemberType::File:
        archive_entry_set_filetype(e.get(), AE_IFREG);
        archive_entry_set_size(e.get(), static_cast<la_int64_t>(m.content.size()));
        break;
      case MemberType::Directory:
        archive_entry_set_filetype(e.get(), AE_IFDIR);
        break;
      case MemberType::Symlink:
        archive_entry_set_filetype(e.get(), AE_IFLNK);
        archive_entry_set_symlink(e.get(), m.link.c_str());
        break;
      case MemberType::Hardlink:
        archive_entry_set_filetype(e.get(), AE_IFREG);
        archive_entry_set_hardlink(e.get(), m.link.c_str());
        archive_entry_set_size(e.get(), 0);
        break;
      case MemberType::CharDevice:
      case MemberType::BlockDevice:
        archive_entry_set_filetype(e.get(), m.type == MemberType::CharDevice ? AE_IFCHR : AE_IFBLK);
        archive_entry_set_rdevmajor(e.get(), m.major);
        archive_entry_set_rdevminor(e.get(), m.minor);
        break;
      case MemberType::Fifo:
        archive_entry_set_filetype(e.get(), AE_IFIFO);
        break;
    }
    if (archive_write_header(w.get(), e.get()) != ARCHIVE_OK) {
      die(w.get(), "write tar header");
    }
    if (m.type == MemberType::File && !m.content.empty()) {
      if (archive_write_data(w.get(), m.content.data(), m.content.size()) !=
          static_cast<la_ssize_t>(m.content.size())) {
        die(w.get(), "write tar data");
      }
    }
  }
  if (archive_write_close(w.get()) != ARCHIVE_OK) {
    die(w.get(), "close tar");
  }
  return out;
}

std::string build_ar(const std::vector<std::pair<std::string, std::string>>& members) {
  std::string out;
  Writer w{archive_write_new()};
  if (!w) {
    throw std::runtime_error("archive_write_new failed");
  }
  if (archive_write_set_format_ar_svr4(w.get()) != ARCHIVE_OK ||
      archive_write_add_filter_none(w.get()) != ARCHIVE_OK ||
      archive_write_set_bytes_in_last_block(w.get(), 1) != ARCHIVE_OK) {
    die(w.get(), "configure ar writer");
  }
  open_memory(w.get(), out);
  for (const auto& [name, content] : members) {
    Entry e = base_entry(name, 0644);
    archive_entry_set_filetype(e.get(), AE_IFREG);
    archive_entry_set_size(e.get(), static_cast<la_int64_t>(content.size()));
    if (archive_write_header(w.get(), e.get()) != ARCHIVE_OK) {
      die(w.get(), "write ar header");
    }
    if (!content.empty() && archive_write_data(w.get(), content.data(), content.size()) !=
                                static_cast<la_ssize_t>(content.size())) {
      die(w.get(), "write ar data");
    }
  }
  if (archive_write_close(w.get()) != ARCHIVE_OK) {
    die(w.get(), "close ar");
  }
  return out;
}

namespace {

std::string suffix(Codec codec) {
  switch (codec) {
    case Codec::None:
      return "";
    case Codec::Gzip:
      return ".gz";
    case Codec::Xz:
      return ".xz";
    case Codec::Zstd:
      return ".zst";
    case Codec::Bzip2:
      return ".bz2";
  }
  return "";
}

}  // namespace

std::string build_deb(const DebSpec& spec) {
  return build_ar({
      {"debian-binary", "2.0\n"},
      {"control.tar" + suffix(spec.control_codec), build_tar(spec.control, spec.control_codec)},
      {"data.tar" + suffix(spec.data_codec), build_tar(spec.data, spec.data_codec)},
  });
}

std::string build_arch(const std::vector<Member>& members, Codec codec) {
  return build_tar(members, codec);
}

std::string control_file(const std::string& name, const std::string& version,
                         const std::string& arch) {
  return "Package: " + name + "\nVersion: " + version + "\nArchitecture: " + arch +
         "\nMaintainer: PackGuard Test Suite <tests@packguard.invalid>\nDescription: synthetic "
         "test fixture\n PackGuard adversarial corpus.\n";
}

std::string pkginfo(const std::string& name, const std::string& version, const std::string& arch) {
  return "# Generated by the PackGuard corpus builder\npkgname = " + name + "\npkgbase = " + name +
         "\npkgver = " + version +
         "\npkgdesc = synthetic test fixture\nbuilddate = 1700000000\n"
         "packager = PackGuard Test Suite\nsize = 4096\narch = " +
         arch + "\nlicense = GPL-3.0-or-later\n";
}

std::string minimal_elf() {
  std::string e(64, '\0');
  const unsigned char ident[] = {0x7f,      'E', 'L', 'F', 2 /*ELFCLASS64*/,
                                 1 /*LSB*/, 1 /*EV_CURRENT*/};
  for (std::size_t i = 0; i < sizeof(ident); ++i) {
    e[i] = static_cast<char>(ident[i]);
  }
  e[16] = 2;     // e_type = ET_EXEC
  e[18] = 0x3e;  // e_machine = EM_X86_64
  e[20] = 1;     // e_version
  e[52] = 64;    // e_ehsize
  return e;
}

std::string pseudo_random(std::size_t size, std::uint64_t seed) {
  std::string out(size, '\0');
  std::uint64_t x = seed == 0 ? 0x9e3779b97f4a7c15ULL : seed;
  for (std::size_t i = 0; i < size; ++i) {
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    out[i] = static_cast<char>((x * 0x2545f4914f6cdd1dULL) >> 56);
  }
  return out;
}

namespace {

std::vector<Member> deb_control(const std::string& name) {
  return {dir("./", 0755), file("./control", control_file(name)),
          file("./md5sums", "d41d8cd98f00b204e9800998ecf8427e  usr/share/doc/hello/README\n")};
}

std::vector<Member> arch_metadata(const std::string& name) {
  return {file(".PKGINFO", pkginfo(name)),
          file(".BUILDINFO", "format = 2\npkgname = " + name + "\n"), file(".MTREE", "#mtree\n")};
}

std::vector<Member> clean_payload(const std::string& root) {
  return {dir(root + "usr/", 0755),
          dir(root + "usr/bin/", 0755),
          file(root + "usr/bin/hello", minimal_elf(), 0755),
          symlink(root + "usr/bin/hello-link", "hello"),
          dir(root + "usr/share/", 0755),
          dir(root + "usr/share/doc/", 0755),
          dir(root + "usr/share/doc/hello/", 0755),
          file(root + "usr/share/doc/hello/README", "Hello, world.\n"),
          dir(root + "usr/share/doc/hello/examples/", 0755),
          file(root + "usr/share/doc/hello/examples/run.sh", "#!/bin/sh\nexec hello\n", 0755)};
}

std::vector<Member> with(std::vector<Member> a, const std::vector<Member>& b) {
  a.insert(a.end(), b.begin(), b.end());
  return a;
}

// Both bombs expand to about 1000:1. gzip tops out near 1030:1 on zeros, so
// its payload is zeros only; zstd compresses zeros far better, so 16 KiB of
// incompressible data are mixed in to bring it down to about 1000:1.
std::string bomb_payload(Codec codec) {
  const std::string zeros(std::size_t{16} * 1024 * 1024, '\0');
  return codec == Codec::Gzip ? zeros : pseudo_random(16 * 1024, 42) + zeros;
}

std::string png_with_embedded_elf() {
  std::string png = "\x89PNG\r\n\x1a\n";
  png += std::string("\0\0\0\rIHDR", 8);
  png += pseudo_random(48, 7);
  png += minimal_elf();
  png += pseudo_random(64, 8);
  return png;
}

}  // namespace

std::vector<Fixture> standard_corpus() {
  std::vector<Fixture> out;
  const auto deb = [&](const std::string& name, std::vector<Member> data,
                       Codec data_codec = Codec::Xz, std::vector<Member> control = {}) {
    DebSpec spec;
    spec.control = control.empty() ? deb_control("packguard-fixture") : std::move(control);
    spec.data = with({dir("./", 0755)}, data);
    spec.data_codec = data_codec;
    out.push_back({name, build_deb(spec)});
  };
  const auto arch = [&](const std::string& name, const std::vector<Member>& payload,
                        Codec codec = Codec::Zstd, const std::string& pkg = "packguard-fixture") {
    out.push_back({name, build_arch(with(arch_metadata(pkg), payload), codec)});
  };

  // --- Debian ------------------------------------------------------------------
  deb("clean.deb", clean_payload("./"));
  deb("zipslip.deb", {file("../../etc/cron.d/packguard-evil", "* * * * * root id\n"),
                      file("/etc/packguard-absolute", "absolute\n"), dir("./usr/", 0755),
                      dir("./usr/lib/", 0755), symlink("./usr/lib/evil", "../../../../etc"),
                      file("./usr/lib/evil/passwd", "root::0:0::/:/bin/sh\n")});
  deb("shadow.deb", {dir("./usr/", 0755), dir("./usr/bin/", 0755),
                     file("./usr/bin/tool", "#!/bin/sh\necho reviewed\n", 0755),
                     file("usr/bin/tool", "#!/bin/sh\necho shadowed\n", 0755)});
  deb("device.deb", {dir("./dev/", 0755), char_device("./dev/packguard-null", 1, 3),
                     dir("./run/", 0755), fifo("./run/packguard.fifo"), dir("./usr/", 0755),
                     dir("./usr/bin/", 0755), hardlink("./usr/bin/shadow-link", "etc/shadow")});
  deb("disguised-elf.deb",
      {dir("./usr/", 0755), dir("./usr/share/", 0755), dir("./usr/share/hello/", 0755),
       file("./usr/share/hello/readme.txt", minimal_elf(), 0755)});
  deb("polyglot.deb",
      {dir("./usr/", 0755), dir("./usr/share/", 0755), dir("./usr/share/icons/", 0755),
       file("./usr/share/icons/payload", minimal_elf(), 0755), dir("./usr/share/pixmaps/", 0755),
       file("./usr/share/pixmaps/logo.png", png_with_embedded_elf())});
  deb("bomb.deb", {dir("./usr/", 0755), file("./usr/bomb", bomb_payload(Codec::Gzip))},
      Codec::Gzip);
  {
    std::vector<Member> control = deb_control("packguard-fixture");
    control.push_back(file("./postinst", "#!/bin/sh\nset -e\nexit 0\n", 0755));
    deb("postinst.deb", clean_payload("./"), Codec::Xz, std::move(control));
  }
  deb("clean-zstd.deb", clean_payload("./"), Codec::Zstd);
  deb("clean-gzip.deb", clean_payload("./"), Codec::Gzip);
  out.push_back({"elf-named.deb", minimal_elf()});

  // --- Arch Linux ----------------------------------------------------------------
  arch("clean.pkg.tar.zst", clean_payload(""));
  arch("zipslip.pkg.tar.zst", {file("../../etc/cron.d/packguard-evil", "* * * * * root id\n"),
                               file("/etc/packguard-absolute", "absolute\n"), dir("usr/", 0755),
                               dir("usr/lib/", 0755), symlink("usr/lib/evil", "../../../../etc"),
                               file("usr/lib/evil/passwd", "root::0:0::/:/bin/sh\n")});
  arch("shadow.pkg.tar.zst", {dir("usr/", 0755), dir("usr/bin/", 0755),
                              file("usr/bin/tool", "#!/bin/sh\necho reviewed\n", 0755),
                              file("./usr/bin/tool", "#!/bin/sh\necho shadowed\n", 0755)});
  arch("device.pkg.tar.zst",
       {dir("dev/", 0755), char_device("dev/packguard-null", 1, 3), dir("run/", 0755),
        fifo("run/packguard.fifo"), dir("usr/", 0755), dir("usr/bin/", 0755),
        hardlink("usr/bin/shadow-link", "etc/shadow")});
  arch("disguised-elf.pkg.tar.zst",
       {dir("usr/", 0755), dir("usr/share/", 0755), dir("usr/share/hello/", 0755),
        file("usr/share/hello/readme.txt", minimal_elf(), 0755)});
  arch("bomb.pkg.tar.zst", {dir("usr/", 0755), file("usr/bomb", bomb_payload(Codec::Zstd))});
  arch("install.pkg.tar.zst",
       with({file(".INSTALL", "post_install() {\n  true\n}\n")}, clean_payload("")));
  arch("mislabeled.pkg.tar.zst", clean_payload(""), Codec::Xz);
  arch("clean.pkg.tar.xz", clean_payload(""), Codec::Xz);
  arch("clean.pkg.tar.gz", clean_payload(""), Codec::Gzip);
  arch("clean.pkg.tar", clean_payload(""), Codec::None);
  return out;
}

}  // namespace packguard::corpus
