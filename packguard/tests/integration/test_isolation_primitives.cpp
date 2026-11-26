// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Each kernel isolation primitive exercised in a forked child.

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <climits>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <packguard/sandbox/landlock.hpp>
#include <packguard/sandbox/namespaces.hpp>
#include <packguard/sandbox/rlimits.hpp>
#include <packguard/sandbox/seccomp.hpp>

#include "integration_support.hpp"

using namespace packguard;
using namespace packguard::sandbox;
using packguard::test::exited_with;
using packguard::test::killed_by;
using packguard::test::run_in_child;

namespace {

std::string ns_link(const char* which) {
  std::array<char, 128> buf{};
  const std::string path = std::string("/proc/self/ns/") + which;
  const ssize_t n = ::readlink(path.c_str(), buf.data(), buf.size() - 1);
  return n > 0 ? std::string(buf.data(), static_cast<std::size_t>(n)) : std::string{};
}

bool capabilities_empty() {
  __user_cap_header_struct header{};
  header.version = _LINUX_CAPABILITY_VERSION_3;
  std::array<__user_cap_data_struct, _LINUX_CAPABILITY_U32S_3> data{};
  if (::syscall(SYS_capget, &header, data.data()) != 0) {
    return false;
  }
  for (const auto& w : data) {
    if (w.effective != 0 || w.permitted != 0) {
      return false;
    }
  }
  return true;
}

}  // namespace

TEST_CASE("Namespaces: new user, network, IPC and UTS namespaces", "[isolation][namespaces]") {
  if (const auto probe = test::probe_userns(); !probe.supported) {
    SKIP("this host does not allow unprivileged user namespaces (" << probe.detail << ")");
  }
  const std::string net_before = ns_link("net");
  const std::string ipc_before = ns_link("ipc");
  const int status = run_in_child([&] {
    auto drop = drop_privileges_if_root("nobody", FallbackPolicy::AllowNobody);
    if (!drop) {
      return 10;
    }
    auto ns = enter_isolated_namespaces();
    if (!ns || !ns->isolated) {
      return 11;
    }
    if (ns_link("net") == net_before || ns_link("ipc") == ipc_before) {
      return 12;
    }
    std::array<char, 64> host{};
    if (::gethostname(host.data(), host.size() - 1) != 0 ||
        std::string(host.data()) != "packguard-worker") {
      return 13;
    }
    // A fresh network namespace has no route anywhere.
    const int s = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s >= 0) {
      struct sockaddr_in addr {};
      addr.sin_family = AF_INET;
      addr.sin_port = htons(80);
      addr.sin_addr.s_addr = htonl(0x01010101);  // 1.1.1.1
      const int rc = ::connect(s, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
      ::close(s);
      if (rc == 0) {
        return 14;
      }
    }
    if (!drop_all_capabilities() || !capabilities_empty()) {
      return 15;
    }
    return 0;
  });
  CHECK(exited_with(status, 0));
}

TEST_CASE("Resource limits are applied and cannot be raised again", "[isolation][rlimits]") {
  const int status = run_in_child([] {
    auto drop = drop_privileges_if_root("nobody", FallbackPolicy::AllowNobody);
    if (!drop) {
      return 10;
    }
    ResourceLimits limits;
    limits.address_space_bytes = 512 * rules::kMiB;
    limits.cpu_seconds = 7;
    limits.file_size_bytes = 3 * rules::kMiB;
    limits.open_files = 32;
    auto r = apply_resource_limits(limits);
    if (!r || r->address_space_limited == kAddressSanitizerBuild) {
      return 11;
    }
    struct rlimit rl {};
    const auto is = [&](int res, rlim_t soft, rlim_t hard) {
      return ::getrlimit(res, &rl) == 0 && rl.rlim_cur == soft && rl.rlim_max == hard;
    };
    if (!is(RLIMIT_CORE, 0, 0) || !is(RLIMIT_CPU, 7, 12) ||
        !is(RLIMIT_FSIZE, 3 * rules::kMiB, 3 * rules::kMiB) || !is(RLIMIT_NOFILE, 32, 32) ||
        !is(RLIMIT_NPROC, 0, 0)) {
      return 12;
    }
    if (!kAddressSanitizerBuild && !is(RLIMIT_AS, 512 * rules::kMiB, 512 * rules::kMiB)) {
      return 13;
    }
    rl.rlim_cur = 64;
    rl.rlim_max = 64;
    if (::setrlimit(RLIMIT_NOFILE, &rl) == 0) {
      return 14;  // an unprivileged process cannot raise a hard limit
    }
    return 0;
  });
  CHECK(exited_with(status, 0));
}

TEST_CASE("Landlock confines filesystem access to the granted descriptors",
          "[isolation][landlock]") {
  if (!test::host_supports_landlock()) {
    SKIP("this kernel does not provide Landlock");
  }
  test::TempDir rw;
  test::TempDir ro;
  test::write_file(ro / "artifact", "bytes");
  const int status = run_in_child([&] {
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0) {
      return 10;
    }
    UniqueFd rw_fd{::open(rw.path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    UniqueFd ro_fd{::open((ro / "artifact").c_str(), O_RDONLY | O_CLOEXEC)};
    const std::array<LandlockRule, 2> rules{{{rw_fd.get(), LandlockAccess::ReadWrite, true},
                                             {ro_fd.get(), LandlockAccess::ReadOnly, false}}};
    auto outcome = apply_landlock(rules);
    if (!outcome || !outcome->enforced) {
      return 11;
    }
    if (::open("/etc/passwd", O_RDONLY | O_CLOEXEC) >= 0 || errno != EACCES) {
      return 12;
    }
    UniqueFd created{::openat(rw_fd.get(), "blob", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600)};
    if (!created) {
      return 13;
    }
    if (::mkdirat(rw_fd.get(), "subdir", 0700) == 0 ||
        ::symlinkat("/etc", rw_fd.get(), "link") == 0) {
      return 14;  // only regular files may be created
    }
    UniqueFd art{::open((ro / "artifact").c_str(), O_RDONLY | O_CLOEXEC)};
    if (!art) {
      return 15;
    }
    if (::open((ro / "artifact").c_str(), O_WRONLY | O_CLOEXEC) >= 0) {
      return 16;
    }
    if (::open((ro / "other").c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600) >= 0) {
      return 17;
    }
    if (::open("/tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC) >= 0) {
      return 18;
    }
    return 0;
  });
  CHECK(exited_with(status, 0));
}

TEST_CASE("Seccomp kills the process on any call outside the allowlist", "[isolation][seccomp]") {
  const auto with_filter = [](SeccompProfile profile, const std::function<void()>& action) {
    return run_in_child([&] {
      if (::prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0) {
        return 10;
      }
      if (!install_seccomp_filter(profile, SeccompOptions{3})) {
        return 11;
      }
      action();
      return 0;
    });
  };
  // Benign operations stay allowed.
  CHECK(exited_with(with_filter(SeccompProfile::StaticAnalysisWorker,
                                [] {
                                  std::string s(1 << 20, 'x');  // malloc/mmap
                                  static_cast<void>(::getpid());
                                }),
                    0));
  for (const auto profile :
       {SeccompProfile::IngestionWorker, SeccompProfile::StaticAnalysisWorker}) {
    CHECK(killed_by(
        with_filter(profile, [] { static_cast<void>(::socket(AF_INET, SOCK_STREAM, 0)); }),
        SIGSYS));
    CHECK(killed_by(with_filter(profile,
                                [] {
                                  char arg0[] = "/bin/true";
                                  char* const argv[] = {arg0, nullptr};
                                  ::execv(arg0, argv);
                                }),
                    SIGSYS));
    CHECK(killed_by(with_filter(profile, [] { static_cast<void>(::syscall(SYS_fork)); }), SIGSYS));
    CHECK(killed_by(with_filter(profile,
                                [] {
                                  static_cast<void>(::mmap(nullptr, 4096, PROT_READ | PROT_EXEC,
                                                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
                                }),
                    SIGSYS));
    CHECK(killed_by(
        with_filter(profile, [] { static_cast<void>(::syscall(SYS_ptrace, 0, 0, 0, 0)); }),
        SIGSYS));
    CHECK(
        killed_by(with_filter(profile, [] { static_cast<void>(::unshare(CLONE_NEWNS)); }), SIGSYS));
    // Signal 0 only probes for existence: harmless even if it were allowed.
    CHECK(
        killed_by(with_filter(profile, [] { static_cast<void>(::kill(::getpid(), 0)); }), SIGSYS));
  }
  // The analysis worker may only open files read-only.
  CHECK(
      killed_by(with_filter(SeccompProfile::StaticAnalysisWorker,
                            [] { static_cast<void>(::open("/tmp/x", O_CREAT | O_WRONLY, 0600)); }),
                SIGSYS));
  CHECK(exited_with(with_filter(SeccompProfile::StaticAnalysisWorker,
                                [] {
                                  const int fd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
                                  if (fd >= 0) {
                                    ::close(fd);
                                  }
                                }),
                    0));
  // IPC calls only on the IPC descriptor.
  CHECK(killed_by(with_filter(SeccompProfile::IngestionWorker,
                              [] { static_cast<void>(::send(7, "x", 1, MSG_NOSIGNAL)); }),
                  SIGSYS));
}
