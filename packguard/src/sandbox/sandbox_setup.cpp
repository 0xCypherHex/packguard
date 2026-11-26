// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// In-child sandbox construction (see worker_manager.hpp for the sequence).

#include <signal.h>
#include <sys/prctl.h>
#include <unistd.h>

#include <cerrno>
#include <clocale>
#include <string>
#include <vector>

#include <packguard/sandbox/namespaces.hpp>
#include <packguard/sandbox/worker_manager.hpp>

namespace packguard::sandbox {

DegradationDecision decide_degradation(rules::Profile profile) noexcept {
  return profile == rules::Profile::Strict ? DegradationDecision::FailClosed
                                           : DegradationDecision::ProceedWithWarning;
}

Result<ipc::SandboxReport> apply_worker_sandbox(const WorkerSpec& spec,
                                                std::span<const int> inherited_fds,
                                                pid_t supervisor) {
  ipc::SandboxReport report;
  if (inherited_fds.size() != spec.inherited.size()) {
    return fail(ErrorCode::InternalInvariant, "inherited descriptor layout mismatch");
  }

  // 1. Privileges. Untrusted input is never touched as UID 0.
  const FallbackPolicy fallback =
      spec.settings.allow_nobody_fallback ? FallbackPolicy::AllowNobody : FallbackPolicy::Deny;
  auto dropped = drop_privileges_if_root(spec.settings.worker_user, fallback);
  if (!dropped) {
    return fail(std::move(dropped).error());
  }
  report.privileges_dropped = dropped->dropped;
  report.uid = ::getuid();
  report.gid = ::getgid();
  if (spec.expected_identity.has_value() &&
      (report.uid != spec.expected_identity->uid || report.gid != spec.expected_identity->gid ||
       !dropped->dropped)) {
    return fail(ErrorCode::SandboxVerificationFailed,
                "worker identity does not match the identity its workspace was prepared for");
  }
  if (::geteuid() == 0 || ::getuid() == 0) {
    return fail(ErrorCode::SandboxVerificationFailed, "worker still runs as UID 0");
  }

  // 2. Locale data must be loaded before Landlock hides /usr/lib/locale.
  if (spec.utf8_locale && std::setlocale(LC_CTYPE, "C.UTF-8") == nullptr) {
    static_cast<void>(std::setlocale(LC_CTYPE, "C.utf8"));
  }

  // 3. Namespaces.
  const DegradationDecision decision = decide_degradation(spec.profile);
  auto ns = enter_isolated_namespaces();
  if (!ns) {
    return fail(std::move(ns).error());
  }
  report.namespaces_isolated = ns->isolated;
  if (!ns->isolated) {
    if (decision == DegradationDecision::FailClosed) {
      return fail(ErrorCode::SandboxSetupFailed,
                  "the strict profile requires unprivileged user/network/IPC/UTS namespaces, "
                  "which this host does not allow: " +
                      ns->detail);
    }
    report.degradations.push_back("namespace isolation unavailable (" + ns->detail +
                                  "); the worker keeps host network, IPC and UTS access");
  }

  // 4. Capabilities held inside the new user namespace.
  if (auto r = drop_all_capabilities(); !r) {
    return fail(std::move(r).error());
  }

  // 5. Resource limits.
  auto limits = apply_resource_limits(spec.resources);
  if (!limits) {
    return fail(std::move(limits).error());
  }
  report.address_space_limited = limits->address_space_limited;
  if (!limits->address_space_limited) {
    report.degradations.push_back(
        "RLIMIT_AS is not enforced (AddressSanitizer build); use a release build in production");
  }

  // 6. Landlock.
  std::vector<LandlockRule> rules;
  rules.reserve(inherited_fds.size());
  for (std::size_t i = 0; i < inherited_fds.size(); ++i) {
    rules.push_back(
        LandlockRule{inherited_fds[i], spec.inherited[i].access, spec.inherited[i].is_directory});
  }
  auto landlock = apply_landlock(rules);
  if (!landlock) {
    return fail(std::move(landlock).error());
  }
  if (landlock->enforced) {
    report.landlock_abi = landlock->abi;
  } else {
    if (decision == DegradationDecision::FailClosed) {
      return fail(
          ErrorCode::SandboxSetupFailed,
          "the strict profile requires Landlock filesystem confinement: " + landlock->detail);
    }
    report.degradations.push_back("Landlock unavailable (" + landlock->detail +
                                  "); filesystem access is limited only by file permissions");
  }

  // The UID change above cleared PR_SET_PDEATHSIG; re-arm it so that the
  // worker never outlives its supervisor, and close the race with its death.
  if (::prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL) != 0) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed, "prctl(PR_SET_PDEATHSIG)", errno));
  }
  if (::getppid() != supervisor) {
    return fail(ErrorCode::SandboxSetupFailed, "the supervisor exited during sandbox setup");
  }

  // 7. Not dumpable: no ptrace attach by other processes of the same user.
  if (::prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) != 0) {
    return fail(
        Error::from_errno(ErrorCode::SandboxSetupFailed, "prctl(PR_SET_DUMPABLE, 0)", errno));
  }

  // 8. Seccomp, last: from here on only the role's allowlist is reachable.
  const SeccompProfile profile = spec.role == ipc::WorkerRole::Ingestion
                                     ? SeccompProfile::IngestionWorker
                                     : SeccompProfile::StaticAnalysisWorker;
  if (auto r = install_seccomp_filter(profile, SeccompOptions{kWorkerIpcFd}); !r) {
    return fail(std::move(r).error());
  }
  report.seccomp_enforced = true;
  return report;
}

}  // namespace packguard::sandbox
