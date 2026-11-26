// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <sys/resource.h>

#include <cerrno>
#include <limits>
#include <string>

#include <packguard/sandbox/rlimits.hpp>

namespace packguard::sandbox {

namespace {

constexpr std::uint64_t kIngestionOpenFiles = 128;  // nested PKGBUILD directories + blobs
constexpr std::uint64_t kAnalysisOpenFiles = 64;
constexpr std::uint64_t kCpuHardSlackSeconds = 5;

rlim_t clamp(std::uint64_t v) noexcept {
  const auto max = static_cast<std::uint64_t>(RLIM_INFINITY) - 1U;
  return static_cast<rlim_t>(v > max ? max : v);
}

Result<void> set_limit(int resource, std::uint64_t soft, std::uint64_t hard, const char* name) {
  struct rlimit current {};
  if (::getrlimit(resource, &current) != 0) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed,
                                  std::string("getrlimit(") + name + ")", errno));
  }
  struct rlimit wanted {};
  wanted.rlim_cur = clamp(soft);
  wanted.rlim_max = clamp(hard);
  // Never raise an existing limit: an unprivileged worker could not anyway,
  // and an operator-imposed lower ceiling must be preserved.
  if (current.rlim_max != RLIM_INFINITY && wanted.rlim_max > current.rlim_max) {
    wanted.rlim_max = current.rlim_max;
  }
  if (wanted.rlim_cur > wanted.rlim_max) {
    wanted.rlim_cur = wanted.rlim_max;
  }
  if (::setrlimit(resource, &wanted) != 0) {
    return fail(Error::from_errno(ErrorCode::SandboxSetupFailed,
                                  std::string("setrlimit(") + name + ")", errno));
  }
  return ok();
}

}  // namespace

ResourceLimits worker_resource_limits(ipc::WorkerRole role, const rules::Limits& limits) noexcept {
  ResourceLimits r;
  r.address_space_bytes = static_cast<std::uint64_t>(limits.max_memory_mb) * rules::kMiB;
  r.cpu_seconds = limits.worker_timeout_sec;
  if (role == ipc::WorkerRole::Ingestion) {
    r.file_size_bytes = limits.max_extracted_bytes;
    r.open_files = kIngestionOpenFiles;
  } else {
    r.file_size_bytes = 0;
    r.open_files = kAnalysisOpenFiles;
  }
  return r;
}

Result<RlimitOutcome> apply_resource_limits(const ResourceLimits& limits) {
  RlimitOutcome out;
  if (auto r = set_limit(RLIMIT_CORE, 0, 0, "RLIMIT_CORE"); !r) {
    return fail(std::move(r).error());
  }
  if (auto r = set_limit(RLIMIT_CPU, limits.cpu_seconds, limits.cpu_seconds + kCpuHardSlackSeconds,
                         "RLIMIT_CPU");
      !r) {
    return fail(std::move(r).error());
  }
  if (auto r =
          set_limit(RLIMIT_FSIZE, limits.file_size_bytes, limits.file_size_bytes, "RLIMIT_FSIZE");
      !r) {
    return fail(std::move(r).error());
  }
  if (auto r = set_limit(RLIMIT_NOFILE, limits.open_files, limits.open_files, "RLIMIT_NOFILE");
      !r) {
    return fail(std::move(r).error());
  }
  if (auto r = set_limit(RLIMIT_NPROC, 0, 0, "RLIMIT_NPROC"); !r) {
    return fail(std::move(r).error());
  }
  if constexpr (!kAddressSanitizerBuild) {
    if (auto r = set_limit(RLIMIT_AS, limits.address_space_bytes, limits.address_space_bytes,
                           "RLIMIT_AS");
        !r) {
      return fail(std::move(r).error());
    }
    out.address_space_limited = true;
  }
  return out;
}

}  // namespace packguard::sandbox
