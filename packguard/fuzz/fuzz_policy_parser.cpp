// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Fuzzes the TOML policy parser and checks the invariants of every policy it
// accepts.

#include <cstddef>
#include <cstdint>
#include <string_view>

#include <packguard/core/finding.hpp>
#include <packguard/rules/policy_loader.hpp>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace packguard::rules;
  const std::string_view text(reinterpret_cast<const char*>(data), size);  // NOLINT
  const auto policy = parse_policy(text, "fuzz.toml");
  if (!policy) {
    // Errors must always carry a policy/parse category, never be "clean".
    if (policy.error().category() != packguard::ErrorCategory::Policy) {
      __builtin_trap();
    }
    return 0;
  }
  const Limits& l = policy->limits;
  if (!kMaxExtractedBytesBounds.contains(l.max_extracted_bytes) ||
      !kMaxCompressionRatioBounds.contains(l.max_compression_ratio) ||
      !kWorkerTimeoutSecBounds.contains(l.worker_timeout_sec) ||
      !kMaxMemoryMbBounds.contains(l.max_memory_mb)) {
    __builtin_trap();
  }
  if (!is_valid_user_name(policy->sandbox.worker_user) || policy->sandbox.worker_user == "root") {
    __builtin_trap();
  }
  if (policy->allowlist.size() > kMaxAllowlistEntries) {
    __builtin_trap();
  }
  for (const AllowlistEntry& e : policy->allowlist) {
    if (!packguard::is_valid_rule_id(e.rule_id) || e.reason.empty() ||
        e.reason.size() > kMaxReasonLength ||
        (e.package_name.has_value() && !is_valid_package_name(*e.package_name))) {
      __builtin_trap();
    }
  }
  return 0;
}
