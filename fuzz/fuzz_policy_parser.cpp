// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Fuzzes the TOML policy parser and checks the invariants of every policy it
// accepts. Phase 5A: the same text is also parsed as a standalone allowlist
// file and merged into the policy (bounded, duplicate-free).

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

#include <packguard/core/finding.hpp>
#include <packguard/rules/policy_loader.hpp>

namespace {

void check_entries(const std::vector<packguard::rules::AllowlistEntry>& entries) {
  using namespace packguard::rules;
  if (entries.size() > kMaxAllowlistEntries) {
    __builtin_trap();
  }
  for (const AllowlistEntry& e : entries) {
    if (!packguard::is_valid_rule_id(e.rule_id) || e.reason.empty() ||
        e.reason.size() > kMaxReasonLength ||
        (e.package_name.has_value() && !is_valid_package_name(*e.package_name))) {
      __builtin_trap();
    }
  }
}

void check_allowlist_file(std::string_view text) {
  using namespace packguard::rules;
  auto entries = parse_allowlist_file(text, "fuzz-allowlist.toml");
  if (!entries) {
    if (entries.error().category() != packguard::ErrorCategory::Policy) {
      __builtin_trap();
    }
    return;
  }
  check_entries(*entries);
  // Merging the file into a policy that already holds the same entries must
  // fail (duplicates) unless the file is empty; merging into an empty policy
  // must succeed and keep every entry.
  Policy empty;
  const std::size_t n = entries->size();
  if (!merge_allowlist(empty, *entries, "fuzz-allowlist.toml") || empty.allowlist.size() != n) {
    __builtin_trap();
  }
  const bool again = merge_allowlist(empty, *entries, "fuzz-allowlist.toml").has_value();
  if (again != (n == 0)) {
    __builtin_trap();
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace packguard::rules;
  const std::string_view text(reinterpret_cast<const char*>(data), size);  // NOLINT
  check_allowlist_file(text);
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
  check_entries(policy->allowlist);
  return 0;
}
