// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/rules/allowlist.hpp>
#include <packguard/rules/scorer.hpp>

#include "test_support.hpp"

using packguard::Confidence;
using packguard::Severity;
using packguard::rules::AllowlistEntry;
using packguard::rules::find_allowlist_match;
using packguard::test::digest_of;
using packguard::test::make_finding;

namespace {

AllowlistEntry entry(std::string rule, std::string_view content,
                     std::optional<std::string> package = std::nullopt) {
  return AllowlistEntry{std::move(rule), digest_of(content), std::move(package), "reviewed"};
}

}  // namespace

TEST_CASE("Allowlist requires both rule_id and sha256 to match", "[allowlist]") {
  const auto finding = make_finding("PG-SCRIPT-001", Severity::High, Confidence::High, 1.0, "v1");
  const std::vector<AllowlistEntry> entries = {
      entry("PG-SCRIPT-002", "v1"),  // right hash, wrong rule
      entry("PG-SCRIPT-001", "v2"),  // right rule, wrong hash
      entry("PG-SCRIPT-001", "v1"),  // both match
  };
  const auto match = find_allowlist_match(entries, finding, std::nullopt);
  REQUIRE(match.has_value());
  CHECK(*match == 2);
}

TEST_CASE("Allowlist exception is invalidated when the artifact changes", "[allowlist]") {
  const std::vector<AllowlistEntry> entries = {entry("PG-SCRIPT-001", "postinst v1")};
  const auto original =
      make_finding("PG-SCRIPT-001", Severity::High, Confidence::High, 1.0, "postinst v1");
  const auto tampered = make_finding("PG-SCRIPT-001", Severity::High, Confidence::High, 1.0,
                                     "postinst v1 ");  // one extra byte
  CHECK(find_allowlist_match(entries, original, std::nullopt).has_value());
  CHECK_FALSE(find_allowlist_match(entries, tampered, std::nullopt).has_value());
}

TEST_CASE("Hashes differing in a single bit never match", "[allowlist]") {
  auto e = entry("PG-ELF-001", "binary");
  auto bytes = e.sha256.bytes();
  for (std::size_t byte = 0; byte < bytes.size(); byte += 7) {
    for (unsigned bit = 0; bit < 8; bit += 3) {
      auto flipped = bytes;
      flipped[byte] = static_cast<std::uint8_t>(flipped[byte] ^ (1U << bit));
      auto finding = make_finding("PG-ELF-001", Severity::Medium);
      finding.artifact_sha256 = packguard::Sha256Digest{flipped};
      const std::vector<AllowlistEntry> entries = {e};
      CHECK_FALSE(find_allowlist_match(entries, finding, std::nullopt).has_value());
    }
  }
}

TEST_CASE("Rule ids match case-sensitively and exactly", "[allowlist]") {
  const std::vector<AllowlistEntry> entries = {entry("PG-SCRIPT-001", "a")};
  CHECK_FALSE(find_allowlist_match(
                  entries,
                  make_finding("PG-SCRIPT-0010", Severity::Low, Confidence::High, 1.0, "a"),
                  std::nullopt)
                  .has_value());
  CHECK_FALSE(find_allowlist_match(
                  entries, make_finding("PG-SCRIPT-00", Severity::Low, Confidence::High, 1.0, "a"),
                  std::nullopt)
                  .has_value());
}

TEST_CASE("Package-scoped entries require a matching package name", "[allowlist]") {
  const std::vector<AllowlistEntry> entries = {entry("PG-SCRIPT-001", "a", "vendor-agent")};
  const auto f = make_finding("PG-SCRIPT-001", Severity::High, Confidence::High, 1.0, "a");
  CHECK(find_allowlist_match(entries, f, std::string_view{"vendor-agent"}).has_value());
  CHECK_FALSE(find_allowlist_match(entries, f, std::string_view{"other"}).has_value());
  // Unknown package name: fail closed, the scoped entry does not apply.
  CHECK_FALSE(find_allowlist_match(entries, f, std::nullopt).has_value());
}

TEST_CASE("Suppressed findings stay in the report with their reason", "[allowlist][scorer]") {
  packguard::rules::Policy policy;
  policy.allowlist = {entry("PG-SCRIPT-001", "a")};
  policy.allowlist[0].reason = "vendor licence fetch, TICKET-9";

  std::vector<packguard::Finding> findings = {
      make_finding("PG-SCRIPT-001", Severity::Critical, Confidence::High, 1.0, "a"),
      make_finding("PG-SCRIPT-001", Severity::Critical, Confidence::High, 1.0, "b"),
  };
  const auto a = packguard::rules::assess(findings, policy, {});
  REQUIRE(a.has_value());
  REQUIRE(a->findings.size() == 2);
  CHECK(a->counts.suppressed == 1);
  CHECK(a->counts.of(Severity::Critical) == 1);
  // Unsuppressed first.
  CHECK_FALSE(a->findings[0].suppressed());
  REQUIRE(a->findings[1].suppressed());
  CHECK(a->findings[1].suppression->allowlist_index == 0);
  CHECK(a->findings[1].suppression->reason == "vendor licence fetch, TICKET-9");
  CHECK(a->findings[1].score_contribution == 80);  // still computed for audit
  CHECK(a->risk_score == 80);                      // but not counted
  CHECK(a->exit_code == packguard::ExitCode::Critical);
}
