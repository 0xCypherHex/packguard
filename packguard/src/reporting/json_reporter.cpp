// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <packguard/reporting/json_reporter.hpp>
#include <packguard/version.hpp>

namespace packguard::reporting {

namespace {

using nlohmann::json;

json tool_object() {
  return json{{"name", std::string(kToolName)}, {"version", std::string(kVersion)}};
}

json optional_digest(const std::optional<Sha256Digest>& d) {
  return d.has_value() ? json(d->to_hex()) : json(nullptr);
}

json optional_string(const std::optional<std::string>& s) {
  return s.has_value() ? json(*s) : json(nullptr);
}

json target_object(const TargetInfo& t) {
  return json{
      {"path", t.path},
      {"kind", std::string(to_string(t.kind))},
      {"sha256", optional_digest(t.sha256)},
      {"baseline_path", optional_string(t.baseline_path)},
      {"baseline_sha256", optional_digest(t.baseline_sha256)},
      {"package_name", optional_string(t.package_name)},
  };
}

json finding_object(const rules::ScoredFinding& sf) {
  const Finding& f = sf.finding;
  json location = nullptr;
  if (f.location.has_value()) {
    location = json{{"line", f.location->line}, {"column", f.location->column}};
  }
  json suppression = nullptr;
  if (sf.suppression.has_value()) {
    suppression = json{{"allowlist_index", sf.suppression->allowlist_index},
                       {"reason", sf.suppression->reason}};
  }
  return json{
      {"rule_id", f.rule_id},
      {"category", std::string(to_string(f.category))},
      {"severity", std::string(to_string(f.severity))},
      {"confidence", std::string(to_string(f.confidence))},
      {"score_weight", f.score_weight},
      {"score_contribution", sf.score_contribution},
      {"artifact_path", f.artifact_path},
      {"location", location},
      {"evidence", f.evidence},
      {"rationale", f.rationale},
      {"remediation", f.remediation},
      {"artifact_sha256", f.artifact_sha256.to_hex()},
      {"suppressed", sf.suppressed()},
      {"suppression", suppression},
  };
}

}  // namespace

json build_json(const ScanReport& report) {
  const rules::Assessment& a = report.assessment;
  json counts = json::object();
  for (const Severity s :
       {Severity::Info, Severity::Low, Severity::Medium, Severity::High, Severity::Critical}) {
    counts[std::string(to_string(s))] = a.counts.of(s);
  }
  json findings = json::array();
  for (const rules::ScoredFinding& sf : a.findings) {
    findings.push_back(finding_object(sf));
  }
  return json{
      {"schema_version", std::string(kJsonSchemaVersion)},
      {"tool", tool_object()},
      {"status", "completed"},
      {"exit_code", to_int(a.exit_code)},
      {"target", target_object(report.target)},
      {"policy",
       json{{"source", report.policy_source}, {"profile", std::string(to_string(a.profile))}}},
      {"summary",
       json{
           {"verdict", std::string(to_string(a.verdict))},
           {"prompt_escalated", a.prompt_escalated},
           {"risk_score", a.risk_score},
           {"max_severity", a.max_severity.has_value()
                                ? json(std::string(to_string(*a.max_severity)))
                                : json(nullptr)},
           {"counts", counts},
           {"suppressed", a.counts.suppressed},
           {"total_findings", a.findings.size()},
       }},
      {"findings", findings},
  };
}

json build_json(const ErrorReport& report) {
  return json{
      {"schema_version", std::string(kJsonSchemaVersion)},
      {"tool", tool_object()},
      {"status", "error"},
      {"exit_code", to_int(report.exit_code())},
      {"target", report.target.has_value() ? target_object(*report.target) : json(nullptr)},
      {"policy_source", report.policy_source.empty() ? json(nullptr) : json(report.policy_source)},
      {"error",
       json{
           {"code", std::string(to_string(report.error.code))},
           {"category", std::string(to_string(report.error.category()))},
           {"message", report.error.message},
       }},
  };
}

std::string dump_json(const json& document) {
  std::string out = document.dump(2, ' ', false, json::error_handler_t::replace);
  out.push_back('\n');
  return out;
}

std::string render_json(const ScanReport& report) {
  return dump_json(build_json(report));
}
std::string render_json(const ErrorReport& report) {
  return dump_json(build_json(report));
}

}  // namespace packguard::reporting
