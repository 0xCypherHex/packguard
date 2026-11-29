// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <map>

#include <packguard/reporting/json_reporter.hpp>
#include <packguard/reporting/sarif_reporter.hpp>
#include <packguard/version.hpp>

namespace packguard::reporting {

namespace {

using nlohmann::json;

constexpr std::string_view kPackageRootBase = "PACKAGEROOT";
// Phase 4C: resolved findings of a diff point into the baseline package.
constexpr std::string_view kBaselineRootBase = "BASELINEROOT";

// SARIF 2.1.0 result.baselineState (3.27.24) for a diff finding.
std::string_view baseline_state(rules::DeltaKind kind) noexcept {
  switch (kind) {
    case rules::DeltaKind::Added:
      return "new";
    case rules::DeltaKind::Escalated:
      return "updated";
    case rules::DeltaKind::Unchanged:
      return "unchanged";
    case rules::DeltaKind::Resolved:
      return "absent";
  }
  return "new";
}

std::string_view sarif_level(Severity s) noexcept {
  switch (s) {
    case Severity::Critical:
    case Severity::High:
      return "error";
    case Severity::Medium:
      return "warning";
    case Severity::Low:
    case Severity::Info:
      return "note";
  }
  return "error";
}

// SARIF "security-severity" (0.0 - 10.0) as understood by code-scanning UIs.
std::string_view security_severity(Severity s) noexcept {
  switch (s) {
    case Severity::Critical:
      return "9.5";
    case Severity::High:
      return "8.0";
    case Severity::Medium:
      return "5.5";
    case Severity::Low:
      return "3.0";
    case Severity::Info:
      return "0.0";
  }
  return "9.5";
}

json driver_object(const json& rule_list) {
  return json{
      {"name", "PackGuard"}, {"semanticVersion", std::string(kVersion)}, {"rules", rule_list}};
}

json run_skeleton(const json& rule_list, bool diff = false) {
  json bases{{std::string(kPackageRootBase),
              json{{"description", json{{"text", diff ? "Root of the candidate (new) package"
                                                      : "Root of the scanned package"}}}}}};
  if (diff) {
    bases[std::string(kBaselineRootBase)] =
        json{{"description", json{{"text", "Root of the baseline (old) package"}}}};
  }
  return json{{"tool", json{{"driver", driver_object(rule_list)}}},
              {"originalUriBaseIds", std::move(bases)}};
}

json target_artifact(const TargetInfo& t) {
  json artifact{{"location", json{{"uri", percent_encode_path(t.path)}}},
                {"properties", json{{"kind", std::string(to_string(t.kind))}}}};
  if (t.sha256.has_value()) {
    artifact["hashes"] = json{{"sha-256", t.sha256->to_hex()}};
  }
  return artifact;
}

// Phase 4C: the baseline package of a diff, as a second artifact.
json baseline_artifact(const TargetInfo& t) {
  json artifact{{"location", json{{"uri", percent_encode_path(t.baseline_path.value_or(""))}}},
                {"properties", json{{"kind", "baseline"}}}};
  if (t.baseline_sha256.has_value()) {
    artifact["hashes"] = json{{"sha-256", t.baseline_sha256->to_hex()}};
  }
  return artifact;
}

}  // namespace

std::string percent_encode_path(std::string_view path) {
  static constexpr std::string_view kHex = "0123456789ABCDEF";
  std::string out;
  out.reserve(path.size());
  for (const char c : path) {
    const auto u = static_cast<unsigned char>(c);
    const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                            (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' ||
                            c == '~' || c == '/';
    if (unreserved) {
      out.push_back(c);
    } else {
      out.push_back('%');
      out.push_back(kHex[u >> 4U]);
      out.push_back(kHex[u & 0x0FU]);
    }
  }
  return out;
}

json build_sarif(const ScanReport& report) {
  const rules::Assessment& a = report.assessment;

  // Rules are emitted in first-seen order (findings are already sorted).
  std::map<std::string, std::size_t> rule_index;
  json rule_list = json::array();
  json results = json::array();

  for (const rules::ScoredFinding& sf : a.findings) {
    const Finding& f = sf.finding;
    auto [it, inserted] = rule_index.try_emplace(f.rule_id, rule_index.size());
    if (inserted) {
      rule_list.push_back(json{
          {"id", f.rule_id},
          {"defaultConfiguration", json{{"level", std::string(sarif_level(f.severity))}}},
          {"properties",
           json{{"category", std::string(to_string(f.category))},
                {"security-severity", std::string(security_severity(f.severity))},
                {"tags", json::array({"security", std::string(to_string(f.category))})}}},
      });
    }

    std::string text = f.rationale;
    if (!f.evidence.empty()) {
      text += " Evidence: " + f.evidence;
    }

    const bool resolved =
        sf.delta.has_value() && sf.delta->kind == rules::DeltaKind::Resolved;
    json physical{{"artifactLocation",
                   json{{"uri", percent_encode_path(f.artifact_path)},
                        {"uriBaseId",
                         std::string(resolved ? kBaselineRootBase : kPackageRootBase)}}}};
    if (f.location.has_value()) {
      json region{{"startLine", f.location->line}};
      if (f.location->column != 0) {
        region["startColumn"] = f.location->column;
      }
      physical["region"] = region;
    }

    json result{
        {"ruleId", f.rule_id},
        {"ruleIndex", it->second},
        {"level", std::string(sarif_level(f.severity))},
        {"message", json{{"text", text}}},
        {"locations", json::array({json{{"physicalLocation", physical}}})},
        {"properties", json{{"severity", std::string(to_string(f.severity))},
                            {"confidence", std::string(to_string(f.confidence))},
                            {"score_contribution", sf.score_contribution},
                            {"artifact_sha256", f.artifact_sha256.to_hex()},
                            {"remediation", f.remediation}}},
    };
    if (sf.delta.has_value()) {
      result["baselineState"] = std::string(baseline_state(sf.delta->kind));
      result["properties"]["delta"] = std::string(rules::to_string(sf.delta->kind));
      if (sf.delta->baseline_severity.has_value()) {
        result["properties"]["baseline_severity"] =
            std::string(to_string(*sf.delta->baseline_severity));
      }
      if (resolved) {
        // The check passes in the candidate (SARIF 3.27.9/3.27.10: a result
        // that is not a failure has level "none").
        result["kind"] = "pass";
        result["level"] = "none";
      }
    }
    if (sf.suppression.has_value()) {
      result["suppressions"] = json::array({json{
          {"kind", "external"},
          {"status", "accepted"},
          {"justification", sf.suppression->reason},
          {"properties", json{{"allowlist_index", sf.suppression->allowlist_index}}},
      }});
    }
    results.push_back(std::move(result));
  }

  const bool is_diff = report.diff.has_value();
  json run = run_skeleton(rule_list, is_diff);
  run["artifacts"] = json::array({target_artifact(report.target)});
  if (is_diff) {
    run["artifacts"].push_back(baseline_artifact(report.target));
  }
  run["invocations"] =
      json::array({json{{"executionSuccessful", true}, {"exitCode", to_int(a.exit_code)}}});
  run["results"] = std::move(results);
  run["properties"] =
      json{{"packguard", json{{"verdict", std::string(to_string(a.verdict))},
                              {"prompt_escalated", a.prompt_escalated},
                              {"risk_score", a.risk_score},
                              {"profile", std::string(to_string(a.profile))},
                              {"policy_source", report.policy_source},
                              {"max_severity", a.max_severity.has_value()
                                                   ? json(std::string(to_string(*a.max_severity)))
                                                   : json(nullptr)}}}};
  if (is_diff) {
    // The verdict, risk score and exit code above cover only the findings
    // the candidate introduces (baselineState "new" or "updated").
    run["properties"]["packguard"]["diff"] = build_diff_json(*report.diff);
    run["automationDetails"] = json{{"id", "packguard/diff/"}};
  }

  return json{{"$schema", std::string(kSarifSchemaUri)},
              {"version", std::string(kSarifVersion)},
              {"runs", json::array({std::move(run)})}};
}

json build_sarif(const ErrorReport& report) {
  json run = run_skeleton(json::array());
  if (report.target.has_value()) {
    run["artifacts"] = json::array({target_artifact(*report.target)});
  }
  run["invocations"] = json::array({json{
      {"executionSuccessful", false},
      {"exitCode", to_int(report.exit_code())},
      {"toolExecutionNotifications",
       json::array({json{
           {"level", "error"},
           {"message", json{{"text", report.error.message}}},
           {"descriptor", json{{"id", std::string(to_string(report.error.code))}}},
           {"properties", json{{"category", std::string(to_string(report.error.category()))}}}}})},
  }});
  run["results"] = json::array();
  return json{{"$schema", std::string(kSarifSchemaUri)},
              {"version", std::string(kSarifVersion)},
              {"runs", json::array({std::move(run)})}};
}

std::string render_sarif(const ScanReport& report) {
  return dump_json(build_sarif(report));
}
std::string render_sarif(const ErrorReport& report) {
  return dump_json(build_sarif(report));
}

}  // namespace packguard::reporting
