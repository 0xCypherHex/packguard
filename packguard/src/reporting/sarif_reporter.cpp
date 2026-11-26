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

json run_skeleton(const json& rule_list) {
  return json{{"tool", json{{"driver", driver_object(rule_list)}}},
              {"originalUriBaseIds",
               json{{std::string(kPackageRootBase),
                     json{{"description", json{{"text", "Root of the scanned package"}}}}}}}};
}

json target_artifact(const TargetInfo& t) {
  json artifact{{"location", json{{"uri", percent_encode_path(t.path)}}},
                {"properties", json{{"kind", std::string(to_string(t.kind))}}}};
  if (t.sha256.has_value()) {
    artifact["hashes"] = json{{"sha-256", t.sha256->to_hex()}};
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

    json physical{{"artifactLocation", json{{"uri", percent_encode_path(f.artifact_path)},
                                            {"uriBaseId", std::string(kPackageRootBase)}}}};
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

  json run = run_skeleton(rule_list);
  run["artifacts"] = json::array({target_artifact(report.target)});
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
