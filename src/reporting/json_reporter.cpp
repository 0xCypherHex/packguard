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

json optional_severity(const std::optional<Severity>& s) {
  return s.has_value() ? json(std::string(to_string(*s))) : json(nullptr);
}

json location_object(const std::optional<SourceLocation>& l) {
  if (!l.has_value()) {
    return nullptr;
  }
  return json{{"line", l->line}, {"column", l->column}};
}

json delta_object(const rules::FindingDelta& d) {
  return json{
      {"kind", std::string(rules::to_string(d.kind))},
      {"baseline_severity", optional_severity(d.baseline_severity)},
      {"baseline_sha256", optional_digest(d.baseline_sha256)},
      {"baseline_location", location_object(d.baseline_location)},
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

// --- Phase 4C: diff reports -------------------------------------------------------------

std::string mode_text(std::uint32_t mode) {
  std::string out(4, '0');
  for (int i = 3; i >= 0; --i) {
    out[static_cast<std::size_t>(i)] = static_cast<char>('0' + (mode & 07U));
    mode >>= 3U;
  }
  return out;
}

json optional_mode(const std::optional<std::uint32_t>& m) {
  return m.has_value() ? json(mode_text(*m)) : json(nullptr);
}

json metadata_side(const std::optional<std::string>& name, const std::optional<std::string>& version,
                   const std::optional<std::string>& architecture) {
  return json{{"name", optional_string(name)},
              {"version", optional_string(version)},
              {"architecture", optional_string(architecture)}};
}

template <typename T, typename F>
json bounded(const diff::BoundedList<T>& list, F&& item) {
  json items = json::array();
  for (const T& t : list.items) {
    items.push_back(item(t));
  }
  return json{{"items", std::move(items)}, {"omitted", list.omitted}};
}

json weakness_list(std::uint32_t bits) {
  json out = json::array();
  for (const std::string_view w : analyzers::elf_weakness_names(bits)) {
    out.push_back(std::string(w));
  }
  return out;
}

json optional_analyzer(const std::optional<analyzers::ScriptAnalyzer>& a) {
  return a.has_value() ? json(std::string(analyzers::to_string(*a))) : json(nullptr);
}

json diff_object(const DiffReport& d) {
  const diff::MetadataDelta& md = d.metadata;
  json relations = json::array();
  for (const diff::RelationDelta& r : md.relations) {
    relations.push_back(json{{"field", std::string(ingestion::to_string(r.field))},
                             {"added", r.added},
                             {"removed", r.removed}});
  }
  const diff::AttackSurfaceDelta& a = d.surface;
  json surface{
      {"entries", json{{"baseline", a.entries.baseline},
                       {"candidate", a.entries.candidate},
                       {"added", a.entries.added},
                       {"removed", a.entries.removed},
                       {"modified", a.entries.modified}}},
      {"scripts", bounded(a.scripts,
                          [](const diff::ScriptChange& c) {
                            return json{{"path", c.path},
                                        {"change", std::string(diff::to_string(c.change))},
                                        {"baseline_sha256", optional_digest(c.baseline_sha256)},
                                        {"candidate_sha256", optional_digest(c.candidate_sha256)},
                                        {"baseline_analyzer", optional_analyzer(c.baseline_analyzer)},
                                        {"candidate_analyzer",
                                         optional_analyzer(c.candidate_analyzer)}};
                          })},
      {"privileged", bounded(a.privileged,
                             [](const diff::PrivilegeChange& c) {
                               return json{{"path", c.path},
                                           {"new_entry", c.new_entry},
                                           {"baseline_mode", optional_mode(c.baseline_mode)},
                                           {"candidate_mode", mode_text(c.candidate_mode)},
                                           {"uid", c.uid},
                                           {"gid", c.gid},
                                           {"privilege", c.privilege},
                                           {"baseline_privilege",
                                            optional_string(c.baseline_privilege)}};
                             })},
      {"world_writable",
       bounded(a.world_writable,
               [](const diff::WritableChange& c) {
                 return json{{"path", c.path},
                             {"type", std::string(ingestion::to_string(c.type))},
                             {"new_entry", c.new_entry},
                             {"baseline_mode", optional_mode(c.baseline_mode)},
                             {"candidate_mode", mode_text(c.candidate_mode)}};
               })},
      {"persistence", bounded(a.persistence,
                              [](const diff::PersistenceChange& c) {
                                return json{{"path", c.path},
                                            {"mechanism", c.mechanism},
                                            {"change", std::string(diff::to_string(c.change))},
                                            {"type", std::string(ingestion::to_string(c.type))},
                                            {"sha256", optional_digest(c.candidate_sha256)},
                                            {"link_target", c.link_target.empty()
                                                                ? json(nullptr)
                                                                : json(c.link_target)}};
                              })},
      {"elf_regressions",
       bounded(a.elf_regressions,
               [](const diff::ElfRegression& r) {
                 return json{{"path", r.path},
                             {"lost", r.lost},
                             {"baseline_kind", std::string(analyzers::to_string(r.baseline_kind))},
                             {"candidate_kind", std::string(analyzers::to_string(r.candidate_kind))},
                             {"baseline_sha256", r.baseline_sha256.to_hex()},
                             {"candidate_sha256", r.candidate_sha256.to_hex()},
                             {"privileged", r.privileged},
                             {"severity", std::string(to_string(r.severity))}};
               })},
      {"elf_objects", bounded(a.elf_objects,
                              [](const diff::ElfChange& c) {
                                return json{{"path", c.path},
                                            {"change", std::string(diff::to_string(c.change))},
                                            {"kind", std::string(analyzers::to_string(c.kind))},
                                            {"weaknesses", weakness_list(c.weaknesses)},
                                            {"baseline_sha256", optional_digest(c.baseline_sha256)},
                                            {"candidate_sha256",
                                             optional_digest(c.candidate_sha256)}};
                              })},
  };
  return json{
      {"identical", d.identical},
      {"delta_counts", json{{"added", d.counts.added},
                            {"escalated", d.counts.escalated},
                            {"unchanged", d.counts.unchanged},
                            {"resolved", d.counts.resolved},
                            {"suppressed", d.counts.suppressed}}},
      {"diff_findings_omitted", d.diff_findings_omitted},
      {"metadata",
       json{{"baseline", metadata_side(md.baseline_name, md.baseline_version,
                                       md.baseline_architecture)},
            {"candidate", metadata_side(md.candidate_name, md.candidate_version,
                                        md.candidate_architecture)},
            {"version_order", std::string(diff::to_string(md.order))},
            {"relations", std::move(relations)},
            {"relations_truncated", md.relations_truncated}}},
      {"attack_surface", std::move(surface)},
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
    json f = finding_object(sf);
    if (report.diff.has_value()) {
      f["delta"] = delta_object(sf.delta.value_or(rules::FindingDelta{}));
    }
    findings.push_back(std::move(f));
  }
  json doc{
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
  if (report.diff.has_value()) {
    doc["diff"] = diff_object(*report.diff);
  }
  return doc;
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

json build_diff_json(const DiffReport& report) {
  return diff_object(report);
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
