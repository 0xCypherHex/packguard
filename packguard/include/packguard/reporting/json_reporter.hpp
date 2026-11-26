// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Machine-readable JSON report, schema_version "1.0"
// (schema/report-1.0.schema.json). Adding optional fields is a minor schema
// change; renaming/removing fields or changing types requires a new major.
#pragma once

#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include <packguard/reporting/report.hpp>

namespace packguard::reporting {

inline constexpr std::string_view kJsonSchemaVersion = "1.0";

[[nodiscard]] nlohmann::json build_json(const ScanReport& report);
[[nodiscard]] nlohmann::json build_json(const ErrorReport& report);

// Serialises with 2-space indentation. Invalid UTF-8 coming from hostile
// packages is replaced with U+FFFD instead of aborting the report.
[[nodiscard]] std::string render_json(const ScanReport& report);
[[nodiscard]] std::string render_json(const ErrorReport& report);

// Shared helper (also used by the SARIF reporter).
[[nodiscard]] std::string dump_json(const nlohmann::json& document);

}  // namespace packguard::reporting
