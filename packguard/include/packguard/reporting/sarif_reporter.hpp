// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// SARIF 2.1.0 output for code-scanning dashboards and CI integrations.
#pragma once

#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include <packguard/reporting/report.hpp>

namespace packguard::reporting {

inline constexpr std::string_view kSarifVersion = "2.1.0";
inline constexpr std::string_view kSarifSchemaUri = "https://json.schemastore.org/sarif-2.1.0.json";

[[nodiscard]] nlohmann::json build_sarif(const ScanReport& report);
[[nodiscard]] nlohmann::json build_sarif(const ErrorReport& report);

[[nodiscard]] std::string render_sarif(const ScanReport& report);
[[nodiscard]] std::string render_sarif(const ErrorReport& report);

// RFC 3986 percent-encoding of a relative path ('/' kept, unreserved kept).
[[nodiscard]] std::string percent_encode_path(std::string_view path);

}  // namespace packguard::reporting
