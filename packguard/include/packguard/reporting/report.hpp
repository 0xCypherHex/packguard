// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Format-independent report model shared by all reporters.
#pragma once

#include <optional>
#include <string>

#include <packguard/core/artifact.hpp>
#include <packguard/core/exit_codes.hpp>
#include <packguard/core/result.hpp>
#include <packguard/core/sha256.hpp>
#include <packguard/rules/scorer.hpp>

namespace packguard::reporting {

struct TargetInfo {
  std::string path;
  ArtifactKind kind{ArtifactKind::DebPackage};
  std::optional<Sha256Digest> sha256;
  std::optional<std::string> baseline_path;  // diff only
  std::optional<Sha256Digest> baseline_sha256;
  std::optional<std::string> package_name;  // as reported by the analyzer
};

struct ScanReport {
  TargetInfo target;
  std::string policy_source;
  rules::Assessment assessment;
};

struct ErrorReport {
  Error error;
  std::optional<TargetInfo> target;
  std::string policy_source;

  [[nodiscard]] ExitCode exit_code() const noexcept { return exit_code_for(error); }
};

}  // namespace packguard::reporting
