// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <string>
#include <string_view>
#include <system_error>

#include <packguard/core/result.hpp>

namespace packguard {

ErrorCategory category_of(ErrorCode code) noexcept {
  switch (code) {
    case ErrorCode::CliUsage:
    case ErrorCode::CliInvalidArgument:
    case ErrorCode::CliUnsupportedArtifact:
      return ErrorCategory::Cli;
    case ErrorCode::IoNotFound:
    case ErrorCode::IoPermissionDenied:
    case ErrorCode::IoOpenFailed:
    case ErrorCode::IoReadFailed:
    case ErrorCode::IoWriteFailed:
    case ErrorCode::IoNotRegularFile:
    case ErrorCode::IoTooLarge:
      return ErrorCategory::Io;
    case ErrorCode::PolicyParseError:
    case ErrorCode::PolicyInvalidValue:
    case ErrorCode::PolicyUnknownKey:
    case ErrorCode::PolicyInsecurePermissions:
      return ErrorCategory::Policy;
    case ErrorCode::SandboxUserNotFound:
    case ErrorCode::SandboxPrivDropFailed:
    case ErrorCode::SandboxVerificationFailed:
    case ErrorCode::SandboxSetupFailed:
    case ErrorCode::SandboxWorkerCrashed:
    case ErrorCode::SandboxInterrupted:
      return ErrorCategory::Sandbox;
    case ErrorCode::ContainerMalformed:
    case ErrorCode::ContainerUnsupported:
    case ErrorCode::ContainerDecompressionBomb:
    case ErrorCode::ContainerLimitExceeded:
      return ErrorCategory::Container;
    case ErrorCode::TimeoutExpired:
      return ErrorCategory::Timeout;
    case ErrorCode::InternalCrypto:
    case ErrorCode::InternalInvariant:
    case ErrorCode::InternalProtocol:
    case ErrorCode::InternalAnalyzerUnavailable:
      return ErrorCategory::Internal;
  }
  // Out-of-range enumerator values (memory corruption, bad casts) are
  // classified as internal errors so that callers fail closed.
  return ErrorCategory::Internal;
}

std::string_view to_string(ErrorCode code) noexcept {
  switch (code) {
    case ErrorCode::CliUsage:
      return "cli_usage";
    case ErrorCode::CliInvalidArgument:
      return "cli_invalid_argument";
    case ErrorCode::CliUnsupportedArtifact:
      return "cli_unsupported_artifact";
    case ErrorCode::IoNotFound:
      return "io_not_found";
    case ErrorCode::IoPermissionDenied:
      return "io_permission_denied";
    case ErrorCode::IoOpenFailed:
      return "io_open_failed";
    case ErrorCode::IoReadFailed:
      return "io_read_failed";
    case ErrorCode::IoWriteFailed:
      return "io_write_failed";
    case ErrorCode::IoNotRegularFile:
      return "io_not_regular_file";
    case ErrorCode::IoTooLarge:
      return "io_too_large";
    case ErrorCode::PolicyParseError:
      return "policy_parse_error";
    case ErrorCode::PolicyInvalidValue:
      return "policy_invalid_value";
    case ErrorCode::PolicyUnknownKey:
      return "policy_unknown_key";
    case ErrorCode::PolicyInsecurePermissions:
      return "policy_insecure_permissions";
    case ErrorCode::SandboxUserNotFound:
      return "sandbox_user_not_found";
    case ErrorCode::SandboxPrivDropFailed:
      return "sandbox_privdrop_failed";
    case ErrorCode::SandboxVerificationFailed:
      return "sandbox_verification_failed";
    case ErrorCode::SandboxSetupFailed:
      return "sandbox_setup_failed";
    case ErrorCode::SandboxWorkerCrashed:
      return "sandbox_worker_crashed";
    case ErrorCode::SandboxInterrupted:
      return "sandbox_interrupted";
    case ErrorCode::ContainerMalformed:
      return "container_malformed";
    case ErrorCode::ContainerUnsupported:
      return "container_unsupported";
    case ErrorCode::ContainerDecompressionBomb:
      return "container_decompression_bomb";
    case ErrorCode::ContainerLimitExceeded:
      return "container_limit_exceeded";
    case ErrorCode::TimeoutExpired:
      return "timeout_expired";
    case ErrorCode::InternalCrypto:
      return "internal_crypto";
    case ErrorCode::InternalInvariant:
      return "internal_invariant";
    case ErrorCode::InternalProtocol:
      return "internal_protocol";
    case ErrorCode::InternalAnalyzerUnavailable:
      return "internal_analyzer_unavailable";
  }
  return "internal_unknown_error_code";
}

std::string_view to_string(ErrorCategory category) noexcept {
  switch (category) {
    case ErrorCategory::Cli:
      return "cli";
    case ErrorCategory::Io:
      return "io";
    case ErrorCategory::Policy:
      return "policy";
    case ErrorCategory::Sandbox:
      return "sandbox";
    case ErrorCategory::Container:
      return "container";
    case ErrorCategory::Timeout:
      return "timeout";
    case ErrorCategory::Internal:
      return "internal";
  }
  return "internal";
}

std::string Error::describe() const {
  std::string out{to_string(code)};
  if (!message.empty()) {
    out += ": ";
    out += message;
  }
  return out;
}

Error Error::from_errno(ErrorCode error_code, std::string_view what, int err) {
  std::string msg{what};
  msg += ": ";
  msg += std::system_category().message(err);
  return Error{error_code, std::move(msg)};
}

}  // namespace packguard
