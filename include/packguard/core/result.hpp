// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// packguard::Result<T, E> — a strongly typed success-or-error carrier modelled
// on the subset of C++23 std::expected that PackGuard needs. Accessing the
// wrong alternative throws BadResultAccess (it is never undefined behaviour).
#pragma once

#include <concepts>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>

namespace packguard {

// ---------------------------------------------------------------------------
// Error taxonomy
// ---------------------------------------------------------------------------

enum class ErrorCategory : std::uint8_t {
  Cli,        // bad invocation / unsupported input selected by the user
  Io,         // filesystem and stream failures
  Policy,     // policy file missing, malformed, insecure or invalid
  Sandbox,    // privilege drop / isolation failures
  Container,  // hostile or malformed package containers
  Timeout,    // analysis exceeded its wall-clock budget
  Internal,   // invariant violations, crypto failures, protocol errors
};

enum class ErrorCode : std::uint8_t {
  // Cli
  CliUsage,
  CliInvalidArgument,
  CliUnsupportedArtifact,
  // Io
  IoNotFound,
  IoPermissionDenied,
  IoOpenFailed,
  IoReadFailed,
  IoWriteFailed,
  IoNotRegularFile,
  IoTooLarge,
  // Policy
  PolicyParseError,
  PolicyInvalidValue,
  PolicyUnknownKey,
  PolicyInsecurePermissions,
  // Sandbox
  SandboxUserNotFound,
  SandboxPrivDropFailed,
  SandboxVerificationFailed,
  SandboxSetupFailed,    // namespaces / Landlock / seccomp / rlimits could not be applied
  SandboxWorkerCrashed,  // worker died from a signal or exited abnormally
  SandboxInterrupted,    // the scan was cancelled (SIGINT/SIGTERM/SIGHUP)
  // Container
  ContainerMalformed,
  ContainerUnsupported,
  ContainerDecompressionBomb,
  ContainerLimitExceeded,
  // Timeout
  TimeoutExpired,
  // Internal
  InternalCrypto,
  InternalInvariant,
  InternalProtocol,
  InternalAnalyzerUnavailable,
};

[[nodiscard]] ErrorCategory category_of(ErrorCode code) noexcept;
[[nodiscard]] std::string_view to_string(ErrorCode code) noexcept;
[[nodiscard]] std::string_view to_string(ErrorCategory category) noexcept;

struct Error {
  ErrorCode code{ErrorCode::InternalInvariant};
  std::string message;

  [[nodiscard]] ErrorCategory category() const noexcept { return category_of(code); }

  // "<code>: <message>", e.g. "policy_parse_error: policy.toml:3:7: ...".
  [[nodiscard]] std::string describe() const;

  // Builds an error whose message is "<what>: <strerror(err)>".
  [[nodiscard]] static Error from_errno(ErrorCode code, std::string_view what, int err);

  friend bool operator==(const Error&, const Error&) = default;
};

// ---------------------------------------------------------------------------
// Unexpected<E> — tagged error wrapper used to construct a failed Result
// ---------------------------------------------------------------------------

template <typename E>
class Unexpected {
 public:
  template <typename G = E>
    requires(std::constructible_from<E, G &&> && !std::same_as<std::remove_cvref_t<G>, Unexpected>)
  constexpr explicit Unexpected(G&& error) noexcept(std::is_nothrow_constructible_v<E, G&&>)
      : error_(std::forward<G>(error)) {}

  [[nodiscard]] constexpr const E& error() const& noexcept { return error_; }
  [[nodiscard]] constexpr E& error() & noexcept { return error_; }
  [[nodiscard]] constexpr E&& error() && noexcept { return std::move(error_); }

 private:
  E error_;
};

template <typename E>
Unexpected(E) -> Unexpected<E>;

template <typename T>
struct is_unexpected : std::false_type {};
template <typename E>
struct is_unexpected<Unexpected<E>> : std::true_type {};

[[nodiscard]] inline Unexpected<Error> fail(ErrorCode code, std::string message) {
  return Unexpected<Error>(Error{code, std::move(message)});
}

[[nodiscard]] inline Unexpected<Error> fail(Error error) {
  return Unexpected<Error>(std::move(error));
}

class BadResultAccess : public std::logic_error {
 public:
  using std::logic_error::logic_error;
};

template <typename T, typename E = Error>
class Result;

template <typename T>
struct is_result : std::false_type {};
template <typename T, typename E>
struct is_result<Result<T, E>> : std::true_type {};

namespace detail {

template <typename E>
[[noreturn]] void throw_bad_value_access(const E& error) {
  if constexpr (std::is_same_v<E, Error>) {
    throw BadResultAccess("Result::value() called on an error: " + error.describe());
  } else {
    throw BadResultAccess("Result::value() called on an error");
  }
}

[[noreturn]] inline void throw_bad_error_access() {
  throw BadResultAccess("Result::error() called on a success value");
}

}  // namespace detail

// ---------------------------------------------------------------------------
// Result<T, E>
// ---------------------------------------------------------------------------

template <typename T, typename E>
class [[nodiscard]] Result {
  static_assert(!std::is_reference_v<T>, "Result<T&> is not supported");
  static_assert(!is_unexpected<std::remove_cv_t<T>>::value, "T must not be Unexpected");
  static_assert(!std::is_reference_v<E>, "Result<T, E&> is not supported");

 public:
  using value_type = T;
  using error_type = E;

  template <typename U = T>
    requires(std::constructible_from<T, U &&> && !std::same_as<std::remove_cvref_t<U>, Result> &&
             !is_unexpected<std::remove_cvref_t<U>>::value &&
             !std::same_as<std::remove_cvref_t<U>, std::in_place_t>)
  constexpr explicit(!std::is_convertible_v<U&&, T>)
      Result(U&& value) noexcept(std::is_nothrow_constructible_v<T, U&&>)
      : storage_(std::in_place_index<0>, std::forward<U>(value)) {}

  template <typename... Args>
    requires std::constructible_from<T, Args&&...>
  constexpr explicit Result(std::in_place_t, Args&&... args)
      : storage_(std::in_place_index<0>, std::forward<Args>(args)...) {}

  template <typename G>
    requires std::constructible_from<E, const G&>
  constexpr Result(const Unexpected<G>& unexpected)  // NOLINT(google-explicit-constructor)
      : storage_(std::in_place_index<1>, unexpected.error()) {}

  template <typename G>
    requires std::constructible_from<E, G&&>
  constexpr Result(Unexpected<G>&& unexpected)  // NOLINT(google-explicit-constructor)
      : storage_(std::in_place_index<1>, std::move(unexpected).error()) {}

  [[nodiscard]] constexpr bool has_value() const noexcept { return storage_.index() == 0; }
  constexpr explicit operator bool() const noexcept { return has_value(); }

  [[nodiscard]] constexpr T& value() & {
    ensure_value();
    return *std::get_if<0>(&storage_);
  }
  [[nodiscard]] constexpr const T& value() const& {
    ensure_value();
    return *std::get_if<0>(&storage_);
  }
  [[nodiscard]] constexpr T&& value() && {
    ensure_value();
    return std::move(*std::get_if<0>(&storage_));
  }

  [[nodiscard]] constexpr E& error() & {
    ensure_error();
    return *std::get_if<1>(&storage_);
  }
  [[nodiscard]] constexpr const E& error() const& {
    ensure_error();
    return *std::get_if<1>(&storage_);
  }
  [[nodiscard]] constexpr E&& error() && {
    ensure_error();
    return std::move(*std::get_if<1>(&storage_));
  }

  [[nodiscard]] constexpr T& operator*() & { return value(); }
  [[nodiscard]] constexpr const T& operator*() const& { return value(); }
  [[nodiscard]] constexpr T&& operator*() && { return std::move(*this).value(); }
  [[nodiscard]] constexpr T* operator->() { return &value(); }
  [[nodiscard]] constexpr const T* operator->() const { return &value(); }

  template <typename U>
  [[nodiscard]] constexpr T value_or(U&& fallback) const& {
    return has_value() ? *std::get_if<0>(&storage_) : static_cast<T>(std::forward<U>(fallback));
  }
  template <typename U>
  [[nodiscard]] constexpr T value_or(U&& fallback) && {
    return has_value() ? std::move(*std::get_if<0>(&storage_))
                       : static_cast<T>(std::forward<U>(fallback));
  }

  // f: const T& -> Result<U, E>
  template <typename F>
  constexpr auto and_then(F&& f) const& {
    using R = std::remove_cvref_t<std::invoke_result_t<F, const T&>>;
    static_assert(is_result<R>::value, "and_then callable must return a Result");
    static_assert(std::is_same_v<typename R::error_type, E>, "and_then must preserve E");
    if (has_value()) {
      return std::invoke(std::forward<F>(f), *std::get_if<0>(&storage_));
    }
    return R(Unexpected<E>(*std::get_if<1>(&storage_)));
  }
  // f: T&& -> Result<U, E>
  template <typename F>
  constexpr auto and_then(F&& f) && {
    using R = std::remove_cvref_t<std::invoke_result_t<F, T&&>>;
    static_assert(is_result<R>::value, "and_then callable must return a Result");
    static_assert(std::is_same_v<typename R::error_type, E>, "and_then must preserve E");
    if (has_value()) {
      return std::invoke(std::forward<F>(f), std::move(*std::get_if<0>(&storage_)));
    }
    return R(Unexpected<E>(std::move(*std::get_if<1>(&storage_))));
  }

  // f: const T& -> U   (U may be void)
  template <typename F>
  constexpr auto transform(F&& f) const& {
    using U = std::remove_cv_t<std::invoke_result_t<F, const T&>>;
    if constexpr (std::is_void_v<U>) {
      if (!has_value()) {
        return Result<void, E>(Unexpected<E>(*std::get_if<1>(&storage_)));
      }
      std::invoke(std::forward<F>(f), *std::get_if<0>(&storage_));
      return Result<void, E>();
    } else {
      if (!has_value()) {
        return Result<U, E>(Unexpected<E>(*std::get_if<1>(&storage_)));
      }
      return Result<U, E>(std::in_place,
                          std::invoke(std::forward<F>(f), *std::get_if<0>(&storage_)));
    }
  }
  // f: T&& -> U   (U may be void)
  template <typename F>
  constexpr auto transform(F&& f) && {
    using U = std::remove_cv_t<std::invoke_result_t<F, T&&>>;
    if constexpr (std::is_void_v<U>) {
      if (!has_value()) {
        return Result<void, E>(Unexpected<E>(std::move(*std::get_if<1>(&storage_))));
      }
      std::invoke(std::forward<F>(f), std::move(*std::get_if<0>(&storage_)));
      return Result<void, E>();
    } else {
      if (!has_value()) {
        return Result<U, E>(Unexpected<E>(std::move(*std::get_if<1>(&storage_))));
      }
      return Result<U, E>(std::in_place,
                          std::invoke(std::forward<F>(f), std::move(*std::get_if<0>(&storage_))));
    }
  }

  // f: const E& -> Result<T, E2>
  template <typename F>
  constexpr auto or_else(F&& f) const& {
    using R = std::remove_cvref_t<std::invoke_result_t<F, const E&>>;
    static_assert(is_result<R>::value, "or_else callable must return a Result");
    static_assert(std::is_same_v<typename R::value_type, T>, "or_else must preserve T");
    if (has_value()) {
      return R(std::in_place, *std::get_if<0>(&storage_));
    }
    return std::invoke(std::forward<F>(f), *std::get_if<1>(&storage_));
  }

  // f: const E& -> G
  template <typename F>
  constexpr auto transform_error(F&& f) const& {
    using G = std::remove_cv_t<std::invoke_result_t<F, const E&>>;
    if (has_value()) {
      return Result<T, G>(std::in_place, *std::get_if<0>(&storage_));
    }
    return Result<T, G>(Unexpected<G>(std::invoke(std::forward<F>(f), *std::get_if<1>(&storage_))));
  }

 private:
  constexpr void ensure_value() const {
    if (!has_value()) {
      detail::throw_bad_value_access(*std::get_if<1>(&storage_));
    }
  }
  constexpr void ensure_error() const {
    if (has_value()) {
      detail::throw_bad_error_access();
    }
  }

  std::variant<T, E> storage_;
};

// ---------------------------------------------------------------------------
// Result<void, E>
// ---------------------------------------------------------------------------

template <typename E>
class [[nodiscard]] Result<void, E> {
 public:
  using value_type = void;
  using error_type = E;

  constexpr Result() noexcept = default;

  template <typename G>
    requires std::constructible_from<E, const G&>
  constexpr Result(const Unexpected<G>& unexpected)  // NOLINT(google-explicit-constructor)
      : error_(std::in_place, unexpected.error()) {}

  template <typename G>
    requires std::constructible_from<E, G&&>
  constexpr Result(Unexpected<G>&& unexpected)  // NOLINT(google-explicit-constructor)
      : error_(std::in_place, std::move(unexpected).error()) {}

  [[nodiscard]] constexpr bool has_value() const noexcept { return !error_.has_value(); }
  constexpr explicit operator bool() const noexcept { return has_value(); }

  constexpr void value() const {
    if (error_.has_value()) {
      detail::throw_bad_value_access(*error_);
    }
  }

  [[nodiscard]] constexpr E& error() & {
    ensure_error();
    return *error_;
  }
  [[nodiscard]] constexpr const E& error() const& {
    ensure_error();
    return *error_;
  }
  [[nodiscard]] constexpr E&& error() && {
    ensure_error();
    return std::move(*error_);
  }

  // f: () -> Result<U, E>
  template <typename F>
  constexpr auto and_then(F&& f) const {
    using R = std::remove_cvref_t<std::invoke_result_t<F>>;
    static_assert(is_result<R>::value, "and_then callable must return a Result");
    static_assert(std::is_same_v<typename R::error_type, E>, "and_then must preserve E");
    if (has_value()) {
      return std::invoke(std::forward<F>(f));
    }
    return R(Unexpected<E>(*error_));
  }

  // f: () -> U   (U may be void)
  template <typename F>
  constexpr auto transform(F&& f) const {
    using U = std::remove_cv_t<std::invoke_result_t<F>>;
    if constexpr (std::is_void_v<U>) {
      if (!has_value()) {
        return Result<void, E>(Unexpected<E>(*error_));
      }
      std::invoke(std::forward<F>(f));
      return Result<void, E>();
    } else {
      if (!has_value()) {
        return Result<U, E>(Unexpected<E>(*error_));
      }
      return Result<U, E>(std::in_place, std::invoke(std::forward<F>(f)));
    }
  }

  // f: const E& -> Result<void, E2>
  template <typename F>
  constexpr auto or_else(F&& f) const {
    using R = std::remove_cvref_t<std::invoke_result_t<F, const E&>>;
    static_assert(is_result<R>::value, "or_else callable must return a Result");
    static_assert(std::is_void_v<typename R::value_type>, "or_else must preserve void");
    if (has_value()) {
      return R();
    }
    return std::invoke(std::forward<F>(f), *error_);
  }

 private:
  constexpr void ensure_error() const {
    if (!error_.has_value()) {
      detail::throw_bad_error_access();
    }
  }

  std::optional<E> error_;
};

[[nodiscard]] inline Result<void> ok() noexcept {
  return {};
}

}  // namespace packguard
