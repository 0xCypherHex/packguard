// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Regular expressions from rule packs, matched against hostile script text.
//
// Backed by PCRE2 in 8-bit, non-UTF mode, interpreted only (JIT is never
// used: the analysis worker may not map executable memory). Every search is
// bounded by PCRE2's match, depth and heap limits, so a pathological pattern
// or subject costs a bounded amount of work; exhausting the budget is an
// error, never a silent "no match", so the caller can fail closed.
//
// Patterns are limited to kMaxRegexPatternBytes and may not switch on UTF or
// Unicode properties, \C, or raise the configured limits ((*LIMIT_...)
// directives can only lower them).
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include <packguard/core/result.hpp>

namespace packguard::rules {

inline constexpr std::size_t kMaxRegexPatternBytes = 1024;
inline constexpr std::uint32_t kRegexMatchLimit = 200'000;
inline constexpr std::uint32_t kRegexDepthLimit = 2'000;
inline constexpr std::uint32_t kRegexHeapLimitKiB = 4096;
inline constexpr std::uint32_t kRegexParensNestLimit = 32;

class BoundedRegex {
 public:
  // PolicyInvalidValue with the PCRE2 message and offset on a bad pattern.
  [[nodiscard]] static Result<BoundedRegex> compile(std::string_view pattern);

  BoundedRegex(BoundedRegex&&) noexcept;
  BoundedRegex& operator=(BoundedRegex&&) noexcept;
  BoundedRegex(const BoundedRegex&) = delete;
  BoundedRegex& operator=(const BoundedRegex&) = delete;
  ~BoundedRegex();

  // true when the pattern matches anywhere in `subject`.
  // InternalAnalyzerUnavailable when the match budget is exhausted.
  [[nodiscard]] Result<bool> search(std::string_view subject) const;

  [[nodiscard]] const std::string& pattern() const noexcept { return pattern_; }

 private:
  struct State;
  explicit BoundedRegex(std::unique_ptr<State> state, std::string pattern) noexcept;

  std::unique_ptr<State> state_;
  std::string pattern_;
};

}  // namespace packguard::rules
