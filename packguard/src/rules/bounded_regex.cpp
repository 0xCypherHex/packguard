// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

#include <array>
#include <memory>
#include <string>
#include <utility>

#include <packguard/rules/bounded_regex.hpp>

namespace packguard::rules {

namespace {

struct CodeDeleter {
  void operator()(pcre2_code* code) const noexcept { pcre2_code_free(code); }
};
struct MatchDataDeleter {
  void operator()(pcre2_match_data* data) const noexcept { pcre2_match_data_free(data); }
};
struct MatchContextDeleter {
  void operator()(pcre2_match_context* ctx) const noexcept { pcre2_match_context_free(ctx); }
};
struct CompileContextDeleter {
  void operator()(pcre2_compile_context* ctx) const noexcept { pcre2_compile_context_free(ctx); }
};

std::string pcre2_message(int code) {
  std::array<PCRE2_UCHAR, 256> buf{};
  const int n = pcre2_get_error_message(code, buf.data(), buf.size());
  if (n < 0) {
    return "PCRE2 error " + std::to_string(code);
  }
  return std::string(reinterpret_cast<const char*>(buf.data()), static_cast<std::size_t>(n));
}

}  // namespace

struct BoundedRegex::State {
  std::unique_ptr<pcre2_code, CodeDeleter> code;
  std::unique_ptr<pcre2_match_context, MatchContextDeleter> match_context;
  std::unique_ptr<pcre2_match_data, MatchDataDeleter> match_data;
};

BoundedRegex::BoundedRegex(std::unique_ptr<State> state, std::string pattern) noexcept
    : state_(std::move(state)), pattern_(std::move(pattern)) {}
BoundedRegex::BoundedRegex(BoundedRegex&&) noexcept = default;
BoundedRegex& BoundedRegex::operator=(BoundedRegex&&) noexcept = default;
BoundedRegex::~BoundedRegex() = default;

Result<BoundedRegex> BoundedRegex::compile(std::string_view pattern) {
  if (pattern.empty()) {
    return fail(ErrorCode::PolicyInvalidValue, "regular expression must not be empty");
  }
  if (pattern.size() > kMaxRegexPatternBytes) {
    return fail(ErrorCode::PolicyInvalidValue,
                "regular expression exceeds " + std::to_string(kMaxRegexPatternBytes) + " bytes");
  }
  if (pattern.find('\0') != std::string_view::npos) {
    return fail(ErrorCode::PolicyInvalidValue, "regular expression contains a NUL byte");
  }
  const std::unique_ptr<pcre2_compile_context, CompileContextDeleter> cctx{
      pcre2_compile_context_create(nullptr)};
  if (!cctx) {
    return fail(ErrorCode::InternalInvariant, "pcre2_compile_context_create failed");
  }
  pcre2_set_max_pattern_length(cctx.get(), kMaxRegexPatternBytes);
  pcre2_set_parens_nest_limit(cctx.get(), kRegexParensNestLimit);

  constexpr std::uint32_t kOptions =
      PCRE2_NEVER_UTF | PCRE2_NEVER_UCP | PCRE2_NEVER_BACKSLASH_C | PCRE2_NO_AUTO_CAPTURE;
  int error_code = 0;
  PCRE2_SIZE error_offset = 0;
  auto state = std::make_unique<State>();
  state->code.reset(pcre2_compile(reinterpret_cast<PCRE2_SPTR>(pattern.data()), pattern.size(),
                                  kOptions, &error_code, &error_offset, cctx.get()));
  if (!state->code) {
    return fail(ErrorCode::PolicyInvalidValue, "invalid regular expression at offset " +
                                                   std::to_string(error_offset) + ": " +
                                                   pcre2_message(error_code));
  }
  state->match_context.reset(pcre2_match_context_create(nullptr));
  state->match_data.reset(pcre2_match_data_create_from_pattern(state->code.get(), nullptr));
  if (!state->match_context || !state->match_data) {
    return fail(ErrorCode::InternalInvariant, "PCRE2 allocation failed");
  }
  pcre2_set_match_limit(state->match_context.get(), kRegexMatchLimit);
  pcre2_set_depth_limit(state->match_context.get(), kRegexDepthLimit);
  pcre2_set_heap_limit(state->match_context.get(), kRegexHeapLimitKiB);
  return BoundedRegex(std::move(state), std::string(pattern));
}

Result<bool> BoundedRegex::search(std::string_view subject) const {
  const int rc =
      pcre2_match(state_->code.get(), reinterpret_cast<PCRE2_SPTR>(subject.data()), subject.size(),
                  0, 0, state_->match_data.get(), state_->match_context.get());
  if (rc >= 0) {
    return true;
  }
  if (rc == PCRE2_ERROR_NOMATCH) {
    return false;
  }
  return fail(ErrorCode::InternalAnalyzerUnavailable,
              "regular expression '" + pattern_.substr(0, 128) +
                  "' exhausted its match budget: " + pcre2_message(rc));
}

}  // namespace packguard::rules
