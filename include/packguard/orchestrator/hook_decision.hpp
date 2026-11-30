// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5A: how `packguard scan-hook` turns per-package results into one
// decision for the whole package-manager transaction.
//
// The decision comes from the policy VERDICT of each package, not from its
// severity exit code (Phase 1 contract: the exit code reports the highest
// severity; the profile and the risk score decide the verdict):
//
//   verdict   action    the transaction ...
//   allow     proceed   continues
//   warn      proceed   continues; the findings are printed as warnings
//   prompt    confirm   continues only if the user confirms on /dev/tty;
//                       without a usable terminal (--non-interactive,
//                       DEBIAN_FRONTEND=noninteractive, no controlling
//                       terminal, background job) the scorer has already
//                       escalated it to block
//   block     abort     is aborted at once
//   (error)   abort     is aborted at once: exit 1 (operational) or 2
//                       (fail-closed security abort), never "clean"
//
// Exit code of scan-hook (the package manager aborts on anything but 0):
//   0       every package may be installed
//   1, 2    a package could not be analysed (the worst such code)
//   10..30  a package was refused (blocked, or confirmation declined): the
//           highest severity exit code among the refused packages, and at
//           least 10 when only the risk score (many LOW findings) refused it
// so a refused transaction never exits 0.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <packguard/core/exit_codes.hpp>
#include <packguard/rules/scorer.hpp>

namespace packguard::orchestrator {

enum class HookAction : std::uint8_t { Proceed, Confirm, Abort };

[[nodiscard]] HookAction action_for(rules::Verdict verdict) noexcept;
[[nodiscard]] std::string_view to_string(HookAction action) noexcept;

// The exit code of a package refused by policy: its severity exit code, or
// Medium when that is Clean (refused by the risk score alone).
[[nodiscard]] ExitCode refusal_exit_code(ExitCode report_exit_code) noexcept;

struct TargetOutcome {
  std::string label;                      // "<package> <version>" or the file name
  std::optional<rules::Verdict> verdict;  // nullopt: the package could not be analysed
  ExitCode exit_code{ExitCode::Clean};    // the report's or the error's exit code
};

enum class PromptAnswer : std::uint8_t { Yes, No, Unavailable };

class ConfirmationPrompt {
 public:
  ConfirmationPrompt() = default;
  ConfirmationPrompt(const ConfirmationPrompt&) = delete;
  ConfirmationPrompt& operator=(const ConfirmationPrompt&) = delete;
  ConfirmationPrompt(ConfirmationPrompt&&) = delete;
  ConfirmationPrompt& operator=(ConfirmationPrompt&&) = delete;
  virtual ~ConfirmationPrompt() = default;

  // Shows `question` and returns the answer. Anything but an explicit yes
  // is No.
  [[nodiscard]] virtual PromptAnswer ask(std::string_view question) = 0;
};

inline constexpr std::chrono::seconds kPromptTimeout{120};
inline constexpr std::size_t kMaxPromptAnswerBytes = 64;

// Asks on a terminal device, /dev/tty by default (the package manager owns
// stdin and may have redirected stdout/stderr). The question is reduced to
// printable ASCII. Pending input is discarded first, so type-ahead cannot
// answer it. Only "y" or "yes" (any case) is a yes; another answer, end of
// file, a signal, a read error or no answer within the timeout is a no.
// Unavailable when the device cannot be opened, is not a terminal, or the
// process is not in its foreground process group (a background job must
// never stop on SIGTTIN).
class TtyPrompt final : public ConfirmationPrompt {
 public:
  explicit TtyPrompt(std::filesystem::path device = "/dev/tty",
                     std::chrono::milliseconds timeout = kPromptTimeout);

  // Whether ask() could reach a terminal right now.
  [[nodiscard]] bool available() const;
  [[nodiscard]] PromptAnswer ask(std::string_view question) override;

 private:
  std::filesystem::path device_;
  std::chrono::milliseconds timeout_;
};

struct HookDecision {
  bool proceed{true};
  ExitCode exit_code{ExitCode::Clean};
  std::string reason;
};

// Collects the outcome of every analysed package of one transaction.
class HookTransactionDecision {
 public:
  // Records one package. Returns false when the transaction must be aborted
  // at once (an error or a block verdict); later packages need not be
  // analysed then.
  bool record(TargetOutcome outcome);

  [[nodiscard]] bool aborted() const noexcept { return abort_.has_value(); }
  [[nodiscard]] std::vector<const TargetOutcome*> pending_confirmation() const;
  [[nodiscard]] std::size_t count(HookAction action) const noexcept;
  [[nodiscard]] std::size_t analysed() const noexcept { return outcomes_.size(); }

  // The question put to the user for the packages awaiting confirmation.
  [[nodiscard]] std::string confirmation_question() const;

  // The final decision. `prompt` is asked only when packages await
  // confirmation and nothing aborted; a null prompt counts as unavailable.
  [[nodiscard]] HookDecision decide(ConfirmationPrompt* prompt) const;

 private:
  std::vector<TargetOutcome> outcomes_;
  std::optional<std::size_t> abort_;  // index of the outcome that aborted
};

}  // namespace packguard::orchestrator
