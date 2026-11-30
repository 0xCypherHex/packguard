// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <string>
#include <utility>

#include <packguard/core/unique_fd.hpp>
#include <packguard/orchestrator/hook_decision.hpp>

namespace packguard::orchestrator {

HookAction action_for(rules::Verdict verdict) noexcept {
  switch (verdict) {
    case rules::Verdict::Allow:
    case rules::Verdict::Warn:
      return HookAction::Proceed;
    case rules::Verdict::Prompt:
      return HookAction::Confirm;
    case rules::Verdict::Block:
      return HookAction::Abort;
  }
  return HookAction::Abort;  // out of range: fail closed
}

std::string_view to_string(HookAction action) noexcept {
  switch (action) {
    case HookAction::Proceed:
      return "proceed";
    case HookAction::Confirm:
      return "confirm";
    case HookAction::Abort:
      return "abort";
  }
  return "abort";
}

ExitCode refusal_exit_code(ExitCode report_exit_code) noexcept {
  switch (report_exit_code) {
    case ExitCode::Clean:
      return ExitCode::Medium;
    case ExitCode::Medium:
    case ExitCode::High:
    case ExitCode::Critical:
      return report_exit_code;
    case ExitCode::OperationalError:
    case ExitCode::SecurityAbort:
      return report_exit_code;
  }
  return ExitCode::SecurityAbort;
}

// --- TtyPrompt --------------------------------------------------------------------------

namespace {

// Ignores SIGTTIN/SIGTTOU while the prompt runs (a read from a terminal we
// lost the foreground of then fails with EIO instead of stopping the
// process) and restores the previous dispositions afterwards.
class JobControlGuard {
 public:
  JobControlGuard() noexcept {
    struct sigaction ign {};
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);
    static_cast<void>(::sigaction(SIGTTIN, &ign, &old_ttin_));
    static_cast<void>(::sigaction(SIGTTOU, &ign, &old_ttou_));
  }
  JobControlGuard(const JobControlGuard&) = delete;
  JobControlGuard& operator=(const JobControlGuard&) = delete;
  JobControlGuard(JobControlGuard&&) = delete;
  JobControlGuard& operator=(JobControlGuard&&) = delete;
  ~JobControlGuard() {
    static_cast<void>(::sigaction(SIGTTIN, &old_ttin_, nullptr));
    static_cast<void>(::sigaction(SIGTTOU, &old_ttou_, nullptr));
  }

 private:
  struct sigaction old_ttin_ {};
  struct sigaction old_ttou_ {};
};

UniqueFd open_terminal(const std::filesystem::path& device) {
  UniqueFd fd{::open(device.c_str(), O_RDWR | O_NOCTTY | O_CLOEXEC)};
  if (!fd || ::isatty(fd.get()) != 1) {
    return UniqueFd{};
  }
  // Only the foreground process group may read from a terminal. A terminal
  // without a foreground group (tcgetpgrp() < 0) is not one we may use.
  const pid_t fg = ::tcgetpgrp(fd.get());
  if (fg < 0 || fg != ::getpgrp()) {
    return UniqueFd{};
  }
  return fd;
}

void write_all_best_effort(int fd, std::string_view text) noexcept {
  while (!text.empty()) {
    const ssize_t n = ::write(fd, text.data(), text.size());
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      return;
    }
    text.remove_prefix(static_cast<std::size_t>(n));
  }
}

std::string printable(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (const char c : text) {
    const auto u = static_cast<unsigned char>(c);
    out += (c == '\n' || (u >= 0x20U && u < 0x7FU)) ? c : '?';
  }
  return out;
}

}  // namespace

TtyPrompt::TtyPrompt(std::filesystem::path device, std::chrono::milliseconds timeout)
    : device_(std::move(device)), timeout_(timeout) {}

bool TtyPrompt::available() const {
  JobControlGuard guard;
  return static_cast<bool>(open_terminal(device_));
}

PromptAnswer TtyPrompt::ask(std::string_view question) {
  JobControlGuard guard;
  const UniqueFd fd = open_terminal(device_);
  if (!fd) {
    return PromptAnswer::Unavailable;
  }
  // Discard type-ahead: only an answer typed after the question counts.
  static_cast<void>(::tcflush(fd.get(), TCIFLUSH));
  write_all_best_effort(fd.get(), printable(question));
  write_all_best_effort(fd.get(), " [y/N] ");

  std::string answer;
  const auto deadline = std::chrono::steady_clock::now() + timeout_;
  std::array<char, 128> buf{};
  for (;;) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - std::chrono::steady_clock::now());
    if (left.count() <= 0) {
      write_all_best_effort(fd.get(), "\n(no answer: not confirmed)\n");
      return PromptAnswer::No;
    }
    struct pollfd pfd {
      fd.get(), POLLIN, 0
    };
    const int ready = ::poll(&pfd, 1, static_cast<int>(std::min<long long>(left.count(), 1000)));
    if (ready < 0) {
      // A signal (SIGINT, SIGTERM, SIGHUP: cancellation) refuses.
      write_all_best_effort(fd.get(), "\n");
      return PromptAnswer::No;
    }
    if (ready == 0) {
      continue;
    }
    if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) {
      return PromptAnswer::No;
    }
    const ssize_t n = ::read(fd.get(), buf.data(), buf.size());
    if (n <= 0) {
      return PromptAnswer::No;  // end of file, EIO (lost the terminal), signal
    }
    answer.append(buf.data(), static_cast<std::size_t>(n));
    if (answer.find('\n') != std::string::npos || answer.size() > kMaxPromptAnswerBytes) {
      break;
    }
  }
  answer = answer.substr(0, answer.find('\n'));
  std::string word;
  for (const char c : answer) {
    if (!std::isspace(static_cast<unsigned char>(c))) {
      word += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
  }
  return word == "y" || word == "yes" ? PromptAnswer::Yes : PromptAnswer::No;
}

// --- HookTransactionDecision ------------------------------------------------------------

bool HookTransactionDecision::record(TargetOutcome outcome) {
  outcomes_.push_back(std::move(outcome));
  const TargetOutcome& o = outcomes_.back();
  if (!abort_.has_value() &&
      (!o.verdict.has_value() || action_for(*o.verdict) == HookAction::Abort)) {
    abort_ = outcomes_.size() - 1;
  }
  return !abort_.has_value();
}

std::vector<const TargetOutcome*> HookTransactionDecision::pending_confirmation() const {
  std::vector<const TargetOutcome*> out;
  for (const TargetOutcome& o : outcomes_) {
    if (o.verdict.has_value() && action_for(*o.verdict) == HookAction::Confirm) {
      out.push_back(&o);
    }
  }
  return out;
}

std::size_t HookTransactionDecision::count(HookAction action) const noexcept {
  return static_cast<std::size_t>(
      std::count_if(outcomes_.begin(), outcomes_.end(), [action](const TargetOutcome& o) {
        return o.verdict.has_value() ? action_for(*o.verdict) == action
                                     : action == HookAction::Abort;
      }));
}

std::string HookTransactionDecision::confirmation_question() const {
  std::string q = "packguard: the policy requires confirmation before installing:\n";
  for (const TargetOutcome* o : pending_confirmation()) {
    q += "  - " + o->label.substr(0, 256) + " (" + std::string(to_string(o->exit_code)) + ")\n";
  }
  q += "packguard: install anyway?";
  return q;
}

HookDecision HookTransactionDecision::decide(ConfirmationPrompt* prompt) const {
  HookDecision d;
  if (abort_.has_value()) {
    const TargetOutcome& o = outcomes_[*abort_];
    d.proceed = false;
    if (!o.verdict.has_value()) {
      d.exit_code = o.exit_code == ExitCode::OperationalError ? ExitCode::OperationalError
                                                              : ExitCode::SecurityAbort;
      d.reason = o.label + " could not be verified";
    } else {
      d.exit_code = refusal_exit_code(o.exit_code);
      d.reason = o.label + " is blocked by the policy";
    }
    return d;
  }
  const auto pending = pending_confirmation();
  if (pending.empty()) {
    d.reason = "every package is allowed by the policy";
    return d;
  }
  const PromptAnswer answer =
      prompt == nullptr ? PromptAnswer::Unavailable : prompt->ask(confirmation_question());
  if (answer == PromptAnswer::Yes) {
    d.reason = "installation confirmed on the terminal for " + std::to_string(pending.size()) +
               " package(s)";
    return d;
  }
  d.proceed = false;
  ExitCode worst = ExitCode::Clean;
  for (const TargetOutcome* o : pending) {
    worst = worst_exit_code(worst, refusal_exit_code(o->exit_code));
  }
  d.exit_code = worst;
  d.reason = answer == PromptAnswer::No ? "installation was not confirmed"
                                        : "confirmation is required but no terminal is available";
  return d;
}

}  // namespace packguard::orchestrator
