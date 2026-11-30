// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Phase 5A: the hook acts on policy verdicts, not on severity exit codes.
// Allow/warn proceed, prompt needs a confirmation, block and analysis errors
// abort the whole transaction at once; a refused transaction never exits 0.

#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <packguard/orchestrator/hook_decision.hpp>

using packguard::ExitCode;
using packguard::rules::Verdict;
using namespace packguard::orchestrator;

namespace {

class ScriptedPrompt final : public ConfirmationPrompt {
 public:
  explicit ScriptedPrompt(PromptAnswer answer) : answer_(answer) {}
  PromptAnswer ask(std::string_view question) override {
    questions.emplace_back(question);
    return answer_;
  }
  std::vector<std::string> questions;

 private:
  PromptAnswer answer_;
};

TargetOutcome ok(std::string label, Verdict v, ExitCode code) {
  return TargetOutcome{std::move(label), v, code};
}

TargetOutcome error(std::string label, ExitCode code) {
  return TargetOutcome{std::move(label), std::nullopt, code};
}

}  // namespace

TEST_CASE("Verdicts map to hook actions", "[hook][decision]") {
  CHECK(action_for(Verdict::Allow) == HookAction::Proceed);
  CHECK(action_for(Verdict::Warn) == HookAction::Proceed);
  CHECK(action_for(Verdict::Prompt) == HookAction::Confirm);
  CHECK(action_for(Verdict::Block) == HookAction::Abort);
  CHECK(action_for(static_cast<Verdict>(9)) == HookAction::Abort);
  CHECK(to_string(HookAction::Confirm) == "confirm");
  CHECK(refusal_exit_code(ExitCode::Clean) == ExitCode::Medium);
  CHECK(refusal_exit_code(ExitCode::High) == ExitCode::High);
  CHECK(refusal_exit_code(ExitCode::Critical) == ExitCode::Critical);
}

TEST_CASE("Warn verdicts proceed even though their exit code is not 0", "[hook][decision]") {
  HookTransactionDecision d;
  CHECK(d.record(ok("a 1.0", Verdict::Allow, ExitCode::Clean)));
  CHECK(d.record(ok("b 2.0", Verdict::Warn, ExitCode::Medium)));
  CHECK(d.record(ok("c 3.0", Verdict::Warn, ExitCode::High)));  // e.g. a permissive profile
  ScriptedPrompt prompt(PromptAnswer::No);
  const HookDecision r = d.decide(&prompt);
  CHECK(r.proceed);
  CHECK(r.exit_code == ExitCode::Clean);
  CHECK(prompt.questions.empty());  // nobody is asked
  CHECK(d.count(HookAction::Proceed) == 3);
}

TEST_CASE("A blocked package aborts the transaction at once", "[hook][decision]") {
  HookTransactionDecision d;
  CHECK(d.record(ok("clean 1.0", Verdict::Allow, ExitCode::Clean)));
  CHECK_FALSE(d.record(ok("evil 6.6", Verdict::Block, ExitCode::Critical)));
  CHECK(d.aborted());
  ScriptedPrompt prompt(PromptAnswer::Yes);
  const HookDecision r = d.decide(&prompt);
  CHECK_FALSE(r.proceed);
  CHECK(r.exit_code == ExitCode::Critical);
  CHECK(r.reason == "evil 6.6 is blocked by the policy");
  CHECK(prompt.questions.empty());  // a block is never negotiable
}

TEST_CASE("A block from the risk score alone still refuses with a non-zero code",
          "[hook][decision]") {
  HookTransactionDecision d;
  CHECK_FALSE(d.record(ok("noisy 1.0", Verdict::Block, ExitCode::Clean)));
  const HookDecision r = d.decide(nullptr);
  CHECK_FALSE(r.proceed);
  CHECK(r.exit_code == ExitCode::Medium);
}

TEST_CASE("Analysis errors abort with exit 1 or 2, never clean", "[hook][decision]") {
  for (const ExitCode code : {ExitCode::OperationalError, ExitCode::SecurityAbort}) {
    HookTransactionDecision d;
    CHECK_FALSE(d.record(error("broken 1.0", code)));
    // Later outcomes do not change the first abort.
    CHECK_FALSE(d.record(ok("fine 1.0", Verdict::Allow, ExitCode::Clean)));
    const HookDecision r = d.decide(nullptr);
    CHECK_FALSE(r.proceed);
    CHECK(r.exit_code == code);
    CHECK(r.reason == "broken 1.0 could not be verified");
  }
}

TEST_CASE("Prompt verdicts are confirmed once for the whole transaction", "[hook][decision]") {
  HookTransactionDecision d;
  CHECK(d.record(ok("a 1.0", Verdict::Allow, ExitCode::Clean)));
  CHECK(d.record(ok("sudo 1.9", Verdict::Prompt, ExitCode::High)));
  CHECK(d.record(ok("cron 3.0", Verdict::Prompt, ExitCode::Medium)));
  CHECK(d.pending_confirmation().size() == 2);
  const std::string q = d.confirmation_question();
  CHECK(q.find("  - sudo 1.9 (high)") != std::string::npos);
  CHECK(q.find("  - cron 3.0 (medium)") != std::string::npos);
  CHECK(q.find("a 1.0") == std::string::npos);

  SECTION("yes") {
    ScriptedPrompt prompt(PromptAnswer::Yes);
    const HookDecision r = d.decide(&prompt);
    CHECK(r.proceed);
    CHECK(r.exit_code == ExitCode::Clean);
    CHECK(prompt.questions.size() == 1);
  }
  SECTION("no") {
    ScriptedPrompt prompt(PromptAnswer::No);
    const HookDecision r = d.decide(&prompt);
    CHECK_FALSE(r.proceed);
    CHECK(r.exit_code == ExitCode::High);
    CHECK(r.reason == "installation was not confirmed");
  }
  SECTION("no terminal") {
    ScriptedPrompt prompt(PromptAnswer::Unavailable);
    CHECK_FALSE(d.decide(&prompt).proceed);
    const HookDecision r = d.decide(nullptr);
    CHECK_FALSE(r.proceed);
    CHECK(r.exit_code == ExitCode::High);
    CHECK(r.reason.find("no terminal") != std::string::npos);
  }
}

TEST_CASE("An empty transaction proceeds", "[hook][decision]") {
  const HookTransactionDecision d;
  const HookDecision r = d.decide(nullptr);
  CHECK(r.proceed);
  CHECK(r.exit_code == ExitCode::Clean);
}

TEST_CASE("A device that is not a usable terminal is unavailable", "[hook][decision][tty]") {
  TtyPrompt devnull{"/dev/null"};
  CHECK_FALSE(devnull.available());
  CHECK(devnull.ask("question?") == PromptAnswer::Unavailable);
  TtyPrompt missing{"/nonexistent/tty"};
  CHECK(missing.ask("question?") == PromptAnswer::Unavailable);
}
