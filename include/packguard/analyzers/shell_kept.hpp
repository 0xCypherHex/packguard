// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Commands whose words a script keeps somewhere else (1.0.4).
//
// The model of a script (shell_model.hpp) resolves a variable where it is
// used. That is not enough to know these commands:
//
//   cmd="curl -o $t $url"; $cmd         a value that is not known in full
//   cmd=(curl -o x URL); "${cmd[@]}"    the elements of an array
//   for c in "curl -o x URL"; do $c     the words of a loop
//   read c <<E ... E; $c                the lines of a here-document
//   set -- curl -o x URL; "$@"          the arguments of the script
//   run() { "$@"; }; run curl -o x URL  the arguments of a function
//   $sudo curl -o x URL                 a variable that may be empty
//   find . -exec curl -o x URL \;       the arguments of find
//   systemd-run curl -o x URL           ... and of programs that start others
//   ln -s /usr/bin/curl x; ./x URL      a program with another name
//
// KeptWords finds them in a model. build_model() adds each one as nested code
// of the command that runs it, or of the call that gives the words, so that
// rules and data flow see it like the code in "sh -c". The result is an
// over-approximation: the order of the script is ignored, and every value a
// variable gets anywhere is considered. The exception is a variable with very
// many values, which a script uses for anything.
#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <packguard/analyzers/shell_model.hpp>

namespace packguard::analyzers::shell {

struct KeptCommand;

class KeptWords {
 public:
  // One step from a command to where its words are.
  struct Link {
    std::uint32_t user{kNone};  // the command
    std::string source;         // the variable, call, ... that has them
  };

  // How many commands a model has, and how many places that give words.
  struct Seen {
    std::size_t commands{0};
    std::size_t sources{0};
  };

  // The commands to add to `model`, which holds those of the earlier calls.
  // None: there are no more.
  [[nodiscard]] std::vector<KeptCommand> next(const ScriptModel& model);
  // Tells where a command of next() is in the model.
  void placed(const KeptCommand& kept, std::uint32_t command);
  // False when there are commands that next() does not return: the script
  // combines too many values, or has lists that are too long. next() returns
  // no more then.
  [[nodiscard]] bool complete() const noexcept { return complete_; }

 private:
  std::set<std::string> known_;           // what was found before, and where
  std::map<std::uint32_t, Link> chains_;  // of the commands that were added
  Seen seen_;
  std::size_t words_{0};   // that were added
  std::size_t spent_{0};   // that were looked at
  std::size_t rounds_{0};  // of next() with a result
  bool complete_{true};
};

struct KeptCommand {
  Command command;              // name, arguments, redirections and here-document
  std::uint32_t runner{kNone};  // the command of the model that it is nested code of
  std::uint32_t place{kNone};   // the command of the script itself that this leads to
  std::string how;              // Origin::how
  KeptWords::Link link;
};

}  // namespace packguard::analyzers::shell
