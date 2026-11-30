// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// Test tool (never installed), built as an executable named "pacman": it
// stands in for the pacman process that runs a PreTransaction hook, so that
// `packguard scan-hook --pacman` can read the package files of a `pacman -U`
// command line from its parent (/proc/<ppid>/exe, cmdline, cwd).
//
//   pacman [pacman arguments...] --hook-exec <program> [arguments...]
//
// Forks, runs <program> with the given arguments (stdin, stdout and stderr
// inherited, so the hook reads the targets the test feeds to this tool) and
// exits with the hook's exit status (128 + signal number when it is killed).

#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <vector>

int main(int argc, char** argv) {
  int exec_at = -1;
  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--hook-exec") == 0) {
      exec_at = i + 1;
      break;
    }
  }
  if (exec_at < 0 || exec_at >= argc) {
    std::fputs("usage: pacman [arguments...] --hook-exec <program> [arguments...]\n", stderr);
    return 64;
  }
  std::vector<char*> args(argv + exec_at, argv + argc);
  args.push_back(nullptr);
  const pid_t pid = ::fork();
  if (pid < 0) {
    std::perror("fork");
    return 71;
  }
  if (pid == 0) {
    ::execv(args[0], args.data());
    std::perror("execv");
    ::_exit(127);
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) {
  }
  if (WIFEXITED(status)) {
    return WEXITSTATUS(status);
  }
  return WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 70;
}
