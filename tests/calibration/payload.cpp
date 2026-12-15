// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 PackGuard Contributors
//
// The setuid payload of the calibration fixtures (tests/data/calibration/
// fixtures.toml, `payload = "elf"`): a tiny ELF executable built by CMake
// for the host, always hardened (PIE, full RELRO, BIND_NOW, non-executable
// stack) and never instrumented, so FS-PERM-001 judges the fixtures by
// their location and mode alone, as it did the hardened /usr/bin/true of
// the original QA fixtures. It is packed into the fixtures and never run.

int main() {
  return 0;
}
