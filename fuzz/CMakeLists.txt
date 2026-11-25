# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PackGuard Contributors
#
# libFuzzer harnesses. Configure with Clang:
#   CXX=clang++ cmake -S . -B build-fuzz -DPACKGUARD_BUILD_FUZZERS=ON \
#       -DPACKGUARD_ENABLE_SANITIZERS=ON -DCMAKE_BUILD_TYPE=Debug
#   ./build-fuzz/fuzz/fuzz_policy_parser -max_total_time=60

foreach(target fuzz_policy_parser fuzz_terminal_sanitizer fuzz_hook_input)
  add_executable(${target} ${target}.cpp)
  target_link_libraries(${target} PRIVATE packguard_lib packguard_build_options)
  target_link_options(${target} PRIVATE -fsanitize=fuzzer)
endforeach()
