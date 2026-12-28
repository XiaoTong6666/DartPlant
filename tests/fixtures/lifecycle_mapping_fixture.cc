// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

// Plain data owned by the test library. No runtime instrumentation is involved.
extern "C" {
int dartplant_lifecycle_fixture_value = 17;

__attribute__((noinline, visibility("default"))) int dartplant_lifecycle_fixture_call(int value) {
#if defined(__aarch64__)
    __asm__ volatile(".rept 8\n nop\n .endr" ::: "memory");
#endif
    return value + 1;
}
}
