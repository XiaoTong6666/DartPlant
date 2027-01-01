// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_FIXTURE_FRAMEWORK_BACK_PROBE_H_
#define DARTPLANT_FIXTURE_FRAMEWORK_BACK_PROBE_H_

#include <stdint.h>

struct DartPlantRuntime;
uint64_t RunFrameworkBackProbe(DartPlantRuntime* runtime, uint32_t operation, uint64_t expected,
                               int64_t value);

#endif  // DARTPLANT_FIXTURE_FRAMEWORK_BACK_PROBE_H_
