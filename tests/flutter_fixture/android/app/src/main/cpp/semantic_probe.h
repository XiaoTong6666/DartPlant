// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stdint.h>

struct DartPlantRuntime;
uint64_t RunSemanticProbe(DartPlantRuntime* runtime, uint32_t operation, uint32_t target);
