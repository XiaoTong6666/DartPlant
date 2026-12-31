// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "dartplant/hook.h"

namespace semantic_consumer {
DartPlantStatus Build(DartPlantHookPlan** plan);
DartPlantStatus Install(const DartPlantHookPlan* plan, DartPlantHookHandle** handle);
bool Valid(uint64_t enters, uint64_t leaves);
}  // namespace semantic_consumer
