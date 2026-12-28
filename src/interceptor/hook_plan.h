// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_INTERCEPTOR_HOOK_PLAN_H_
#define DARTPLANT_INTERCEPTOR_HOOK_PLAN_H_

#include <array>

#include "core/internal.h"

struct DartPlantHookPlan {
    std::shared_ptr<DartPlantMethod> method;
    std::array<std::shared_ptr<DartPlantMethod>, DARTPLANT_ENTRY_KIND_COUNT> entries;
    DartPlantHookCoverageReceipt coverage{};
};

#endif  // DARTPLANT_INTERCEPTOR_HOOK_PLAN_H_
