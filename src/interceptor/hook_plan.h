// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_INTERCEPTOR_HOOK_PLAN_H_
#define DARTPLANT_INTERCEPTOR_HOOK_PLAN_H_

#include <array>

#include "core/internal.h"
#include "dartplant/runtime.h"

namespace dartplant {
struct BoundCallSite {
    DartPlantCallSiteKind kind;
    DartRuntimeOwnerIdentity owner;
    uintptr_t start;
    uint32_t size;
    std::string fingerprint;
    uintptr_t return_pc;
    uint32_t evidence_mask = 0;
};
}  // namespace dartplant

struct DartPlantHookPlan {
    std::shared_ptr<DartPlantMethod> method;
    std::array<std::shared_ptr<DartPlantMethod>, DARTPLANT_ENTRY_KIND_COUNT> entries;
    DartPlantHookCoverageReceipt coverage{};
    std::shared_ptr<const dartplant::BoundCallSite> site;
    DartPlantContinuationCallback continuation = nullptr;
    void* continuation_data = nullptr;
    DartPlantContinuationInt64Callback transform_int64 = nullptr;
};

#endif  // DARTPLANT_INTERCEPTOR_HOOK_PLAN_H_
