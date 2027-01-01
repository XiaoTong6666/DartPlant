// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_INTERCEPTOR_HOOK_PLAN_H_
#define DARTPLANT_INTERCEPTOR_HOOK_PLAN_H_

#include <array>

#include "core/internal.h"
#include "dartplant/runtime.h"

namespace dartplant {
// Stable directory identity only. Never retain FunctionPtr/ClassPtr/CodePtr.
struct LiveCallerBinding {
    DartRuntimeOwnerIdentity owner;
    uintptr_t start = 0;
    uint32_t size = 0;
    uint32_t owner_class_id = 0;
    uint32_t owner_function_index = 0;
    std::string library_uri;
    std::string class_name;
    std::string function_name;
    std::string signature;
    uint32_t entry_mask = 0;
    std::array<uintptr_t, DARTPLANT_ENTRY_KIND_COUNT> entries{};
    uintptr_t call_pc = 0;
    uintptr_t target_entry = 0;
    uint32_t instruction = 0;
    bool observed_dispatch = false;
};
struct BoundCallSite {
    DartPlantCallSiteKind kind;
    DartRuntimeOwnerIdentity owner;
    uintptr_t start;
    uint32_t size;
    std::string fingerprint;
    uintptr_t return_pc;
    uint32_t evidence_mask = 0;
    std::shared_ptr<const LiveCallerBinding> live_caller;
};

struct DispatchTargetMemberBinding {
    DartPlantDispatchRelationInfo relation{};
    std::shared_ptr<DartPlantMethod> method;
    std::shared_ptr<const BoundCallSite> site;
    std::shared_ptr<DartPlantObjectHandle> expected_type;
    LiveCallerBinding target_identity;
    std::string target_fingerprint;
    size_t physical_target_index = 0;
};

bool InvocationMatchesDispatchMember(DartPlantInvocation* invocation,
                                     const DispatchTargetMemberBinding& member);
}  // namespace dartplant

struct DartPlantDispatchRelationProof {
    std::shared_ptr<const dartplant::DispatchTargetMemberBinding> member;
};

struct DartPlantHookPlan {
    std::shared_ptr<DartPlantMethod> method;
    std::array<std::shared_ptr<DartPlantMethod>, DARTPLANT_ENTRY_KIND_COUNT> entries;
    DartPlantHookCoverageReceipt coverage{};
    std::shared_ptr<const dartplant::BoundCallSite> site;
    DartPlantContinuationCallback continuation = nullptr;
    void* continuation_data = nullptr;
    DartPlantContinuationInt64Callback transform_int64 = nullptr;
    std::vector<std::shared_ptr<const dartplant::DispatchTargetMemberBinding>> dispatch_members;
    size_t dispatch_physical_target_count = 0;
};

#endif  // DARTPLANT_INTERCEPTOR_HOOK_PLAN_H_
