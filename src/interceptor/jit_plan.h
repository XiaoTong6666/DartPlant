// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "interceptor/hook_plan.h"

namespace dartplant {
// Experimental cooperative producer. Runs on a single VM mutator at batch
// boundaries. The VM owns executable code and reports the actual prologue ID.
// No CodePtr or PC can authorize a write or become an AOT RuntimeImage.
struct JitPublication {
    DartRuntimeOwnerIdentity owner;
    DartMethodIdentity function;
    uint64_t code_id;
    uint64_t epoch;
};

class JitPlanSubscription {
public:
    using Callback = void (*)(uint64_t epoch, DartPlantEntryKind entry, void* data);
    struct Producer {
        void* data;
        bool (*attach)(void*, uint64_t, DartPlantEntryKind);
        void (*detach)(void*, uint64_t, DartPlantEntryKind);
    };
    JitPlanSubscription(JitPublication initial, Producer producer, Callback callback, void* data);
    ~JitPlanSubscription() { Retire(); }
    JitPlanSubscription(const JitPlanSubscription&) = delete;
    JitPlanSubscription& operator=(const JitPlanSubscription&) = delete;
    DartPlantStatus Publish(const JitPublication& next);
    bool Enter(uint64_t epoch, DartPlantEntryKind entry) const;
    void Retire();
    const DartPlantHookPlan& plan() const { return plan_; }
    uint64_t epoch() const { return current_.epoch; }

private:
    JitPublication current_;
    Producer producer_;
    Callback callback_;
    void* data_;
    DartPlantHookPlan plan_{};
    bool retired_ = false;
    bool updating_ = false;
    mutable unsigned depth_ = 0;
};
}  // namespace dartplant
