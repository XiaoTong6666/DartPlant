// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "interceptor/jit_plan.h"

namespace {
using namespace dartplant;
struct Probe {
    JitPublication identity;
    uint64_t routes[2]{};
    uint64_t calls[2]{};
    bool fail_second = false;
    JitPlanSubscription subscription;
    Probe(uint64_t owner, uint64_t function)
        : identity{{1, 1, owner, 0, 0},
                   {"fixture:jit", "EntryPair", "take", std::to_string(function)},
                   0,
                   0},
          subscription(identity, {this, Attach, Detach}, Count, this) {}
    static bool Attach(void* data, uint64_t epoch, DartPlantEntryKind kind) {
        auto& probe = *static_cast<Probe*>(data);
        if (probe.routes[kind] || (kind == DARTPLANT_ENTRY_UNCHECKED && probe.fail_second))
            return false;
        probe.routes[kind] = epoch;
        return true;
    }
    static void Detach(void* data, uint64_t epoch, DartPlantEntryKind kind) {
        auto& slot = static_cast<Probe*>(data)->routes[kind];
        if (slot == epoch) slot = 0;
    }
    static void Count(uint64_t, DartPlantEntryKind kind, void* data) {
        ++static_cast<Probe*>(data)->calls[kind];
    }
};
}  // namespace

extern "C" DARTPLANT_EXPORT Probe* fixture_jit_create(uint64_t owner, uint64_t function) {
    return new Probe(owner, function);
}
extern "C" DARTPLANT_EXPORT uint64_t fixture_jit_publish(Probe* probe, uint64_t code,
                                                         uint64_t epoch, uint64_t fail) {
    auto next = probe->identity;
    next.code_id = code;
    next.epoch = epoch;
    probe->fail_second = fail;
    auto status = probe->subscription.Publish(next);
    DartPlantHookCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    if (dartplant_hook_plan_get_coverage(&probe->subscription.plan(), &receipt) != DARTPLANT_OK)
        return 0;
    if (fail)
        return status == DARTPLANT_HOOK_FAILED && !receipt.installed_entry_mask &&
               !probe->routes[0] && !probe->routes[1];
    return status == DARTPLANT_OK && receipt.requested_coverage_complete &&
           receipt.physical_target_count == 2 && receipt.installed_entry_mask == 3;
}
extern "C" DARTPLANT_EXPORT uint64_t fixture_jit_enter(Probe* probe, uint64_t epoch,
                                                       uint64_t entry) {
    if (entry > 1 || probe->routes[entry] != epoch) return 0;
    if (!probe->subscription.Enter(epoch, static_cast<DartPlantEntryKind>(entry))) return 0;
    return probe->calls[entry];
}
extern "C" DARTPLANT_EXPORT void fixture_jit_destroy(Probe* probe) { delete probe; }
