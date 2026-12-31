// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

// This consumer knows the public method name and scalar contract only. The
// harness supplies host initialization and inspects receipts independently.
#include "semantic_consumer.h"

#include "dartplant/invocation.h"

namespace semantic_consumer {
namespace {
uint64_t entered, left;
bool valid;

void Enter(DartPlantInvocation* invocation, void*) {
    ++entered;
    DartPlantValue value{};
    if (!dartplant_invocation_has_verified_abi(invocation) ||
        dartplant_invocation_get_argument(invocation, 1, &value) != DARTPLANT_OK ||
        value.kind != DARTPLANT_VALUE_INT64) {
        valid = false;
        return;
    }
    value.raw += 6;
    if (dartplant_invocation_set_argument(invocation, 1, &value) != DARTPLANT_OK) valid = false;
}

void Leave(DartPlantInvocation* invocation, void*) {
    ++left;
    DartPlantValue value{};
    if (dartplant_invocation_get_result(invocation, &value) != DARTPLANT_OK ||
        value.kind != DARTPLANT_VALUE_INT64) {
        valid = false;
        return;
    }
    value.raw *= 2;
    if (dartplant_invocation_set_result(invocation, &value) != DARTPLANT_OK) valid = false;
}
}  // namespace

DartPlantStatus Build(DartPlantHookPlan** plan) {
    valid = true;
    entered = left = 0;
    const DartPlantMethodQuery query{sizeof(query),
                                     "package:dartplant_fixture/main.dart",
                                     "Global",
                                     "verifiedAbiInt64",
                                     "",
                                     DARTPLANT_ENTRY_DEFAULT};
    DartPlantMethod* method = nullptr;
    auto status = dartplant_find_method(&query, &method);
    if (status == DARTPLANT_OK)
        status = dartplant_build_hook_plan(method, 1u << DARTPLANT_ENTRY_DEFAULT, plan);
    dartplant_release_method(method);
    return status;
}

DartPlantStatus Install(const DartPlantHookPlan* plan, DartPlantHookHandle** handle) {
    const DartPlantHookOptions options{sizeof(options), 0, Enter, Leave, nullptr, nullptr};
    return dartplant_install_hook_plan(plan, &options, DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, handle);
}

bool Valid(uint64_t enters, uint64_t leaves) {
    return valid && enters == entered && leaves == left;
}
}  // namespace semantic_consumer
