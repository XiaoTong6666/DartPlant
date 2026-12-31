#pragma once

#include <stdint.h>

struct DartPlantRuntime;
struct DartPlantHookHandle;
using CheckMemberBindings = bool (*)(uint32_t operation, DartPlantHookHandle* const* handles);

inline bool IsMemberOperation(uint32_t op) {
    return (op >= 18 && op <= 22) || (op >= 27 && op <= 35) || op == 40 || op == 41 ||
           (op >= 50 && op <= 58);
}

uint64_t RunMemberProbe(DartPlantRuntime* runtime, uint32_t operation, uint64_t expected,
                        int64_t value, CheckMemberBindings validate);
