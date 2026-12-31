#ifndef DARTPLANT_FIXTURE_HOOK_PLAN_PROBE_H_
#define DARTPLANT_FIXTURE_HOOK_PLAN_PROBE_H_

#include <stdint.h>

struct DartPlantRuntime;
uint64_t RunHookPlanProbe(DartPlantRuntime* runtime, uint32_t operation, uint64_t expected,
                          int64_t value);

#endif
