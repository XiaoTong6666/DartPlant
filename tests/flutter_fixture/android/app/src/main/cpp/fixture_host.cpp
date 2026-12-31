// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "fixture_host.h"

#include <dobby.h>

#include "core/internal.h"
#include "dartplant/host_api.h"

namespace dartplant_fixture {
namespace {

int LegacyHook(void*, void* target, void* replacement, void** backup) {
    return DobbyHook(target, reinterpret_cast<dobby_dummy_func_t>(replacement),
                     reinterpret_cast<dobby_dummy_func_t*>(backup));
}

int LegacyUnhook(void*, void* target) { return DobbyDestroy(target); }

const DartPlantHostApi kLegacyHostApi = {
    .struct_size = sizeof(DartPlantHostApi),
    .version = DARTPLANT_HOST_API_VERSION,
    .user_data = nullptr,
    .hook = LegacyHook,
    .unhook = LegacyUnhook,
    .hook_with_publication = nullptr,
#if defined(DARTPLANT_BUNDLED_DOBBY)
    .flags = DARTPLANT_HOST_RETAINS_BACKUP,
#endif
};

}  // namespace

DartPlantStatus InstallLocalGateHost() {
#if defined(DARTPLANT_BUNDLED_DOBBY) && defined(__aarch64__)
    // A Dart entry can occupy the final instruction of an executable page.
    // Keep the fixture's legacy gate on a single ARM64 branch there too.
    dobby_require_near_branch_trampoline(true);
#endif
    dartplant::InstallHostApi(&kLegacyHostApi, dartplant::HostPublicationPolicy::kLocalGate);
    const auto* binding = dartplant::State().host.binding.load(std::memory_order_acquire);
    if (binding == nullptr || binding->hook != kLegacyHostApi.hook ||
        binding->unhook != kLegacyHostApi.unhook ||
        binding->publication_policy != dartplant::HostPublicationPolicy::kLocalGate) {
        dartplant::SetLastError("Flutter fixture failed to install local-gate legacy host");
        return DARTPLANT_HOST_API_UNAVAILABLE;
    }
    return DARTPLANT_OK;
}

}  // namespace dartplant_fixture
