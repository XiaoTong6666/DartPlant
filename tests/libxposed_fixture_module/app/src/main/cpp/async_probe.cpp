// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include <android/log.h>
#include <jni.h>

#include <mutex>

#include "core/internal.h"
#include "dartplant/adapters/dobby.h"
#include "member_probe.h"
#include "runtime/default_runtime.h"

#if defined(DARTPLANT_LSPOSED_BUNDLED_DOBBY)
const DartPlantHostApi* DartPlantResidentEntryHost();
#endif
namespace {
std::mutex probe_mutex;
const dartplant::HostApiBinding* primary = nullptr;

__attribute__((noinline, used)) uint64_t Original(uint64_t value) {
    __asm__ volatile(".rept 8\n nop\n .endr" ::: "memory");
    return value + 7;
}
__attribute__((noinline, used)) uint64_t Replacement(uint64_t value) { return value + 70; }

// Only exercise a backend that already promises retention. This test never
// speculatively calls a retired Native API v2 pointer.
bool ReplayBackup(const dartplant::HostApiBinding* binding) {
    using Call = uint64_t (*)(uint64_t);
    Call volatile call = Original;
    auto* target = reinterpret_cast<void*>(Original);
    void* first = nullptr;
    for (unsigned cycle = 0; cycle < 2; ++cycle) {
        void* backup = nullptr;
        DartPlantHostHookTransaction tx{sizeof(tx), &backup, [](void* context, void* original) {
                                            *static_cast<void**>(context) = original;
                                        }};
        if (binding->hook_with_publication(binding->user_data, target,
                                           reinterpret_cast<void*>(Replacement), &tx) != 0)
            return false;
        if (!cycle) first = backup;
        const bool installed = call(3) == 73 && backup && backup != target &&
                               reinterpret_cast<Call>(backup)(3) == 10 && first &&
                               reinterpret_cast<Call>(first)(4) == 11;
        if (binding->unhook(binding->user_data, target) != 0 || !installed || call(3) != 10 ||
            reinterpret_cast<Call>(backup)(5) != 12 || reinterpret_cast<Call>(first)(6) != 13)
            return false;
    }
    return true;
}

bool Validate(uint32_t op, DartPlantHookHandle* const* handles) {
    const auto flags = op == 50 ? DARTPLANT_HOOK_OBSERVE_ENTRY : DARTPLANT_HOOK_SUSPENDABLE_ENTRY;
    const auto* binding = dartplant::SelectCallbackHost(primary, flags);
    const auto* api = dartplant_dobby_host_api();
#if defined(DARTPLANT_LSPOSED_BUNDLED_DOBBY)
    if (binding != primary) api = DartPlantResidentEntryHost();
#endif
    const bool strict = binding &&
                        binding->publication_policy == dartplant::HostPublicationPolicy::kStrict &&
                        binding->hook_with_publication &&
                        binding->hook_with_publication == api->hook_with_publication &&
                        binding->hook == api->hook && binding->unhook == api->unhook &&
                        binding->user_data == api->user_data;
    const bool retained = strict && binding->retains_backup && dartplant::HostRetainsBackup(*api);
    unsigned targets = 0;
    for (unsigned i = 0; i < 3; ++i) {
        if (!handles[i] || handles[i]->listeners.size() != 1) continue;
        const auto* hook = handles[i]->listeners.front()->hook;
        if (hook && hook->host_binding == binding && hook->options.flags == flags &&
            hook->published_entry_hook && hook->published_entry_hook->binding == binding &&
            hook->published_entry_hook->backend_installed && hook->backup.load())
            ++targets;
    }
    const bool replay = retained && targets == 3 && ReplayBackup(binding);
    const bool unchanged = primary == dartplant::State().host.binding.load();
    const bool pass = replay && unchanged;
    __android_log_print(
        pass ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantModule",
        "DARTPLANT_HOST {event=async_binding, op=%u, state=%s, targets=%u, retained=%u, strict=%u, primary_unchanged=%u, backup_replayed=%u}",
        op, pass ? "pass" : "fail", targets, unsigned(retained), unsigned(strict),
        unsigned(unchanged), unsigned(replay));
    return pass;
}

uint64_t AsyncProbe(uint32_t op, uint64_t ticket, int64_t value) {
    std::lock_guard lock(probe_mutex);
    auto* runtime = dartplant::DefaultRuntimeInstanceForTesting();
    if (!runtime ||
        !(op == 20 || (op >= 28 && op <= 35) || op == 40 || op == 41 || (op >= 50 && op <= 58)))
        return 0;
    if (op == 50) primary = dartplant::State().host.binding.load();
    return RunMemberProbe(runtime, op, ticket, value, Validate);
}
}  // namespace

extern "C" JNIEXPORT jlong JNICALL
Java_dev_dartplant_integration_DartPlantModule_nativeAsyncProbeEntry(JNIEnv*, jclass) {
    return reinterpret_cast<jlong>(&AsyncProbe);
}
