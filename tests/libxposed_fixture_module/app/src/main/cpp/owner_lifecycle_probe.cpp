// Test-only probes linked into the injected module's production runtime.
#include <android/log.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "core/internal.h"
#include "dartplant/adapters/flutter_vm.h"
#include "runtime/default_runtime.h"
#include "runtime/runtime_internal.h"

namespace {
struct Owner {
    DartPlantMethod* method = nullptr;
    DartPlantHook* hook = nullptr;
    uint64_t engine = 0;
    uint64_t group = 0;
    dartplant::DartRuntimeOwnerIdentity receipt{};
    const dartplant::HostApiBinding* backend = nullptr;
    std::atomic_bool fail_unhook{false};
    std::atomic_uint32_t calls{0};
    std::atomic_uint32_t unhooks{0};
};

std::mutex g_mutex;
// Keep callback contexts resident even when a failed drain retains a hook.
std::array<Owner, 10> g_owners;
std::vector<std::pair<std::shared_ptr<std::atomic_uint64_t>, uint64_t>> g_generations;
std::vector<std::shared_ptr<dartplant::DartEntryTarget>> g_targets;
uint64_t g_drained = 0;

int Hook(void* context, void* target, void* replacement, void** backup) {
    auto& owner = *static_cast<Owner*>(context);
    return owner.backend->hook(owner.backend->user_data, target, replacement, backup);
}

int HookPublished(void* context, void* target, void* replacement,
                  DartPlantHostHookTransaction* transaction) {
    auto& owner = *static_cast<Owner*>(context);
    return owner.backend->hook_with_publication(owner.backend->user_data, target, replacement,
                                                transaction);
}

int Unhook(void* context, void* target) {
    auto& owner = *static_cast<Owner*>(context);
    owner.unhooks.fetch_add(1, std::memory_order_relaxed);
    if (owner.fail_unhook.load(std::memory_order_acquire)) return -1;
    return owner.backend->unhook(owner.backend->user_data, target);
}

void OnEnter(DartPlantInvocation*, void* context) {
    static_cast<Owner*>(context)->calls.fetch_add(1, std::memory_order_relaxed);
}

uint64_t Receipt(DartPlantRuntime* runtime, uint32_t label) {
    std::lock_guard lock(runtime->mutex);
    uint64_t count = 0;
    for (const auto& engine : dartplant::RuntimeProcess(runtime).engines) {
        for (const auto& group : engine->isolate_groups) {
            if (!engine->retired && !group->retired && group->isolate_group_identity != 0) ++count;
            const auto& owner = g_owners[label];
            if (label == 0 || owner.method == nullptr ||
                engine->incarnation_epoch != owner.engine ||
                group->incarnation_epoch != owner.group)
                continue;
            const auto& function = owner.method->function;
            const bool bound = function != nullptr && function->owner == owner.receipt &&
                               owner.receipt.image_id != 0 &&
                               owner.receipt.image_incarnation_epoch != 0;
            return (dartplant::IsCurrentRuntimeMethod(runtime, owner.method) ? 1U : 0U) |
                   ((engine->retired || group->retired) ? 2U : 0U) | (bound ? 4U : 0U);
        }
    }
    return label == 0 ? count : 0;
}

uint64_t Activate(DartPlantRuntime* runtime, uint32_t label, uint64_t api_dl_data,
                  const DartPlantLiveVmArm64Registers& registers) {
    if (label == 0) return 0;
    std::string hash;
    std::string features;
    {
        std::lock_guard lock(runtime->mutex);
        const auto& group = dartplant::RuntimeIsolateGroup(runtime);
        if (!group.snapshot.has_value()) return 0;
        hash = group.snapshot->snapshot_hash;
        features = group.snapshot->snapshot_features;
    }
    DartPlantFlutterVmAdapterOptions options{};
    options.struct_size = sizeof(options);
    options.api_version = DARTPLANT_FLUTTER_VM_ADAPTER_API_VERSION;
    options.api_dl_data = reinterpret_cast<void*>(api_dl_data);
    options.thread = registers.thr;
    options.isolate_generation = label;
    options.snapshot_hash = hash.c_str();
    options.snapshot_features = features.c_str();
    DartPlantFlutterVmAdapter* adapter = nullptr;
    auto status = dartplant_flutter_vm_adapter_create(&options, &adapter);
    DartPlantLiveVmBootstrapInfo bootstrap{};
    bootstrap.struct_size = sizeof(bootstrap);
    if (status == DARTPLANT_OK) {
        status = dartplant_runtime_bootstrap_live_vm_from_arm64_registers_with_adapter(
            runtime, &registers, dartplant_flutter_vm_adapter_get(adapter), &bootstrap);
    }
    const auto destroyed = dartplant_flutter_vm_adapter_destroy(adapter);
    if (status != DARTPLANT_OK || destroyed != DARTPLANT_OK) return 0;

    auto& owner = g_owners[label];
    uint64_t engine = 0;
    uint64_t group = 0;
    {
        std::lock_guard lock(runtime->mutex);
        engine = dartplant::RuntimeEngine(runtime).incarnation_epoch;
        group = dartplant::RuntimeIsolateGroup(runtime).incarnation_epoch;
    }
    if (owner.method != nullptr) {
        return owner.engine == engine && owner.group == group && Receipt(runtime, label) == 5
                   ? group
                   : 0;
    }
    const DartPlantMethodQuery query = {
        .struct_size = sizeof(DartPlantMethodQuery),
        .library_uri = "package:dartplant_fixture/main.dart",
        .class_name = "Global",
        .function_name = label == 1       ? "instrumentedAdd"
                         : label % 2 == 0 ? "externalLifecycleB"
                                          : "externalLifecycleC",
        .signature = nullptr,
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    status = dartplant_runtime_find_method(runtime, &query, &owner.method);
    if (status != DARTPLANT_OK || owner.method == nullptr) return 0;
    owner.engine = engine;
    owner.group = group;
    owner.receipt = owner.method->function->owner;
    if (label != 1) {
        owner.backend = dartplant::State().host.binding.load(std::memory_order_acquire);
        if (owner.backend == nullptr || owner.backend->hook == nullptr ||
            owner.backend->unhook == nullptr)
            return 0;
        const DartPlantHostApi api = {
            .struct_size = sizeof(DartPlantHostApi),
            .version = DARTPLANT_HOST_API_VERSION,
            .user_data = &owner,
            .hook = Hook,
            .unhook = Unhook,
            .hook_with_publication =
                owner.backend->hook_with_publication == nullptr ? nullptr : HookPublished,
        };
        dartplant::InstallHostApi(&api, owner.backend->publication_policy);
        const auto* installed = dartplant::State().host.binding.load(std::memory_order_acquire);
        DartPlantRuntimeProfile profile{};
        dartplant_runtime_profile_init_arm64_aot(&profile);
        const DartPlantHookOptions hook_options = {
            .struct_size = sizeof(DartPlantHookOptions),
            .flags = DARTPLANT_HOOK_ALLOW_SHARED_CODE,
            .on_enter = OnEnter,
            .on_leave = nullptr,
            .user_data = &owner,
            .vm_adapter = nullptr,
        };
        status = dartplant_runtime_hook_method_with_profile(runtime, owner.method, &profile,
                                                            &hook_options, &owner.hook);
        __android_log_print(
            status == DARTPLANT_OK ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantModule",
            "DARTPLANT_HOST {event=external_owner_hook, label=%u, status=%d, error=%s}", label,
            status, dartplant_last_error());
        // Restore the exact receipt borrowed by the default runtime. Existing
        // child hooks retain their own immutable failure-injection binding.
        const bool restored = dartplant::State().host.binding.compare_exchange_strong(
            installed, owner.backend, std::memory_order_acq_rel, std::memory_order_acquire);
        if (!restored || status != DARTPLANT_OK || owner.hook == nullptr) return 0;
    }
    return Receipt(runtime, label) == 5 ? group : 0;
}
}  // namespace

// Operations: activate, retire, receipt, prepare shutdown, callback count,
// shutdown receipt, injected drain failure. Every activation runs on that
// group's actual Dart mutator through the register-preserving fixture bridge.
extern "C" uint64_t dartplant_module_external_lifecycle(uint32_t operation, uint32_t label,
                                                        uint64_t api_dl_data, uint64_t thr,
                                                        uint64_t pp, uint64_t heap_bits,
                                                        uint64_t null_value) {
    std::lock_guard lock(g_mutex);
    if (operation == 5) return g_drained;
    auto* runtime = dartplant::DefaultRuntimeInstanceForTesting();
    if (runtime == nullptr || label >= g_owners.size()) return 0;
    auto& owner = g_owners[label];
    uint64_t result = 0;
    if (operation == 0) {
        DartPlantLiveVmArm64Registers registers{};
        registers.struct_size = sizeof(registers);
        registers.thr = thr;
        registers.pp = pp;
        registers.heap_bits = heap_bits;
        registers.null_value = null_value;
        result = Activate(runtime, label, api_dl_data, registers);
    } else if (operation == 1) {
        result = dartplant_runtime_retire_isolate_group(runtime, owner.engine, owner.group) ==
                 DARTPLANT_OK;
    } else if (operation == 2) {
        result = Receipt(runtime, label);
    } else if (operation == 3) {
        if (Receipt(runtime, 0) != 3 || Receipt(runtime, 1) != 5 || Receipt(runtime, 8) != 4 ||
            Receipt(runtime, 9) != 4)
            return 0;
        g_generations.clear();
        g_targets.clear();
        g_drained = 0;
        std::lock_guard runtime_lock(runtime->mutex);
        for (const auto& engine : dartplant::RuntimeProcess(runtime).engines) {
            for (const auto& group : engine->isolate_groups) {
                if (!engine->retired && !group->retired && group->isolate_group_identity != 0)
                    g_generations.emplace_back(group->generation, group->generation->load());
            }
        }
        for (const uint32_t live : {1U, 8U, 9U}) {
            const auto& target = g_owners[live].method->function->code_target;
            if (target == nullptr || target->HookRecord() == nullptr) return 0;
            g_targets.push_back(target);
        }
        result = g_generations.size();
    } else if (operation == 4) {
        result = owner.calls.load(std::memory_order_acquire);
    } else if (operation == 6 && owner.hook != nullptr) {
        owner.fail_unhook.store(true, std::memory_order_release);
        const auto status =
            dartplant_runtime_retire_isolate_group(runtime, owner.engine, owner.group);
        owner.fail_unhook.store(false, std::memory_order_release);
        std::lock_guard runtime_lock(runtime->mutex);
        for (const auto& engine : dartplant::RuntimeProcess(runtime).engines) {
            for (const auto& group : engine->isolate_groups) {
                if (engine->incarnation_epoch != owner.engine ||
                    group->incarnation_epoch != owner.group)
                    continue;
                const auto* root = group->image_set.Root();
                result = status != DARTPLANT_OK && !group->retired && root != nullptr &&
                         root->lifecycle == dartplant::RuntimeImageLifecycleState::kDraining &&
                         owner.unhooks.load() == 1 &&
                         owner.hook->code_target->HookRecord() != nullptr;
            }
        }
    }
    __android_log_print(ANDROID_LOG_INFO, "DartPlantModule",
                        "DARTPLANT_HOST {event=external_owner_operation, op=%u, label=%u, "
                        "result=%llu, engine=%llu, group=%llu}",
                        operation, label, static_cast<unsigned long long>(result),
                        static_cast<unsigned long long>(owner.engine),
                        static_cast<unsigned long long>(owner.group));
    return result;
}

extern "C" bool dartplant_module_lifecycle_finish_shutdown() {
    std::lock_guard lock(g_mutex);
    if (g_generations.empty()) return true;
    const bool passed =
        g_generations.size() == 3 && g_targets.size() == 3 &&
        std::all_of(g_generations.begin(), g_generations.end(),
                    [](const auto& receipt) { return receipt.first->load() > receipt.second; }) &&
        std::all_of(g_targets.begin(), g_targets.end(),
                    [](const auto& target) { return target->HookRecord() == nullptr; }) &&
        !g_owners[8].hook->active.load() && !g_owners[9].hook->active.load();
    g_drained = passed ? 3 : 0;
    __android_log_print(passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantModule",
                        "DARTPLANT_HOST {event=external_owner_shutdown, state=%s, groups=%llu, "
                        "inactive_hooks_detached=%u}",
                        passed ? "pass" : "fail", static_cast<unsigned long long>(g_drained),
                        unsigned(passed));
    if (passed) {
        for (auto& owner : g_owners) {
            if (owner.hook != nullptr) dartplant_release_hook(owner.hook);
            if (owner.method != nullptr) dartplant_release_method(owner.method);
            owner.hook = nullptr;
            owner.method = nullptr;
        }
        g_targets.clear();
        g_generations.clear();
    }
    return passed;
}
