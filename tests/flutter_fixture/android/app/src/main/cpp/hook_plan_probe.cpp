#include "hook_plan_probe.h"

#include <android/log.h>

#include <atomic>

#include "core/internal.h"
#include "dartplant/invocation.h"
#include "dartplant/runtime.h"
#include "fixture_host.h"

namespace {

DartPlantHookPlan* plan = nullptr;
DartPlantHookPlan* alias_plan = nullptr;
DartPlantHookHandle* primary = nullptr;
DartPlantHookHandle* observer = nullptr;
DartPlantHookHandle* alias_handle = nullptr;
DartPlantHookCoverageReceipt planned{};
std::atomic_uint64_t enters{0}, leaves{0}, observes{0}, aliases{0}, failures{0};
std::atomic_uint64_t default_identities{0}, unchecked_identities{0};
const dartplant::HostApiBinding* backend = nullptr;
uint32_t installs = 0;
uint32_t unhooks = 0;
uint64_t primary_count_at_remove = 0;

void Enter(DartPlantInvocation* invocation, void* data) {
    const auto* method = dartplant_invocation_requested_method(invocation);
    const char* expected_name = data == &aliases ? "hookPlanAlias" : "compute";
    const char* expected_class = data == &aliases ? "Global" : "HookPlanSubject";
    if (method == nullptr || method->record.function_name != expected_name ||
        method->record.class_name != expected_class ||
        method->record.library_uri != "package:dartplant_fixture/main.dart") {
        ++failures;
    } else if (data == &enters) {
        if (method->record.entry_kind == DARTPLANT_ENTRY_DEFAULT)
            ++default_identities;
        else if (method->record.entry_kind == DARTPLANT_ENTRY_UNCHECKED)
            ++unchecked_identities;
        else
            ++failures;
    }
    ++*static_cast<std::atomic_uint64_t*>(data);
}

void Leave(DartPlantInvocation*, void*) { ++leaves; }

int ReplaceBindingAfterInstall(void*, void* target, void* replacement, void** backup) {
    ++installs;
    const int status = backend->hook(backend->user_data, target, replacement, backup);
    if (status == 0) dartplant::State().host.binding.store(backend, std::memory_order_release);
    return status;
}

int ForwardUnhook(void*, void* target) {
    ++unhooks;
    return backend->unhook(backend->user_data, target);
}

bool Remove(DartPlantHookHandle** handle) {
    if (*handle == nullptr) return true;
    if (dartplant_unhook_handle(*handle) != DARTPLANT_OK || !dartplant_hook_handle_is_idle(*handle))
        return false;
    dartplant_release_hook_handle(*handle);
    *handle = nullptr;
    return true;
}

void ReleasePlans() {
    dartplant_release_hook_plan(plan);
    dartplant_release_hook_plan(alias_plan);
    plan = alias_plan = nullptr;
}

DartPlantStatus Build(DartPlantRuntime* runtime, const char* cls, const char* name,
                      DartPlantHookPlan** output) {
    const DartPlantMethodQuery query = {
        sizeof(query),          "package:dartplant_fixture/main.dart", cls, name, "",
        DARTPLANT_ENTRY_DEFAULT};
    DartPlantMethod* method = nullptr;
    auto status = dartplant_runtime_find_method(runtime, &query, &method);
    if (status == DARTPLANT_OK) {
        status =
            dartplant_runtime_build_hook_plan(runtime, method, DARTPLANT_ENTRY_MASK_ALL, output);
    }
    dartplant_release_method(method);
    return status;
}

DartPlantHookOptions Options(std::atomic_uint64_t* count, bool leave) {
    return {sizeof(DartPlantHookOptions), 0, Enter, leave ? Leave : nullptr, count, nullptr};
}

}  // namespace

uint64_t RunHookPlanProbe(DartPlantRuntime* runtime, uint32_t operation, uint64_t expected) {
    bool ok = false;
    DartPlantStatus status = DARTPLANT_OK;
    const auto primary_options = Options(&enters, true);
    switch (operation) {
    case 0: {
        if (plan != nullptr || alias_plan != nullptr || primary != nullptr || observer != nullptr ||
            alias_handle != nullptr)
            break;
        enters = leaves = observes = aliases = failures = 0;
        default_identities = unchecked_identities = 0;
        installs = unhooks = 0;
        primary_count_at_remove = 0;
        status = dartplant_fixture::InstallLocalGateHost();
        if (status != DARTPLANT_OK) break;
        status = Build(runtime, "HookPlanSubject", "compute", &plan);
        if (status != DARTPLANT_OK) break;
        planned.struct_size = sizeof(planned);
        status = dartplant_hook_plan_get_coverage(plan, &planned);
        if (status != DARTPLANT_OK) break;
        status = Build(runtime, "Global", "hookPlanAlias", &alias_plan);
        DartPlantHookCoverageReceipt alias{};
        alias.struct_size = sizeof(alias);
        if (status == DARTPLANT_OK) status = dartplant_hook_plan_get_coverage(alias_plan, &alias);
        __android_log_print(
            ANDROID_LOG_INFO, "DartPlantHookPlan",
            "subject entries=%d/%d/%d/%d targets=%u alias entries=%d/%d/%d/%d targets=%u",
            planned.entries[0], planned.entries[1], planned.entries[2], planned.entries[3],
            planned.physical_target_count, alias.entries[0], alias.entries[1], alias.entries[2],
            alias.entries[3], alias.physical_target_count);
        // BaseFlowGraphBuilder::RecordUncheckedEntryPoint coalesces regular
        // AOT entries on these SDKs. A physical callback has one identity.
        ok = status == DARTPLANT_OK && planned.proven_entry_mask == 3 &&
             planned.physical_target_count == 1 && planned.installed_entry_mask == 0 &&
             planned.target_indices[0] == planned.target_indices[1] &&
             !planned.all_entries_covered && planned.entries[2] == DARTPLANT_COVERAGE_UNSUPPORTED &&
             planned.entries[3] == DARTPLANT_COVERAGE_UNSUPPORTED &&
             alias.proven_entry_mask == 15 && alias.physical_target_count == 1;
        break;
    }
    case 1: {
        // Reject the strict plan before mutation. Then replace the binding
        // after the real patch and require rollback through its installing host.
        backend = dartplant::State().host.binding.load(std::memory_order_acquire);
        if (backend == nullptr || backend->hook_with_publication != nullptr) break;
        const DartPlantHostApi failing = {sizeof(failing), DARTPLANT_HOST_API_VERSION,
                                          nullptr,         ReplaceBindingAfterInstall,
                                          ForwardUnhook,   nullptr};
        dartplant::InstallHostApi(&failing, backend->publication_policy);
        status = dartplant_runtime_install_hook_plan(runtime, plan, &primary_options,
                                                     DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &primary);
        const bool strict_rejected =
            status == DARTPLANT_UNSUPPORTED_ABI && primary == nullptr && installs == 0;
        if (strict_rejected)
            status = dartplant_runtime_install_hook_plan(
                runtime, plan, &primary_options, DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE, &primary);
        ok = strict_rejected && status == DARTPLANT_PROFILE_MISMATCH && installs == 1 &&
             unhooks == 1 && primary == nullptr;
        dartplant::State().host.binding.store(backend, std::memory_order_release);
        break;
    }
    case 2: {
        if (enters != 0 || leaves != 0 || primary != nullptr) break;
        status = dartplant_runtime_install_hook_plan(
            runtime, plan, &primary_options, DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE, &primary);
        const auto observer_options = Options(&observes, false);
        if (status == DARTPLANT_OK)
            status = dartplant_runtime_install_hook_plan(
                runtime, plan, &observer_options, DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE, &observer);
        const auto alias_options = Options(&aliases, false);
        if (status == DARTPLANT_OK)
            status = dartplant_runtime_install_hook_plan(runtime, alias_plan, &alias_options,
                                                         DARTPLANT_HOOK_REQUIRE_ALL_PROVEN,
                                                         &alias_handle);
        DartPlantHookCoverageReceipt receipt{}, alias{};
        receipt.struct_size = sizeof(receipt);
        alias.struct_size = sizeof(alias);
        ok = status == DARTPLANT_OK &&
             dartplant_hook_handle_get_coverage(primary, &receipt) == DARTPLANT_OK &&
             receipt.installed_entry_mask == 3 && !receipt.all_entries_covered &&
             dartplant_hook_handle_get_coverage(alias_handle, &alias) == DARTPLANT_OK &&
             alias.installed_entry_mask == 15 && alias.all_entries_covered;
        ReleasePlans();
        break;
    }
    case 3:
        ok = enters == expected && leaves == expected && observes == expected &&
             aliases == expected / 8 && failures == 0 && default_identities == expected &&
             unchecked_identities == 0;
        break;
    case 4:
        primary_count_at_remove = enters;
        ok = Remove(&primary) && dartplant_hook_handle_is_active(observer);
        ok = Remove(&alias_handle) && ok;
        break;
    case 5:
        ok = enters == primary_count_at_remove && leaves == primary_count_at_remove &&
             observes == expected && failures == 0;
        ok = Remove(&observer) && ok;
        break;
    case 6:
        ok = primary == nullptr && observer == nullptr && alias_handle == nullptr &&
             enters == primary_count_at_remove && leaves == primary_count_at_remove &&
             aliases == primary_count_at_remove / 8 && observes == expected && failures == 0;
        ReleasePlans();
        if (!ok) {
            Remove(&alias_handle);
            Remove(&observer);
            Remove(&primary);
        }
        break;
    case 7:
        ok = enters == expected && leaves == expected && observes == expected && failures == 0;
        break;
    }
    __android_log_print(
        ok ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantHookPlan",
        "op=%u pass=%u status=%d requested=%x proven=%x targets=%u enters=%llu leaves=%llu observer=%llu alias=%llu errors=%llu expected=%llu default_id=%llu unchecked_id=%llu rollback_installs=%u rollback_unhooks=%u error=%s",
        operation, ok, status, planned.requested_entry_mask, planned.proven_entry_mask,
        planned.physical_target_count, static_cast<unsigned long long>(enters.load()),
        static_cast<unsigned long long>(leaves.load()),
        static_cast<unsigned long long>(observes.load()),
        static_cast<unsigned long long>(aliases.load()),
        static_cast<unsigned long long>(failures.load()), static_cast<unsigned long long>(expected),
        static_cast<unsigned long long>(default_identities.load()),
        static_cast<unsigned long long>(unchecked_identities.load()), installs, unhooks,
        dartplant_last_error());
    return ok ? 1 : 0;
}
