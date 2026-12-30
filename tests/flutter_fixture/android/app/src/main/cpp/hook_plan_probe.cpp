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
DartPlantHookHandle* inline_handle = nullptr;
DartPlantHookCoverageReceipt planned{};
std::atomic_uint64_t enters{0}, leaves{0}, observes{0}, aliases{0}, inline_enters{0}, failures{0};
std::atomic_uint64_t default_identities{0}, unchecked_identities{0};
const dartplant::HostApiBinding* backend = nullptr;
uint32_t installs = 0;
uint32_t unhooks = 0;
uint64_t primary_count_at_remove = 0;

void Enter(DartPlantInvocation* invocation, void* data) {
    const auto* method = dartplant_invocation_requested_method(invocation);
    const char* expected_name = data == &aliases         ? "hookPlanAlias"
                                : data == &inline_enters ? "hookPlanInline"
                                                         : "compute";
    const char* expected_class =
        data == &aliases || data == &inline_enters ? "Global" : "HookPlanSubject";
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

int FailFirstUnhook(void* data, void* target) {
    if (unhooks != 0) return ForwardUnhook(data, target);
    ++unhooks;
    return -1;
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

bool CheckDecoyIdentity(DartPlantRuntime* runtime) {
    DartPlantMethodQuery query = {sizeof(query),
                                  "package:dartplant_fixture/hook_plan_decoy.dart",
                                  "HookPlanSubject",
                                  "compute",
                                  "",
                                  DARTPLANT_ENTRY_DEFAULT};
    DartPlantMethod* method = nullptr;
    const auto status = dartplant_runtime_find_method(runtime, &query, &method);
    const bool found = status == DARTPLANT_OK && method != nullptr &&
                       method->record.library_uri == query.library_uri &&
                       method->record.class_name == query.class_name &&
                       method->record.function_name == query.function_name;
    dartplant_release_method(method);
    // Both libraries contain Global.hookPlanAlias, only main contains hookPlanInline.
    query.class_name = "Global";
    query.function_name = "hookPlanInline";
    method = nullptr;
    const auto missing = dartplant_runtime_find_method(runtime, &query, &method);
    const bool rejected = missing == DARTPLANT_METHOD_NOT_FOUND && method == nullptr;
    dartplant_release_method(method);
    return found && rejected;
}

bool EntryOnly(DartPlantHookHandle* handle, uint32_t mask) {
    DartPlantHookCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    const bool complete = mask == DARTPLANT_ENTRY_MASK_ALL;
    return dartplant_hook_handle_get_coverage(handle, &receipt) == DARTPLANT_OK &&
           receipt.requested_entry_mask == DARTPLANT_ENTRY_MASK_ALL &&
           receipt.proven_entry_mask == mask && receipt.installed_entry_mask == mask &&
           receipt.physical_target_count == 1 && receipt.requested_coverage_complete == complete &&
           receipt.all_entries_covered == complete &&
           receipt.direct_callsite_coverage == DARTPLANT_COVERAGE_UNSUPPORTED &&
           receipt.inline_coverage == DARTPLANT_COVERAGE_UNSUPPORTED;
}

}  // namespace

uint64_t RunHookPlanProbe(DartPlantRuntime* runtime, uint32_t operation, uint64_t expected) {
    bool ok = false;
    DartPlantStatus status = DARTPLANT_OK;
    const auto primary_options = Options(&enters, true);
    switch (operation) {
    case 0: {
        if (plan != nullptr || alias_plan != nullptr || primary != nullptr || observer != nullptr ||
            alias_handle != nullptr || inline_handle != nullptr)
            break;
        enters = leaves = observes = aliases = inline_enters = failures = 0;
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
    case 1:
    case 8: {
        // Reject the strict plan before mutation. Then replace the binding
        // after the real patch and require rollback through its installing host.
        backend = dartplant::State().host.binding.load(std::memory_order_acquire);
        if (backend == nullptr || backend->hook_with_publication != nullptr) break;
        const bool fail_rollback = operation == 8;
        installs = unhooks = 0;
        const DartPlantHostApi failing = {sizeof(failing),
                                          DARTPLANT_HOST_API_VERSION,
                                          nullptr,
                                          ReplaceBindingAfterInstall,
                                          fail_rollback ? FailFirstUnhook : ForwardUnhook,
                                          nullptr};
        dartplant::InstallHostApi(&failing, backend->publication_policy);
        status = dartplant_runtime_install_hook_plan(runtime, plan, &primary_options,
                                                     DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &primary);
        const bool strict_rejected =
            status == DARTPLANT_UNSUPPORTED_ABI && primary == nullptr && installs == 0;
        if (strict_rejected)
            status = dartplant_runtime_install_hook_plan(
                runtime, plan, &primary_options, DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE, &primary);
        dartplant::State().host.binding.store(backend, std::memory_order_release);
        ok = strict_rejected && status == DARTPLANT_PROFILE_MISMATCH && installs == 1 &&
             unhooks == 1;
        if (fail_rollback) {
            DartPlantHookCoverageReceipt retained{};
            retained.struct_size = sizeof(retained);
            ok = ok && primary != nullptr && !dartplant_hook_handle_is_active(primary) &&
                 dartplant_hook_handle_get_coverage(primary, &retained) == DARTPLANT_OK &&
                 retained.installed_entry_mask == 0 && !retained.requested_coverage_complete &&
                 !retained.all_entries_covered;
        } else {
            ok = ok && primary == nullptr;
        }
        break;
    }
    case 9:
        // The still-patched target has just run through its original path.
        ok = primary != nullptr && !dartplant_hook_handle_is_active(primary) &&
             dartplant_hook_handle_is_idle(primary) && enters == 0 && leaves == 0 && unhooks == 1;
        ok = Remove(&primary) && ok && installs == 1 && unhooks == 2;
        break;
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
        DartPlantHookPlan* inline_plan = nullptr;
        const auto inline_options = Options(&inline_enters, false);
        if (status == DARTPLANT_OK)
            status = Build(runtime, "Global", "hookPlanInline", &inline_plan);
        if (status == DARTPLANT_OK)
            status = dartplant_runtime_install_hook_plan(runtime, inline_plan, &inline_options,
                                                         DARTPLANT_HOOK_REQUIRE_ALL_PROVEN,
                                                         &inline_handle);
        dartplant_release_hook_plan(inline_plan);
        ok = status == DARTPLANT_OK;
        ReleasePlans();
        break;
    }
    case 10:
        ok = EntryOnly(primary, 3) && EntryOnly(observer, 3) &&
             EntryOnly(alias_handle, DARTPLANT_ENTRY_MASK_ALL) &&
             EntryOnly(inline_handle, DARTPLANT_ENTRY_MASK_ALL);
        break;
    case 11:
        ok = CheckDecoyIdentity(runtime);
        break;
    case 12:
        return aliases.load();
    case 13:
        return inline_enters.load();
    case 3:
        ok = enters == expected && leaves == expected && observes == expected &&
             aliases == expected / 8 && failures == 0 && default_identities == expected &&
             unchecked_identities == 0 && inline_enters == 0;
        break;
    case 4:
        primary_count_at_remove = enters;
        ok = Remove(&primary) && dartplant_hook_handle_is_active(observer);
        ok = Remove(&inline_handle) && ok;
        ok = Remove(&alias_handle) && ok;
        break;
    case 5:
        ok = enters == primary_count_at_remove && leaves == primary_count_at_remove &&
             observes == expected && failures == 0;
        ok = Remove(&observer) && ok;
        break;
    case 6:
        ok = primary == nullptr && observer == nullptr && alias_handle == nullptr &&
             inline_handle == nullptr && inline_enters == 0 && enters == primary_count_at_remove &&
             leaves == primary_count_at_remove && aliases == primary_count_at_remove / 8 &&
             observes == expected && failures == 0;
        ReleasePlans();
        if (!ok) {
            Remove(&inline_handle);
            Remove(&alias_handle);
            Remove(&observer);
            Remove(&primary);
        }
        break;
    case 7:
        ok = enters == expected && leaves == expected && observes == expected &&
             aliases == expected / 8 && inline_enters == 0 && failures == 0;
        break;
    }
    __android_log_print(
        ok ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantHookPlan",
        "op=%u pass=%u status=%d requested=%x proven=%x targets=%u enters=%llu leaves=%llu observer=%llu alias=%llu inline_enters=%llu errors=%llu expected=%llu default_id=%llu unchecked_id=%llu rollback_installs=%u rollback_unhooks=%u error=%s",
        operation, ok, status, planned.requested_entry_mask, planned.proven_entry_mask,
        planned.physical_target_count, static_cast<unsigned long long>(enters.load()),
        static_cast<unsigned long long>(leaves.load()),
        static_cast<unsigned long long>(observes.load()),
        static_cast<unsigned long long>(aliases.load()),
        static_cast<unsigned long long>(inline_enters.load()),
        static_cast<unsigned long long>(failures.load()), static_cast<unsigned long long>(expected),
        static_cast<unsigned long long>(default_identities.load()),
        static_cast<unsigned long long>(unchecked_identities.load()), installs, unhooks,
        dartplant_last_error());
    return ok ? 1 : 0;
}
