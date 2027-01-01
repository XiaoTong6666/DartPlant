#include "hook_plan_probe.h"

#include <android/log.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <iterator>
#include <string_view>

#include "core/internal.h"
#include "dart_api_adapter.h"
#include "dartplant/invocation.h"
#include "dartplant/runtime.h"
#include "dispatch_target_set_probe.h"
#include "fixture_host.h"
#include "framework_back_probe.h"
#include "hook_plan_sites.h"
#include "member_probe.h"
#include "receiver_subtype_probe.h"
#include "receiver_type_probe.h"
#include "runtime/runtime_internal.h"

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

struct PositiveState {
    DartPlantHookHandle* late = nullptr;
    DartPlantHookHandle* generic = nullptr;
    DartPlantHookHandle* pair = nullptr;
    DartPlantHookHandle* throwing = nullptr;
    DartPlantHookHandle* reentry = nullptr;
    std::atomic_uint32_t late_enter{0};
    std::atomic_uint32_t late_leave{0};
    std::atomic_uint32_t late_argument_rewrites{0};
    std::atomic_uint32_t late_original_calls{0};
    std::atomic_uint32_t late_result_rewrites{0};
    std::atomic_uint32_t generic_enter{0};
    std::atomic_uint32_t generic_leave{0};
    std::atomic_uint32_t generic_descriptor{0};
    std::atomic_uint32_t generic_type_arguments{0};
    std::atomic_uint32_t pair_enter{0};
    std::atomic_uint32_t pair_leave{0};
    std::atomic_uint32_t throw_enter{0};
    std::atomic_uint32_t throw_leave{0};
    std::atomic_uint32_t throw_exception{0};
    std::atomic_uint32_t reentry_enter{0};
    std::atomic_uint32_t reentry_leave{0};
    std::atomic_uint32_t failures{0};
};

PositiveState& Positive() {
    static PositiveState state;
    return state;
}

void PositiveFailure(const char* where) {
    Positive().failures.fetch_add(1, std::memory_order_relaxed);
    __android_log_print(ANDROID_LOG_ERROR, "DartPlantHookPlan", "positive failure=%s error=%s",
                        where, dartplant_last_error());
}

bool IsPositiveMethod(const DartPlantMethod* method, const char* name) {
    return method != nullptr &&
           method->record.library_uri == "package:dartplant_fixture/main.dart" &&
           method->record.function_name == name;
}

void PositiveEnter(DartPlantInvocation* invocation, void*) {
    const auto* method = dartplant_invocation_requested_method(invocation);
    if (IsPositiveMethod(method, "verifiedAbiInt64")) {
        auto& state = Positive();
        state.late_enter.fetch_add(1, std::memory_order_relaxed);
        DartPlantValue value{};
        if (dartplant_invocation_get_argument(invocation, 0, &value) != DARTPLANT_OK ||
            value.kind != DARTPLANT_VALUE_INT64 || value.raw != 5) {
            PositiveFailure("late argument decode");
            return;
        }
        value.raw += 2;
        if (dartplant_invocation_set_argument(invocation, 0, &value) != DARTPLANT_OK) {
            PositiveFailure("late argument rewrite");
            return;
        }
        state.late_argument_rewrites.fetch_add(1, std::memory_order_relaxed);
        if (dartplant_invocation_call_original(invocation) != DARTPLANT_OK) {
            PositiveFailure("late call original");
            return;
        }
        state.late_original_calls.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (IsPositiveMethod(method, "[tear-off] signatureProbe")) {
        auto& state = Positive();
        state.generic_enter.fetch_add(1, std::memory_order_relaxed);
        DartPlantArgumentsDescriptorInfo descriptor{};
        descriptor.struct_size = sizeof(descriptor);
        if (dartplant_invocation_get_arguments_descriptor(invocation, &descriptor) ==
                DARTPLANT_OK &&
            descriptor.type_args_len == 1 && descriptor.named_count == 2)
            state.generic_descriptor.fetch_add(1, std::memory_order_relaxed);
        DartPlantValue type_arguments{};
        if (dartplant_invocation_get_closure_type_arguments(invocation, &type_arguments) ==
                DARTPLANT_OK &&
            type_arguments.kind == DARTPLANT_VALUE_HEAP_OBJECT)
            state.generic_type_arguments.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (IsPositiveMethod(method, "verifiedAbiPair")) {
        Positive().pair_enter.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (IsPositiveMethod(method, "verifiedAbiThrowingStack")) {
        Positive().throw_enter.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (IsPositiveMethod(method, "compute")) {
        Positive().reentry_enter.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    PositiveFailure("unexpected positive method");
}

void PositiveLeave(DartPlantInvocation* invocation, void*) {
    const auto* method = dartplant_invocation_requested_method(invocation);
    if (IsPositiveMethod(method, "verifiedAbiInt64")) {
        auto& state = Positive();
        state.late_leave.fetch_add(1, std::memory_order_relaxed);
        DartPlantValue value{};
        if (dartplant_invocation_get_result(invocation, &value) != DARTPLANT_OK ||
            value.kind != DARTPLANT_VALUE_INT64 || value.raw != 70000000012ULL) {
            PositiveFailure("late result decode");
            return;
        }
        value.raw += 100;
        if (dartplant_invocation_set_result(invocation, &value) != DARTPLANT_OK) {
            PositiveFailure("late result rewrite");
            return;
        }
        state.late_result_rewrites.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (IsPositiveMethod(method, "[tear-off] signatureProbe")) {
        Positive().generic_leave.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (IsPositiveMethod(method, "verifiedAbiPair")) {
        auto& state = Positive();
        DartPlantValuePair pair{};
        if (dartplant_invocation_get_result_pair(invocation, &pair) != DARTPLANT_OK) {
            PositiveFailure("pair result decode");
            return;
        }
        const DartPlantValue first = pair.first;
        pair.first = pair.second;
        pair.second = first;
        if (dartplant_invocation_set_result_pair(invocation, &pair) != DARTPLANT_OK) {
            PositiveFailure("pair result rewrite");
            return;
        }
        state.pair_leave.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (IsPositiveMethod(method, "verifiedAbiThrowingStack")) {
        Positive().throw_leave.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (IsPositiveMethod(method, "compute")) {
        Positive().reentry_leave.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    PositiveFailure("unexpected positive leave method");
}

void PositiveException(DartPlantInvocation* invocation, void*) {
    if (dartplant_invocation_phase(invocation) != DARTPLANT_INVOCATION_EXCEPTION) {
        PositiveFailure("exception phase");
        return;
    }
    DartPlantValue exception{};
    DartPlantValue stacktrace{};
    if (dartplant_invocation_get_exception(invocation, &exception) != DARTPLANT_OK ||
        dartplant_invocation_get_stacktrace(invocation, &stacktrace) != DARTPLANT_OK ||
        exception.kind != DARTPLANT_VALUE_HEAP_OBJECT ||
        stacktrace.kind != DARTPLANT_VALUE_HEAP_OBJECT) {
        PositiveFailure("exception callback values");
        return;
    }
    Positive().throw_exception.fetch_add(1, std::memory_order_relaxed);
}

void ResetPositive() {
    auto& state = Positive();
    state.late_enter = state.late_leave = state.late_argument_rewrites = 0;
    state.late_original_calls = state.late_result_rewrites = 0;
    state.generic_enter = state.generic_leave = state.generic_descriptor = 0;
    state.generic_type_arguments = 0;
    state.pair_enter = state.pair_leave = 0;
    state.throw_enter = state.throw_leave = state.throw_exception = 0;
    state.reentry_enter = state.reentry_leave = state.failures = 0;
}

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
                      DartPlantHookPlan** output, bool default_only = false) {
    const DartPlantMethodQuery query = {
        sizeof(query),          "package:dartplant_fixture/main.dart", cls, name, "",
        DARTPLANT_ENTRY_DEFAULT};
    DartPlantMethod* method = nullptr;
    auto status = dartplant_runtime_find_method(runtime, &query, &method);
    if (status == DARTPLANT_OK)
        status = dartplant_runtime_build_hook_plan(
            runtime, method,
            default_only ? 1u << DARTPLANT_ENTRY_DEFAULT : DARTPLANT_ENTRY_MASK_ALL, output);
    dartplant_release_method(method);
    return status;
}

DartPlantStatus InstallPositive(DartPlantRuntime* runtime, const char* name,
                                DartPlantHookHandle** output, bool use_vm_adapter = false) {
    // Typed callbacks consume compiler layouts certified for DEFAULT.
    // Profile can expose three more aliases at the same address. Their
    // entry identities do not inherit that certificate. EntryPair exercises
    // alias deduplication separately.
    DartPlantHookPlan* positive_plan = nullptr;
    const bool typed = std::strcmp(name, "compute") != 0;
    DartPlantStatus status = Build(runtime, typed ? "Global" : "HookPlanSubject", name,
                                   &positive_plan, /*default_only=*/typed);
    if (status != DARTPLANT_OK) {
        __android_log_print(ANDROID_LOG_ERROR, "DartPlantHookPlan",
                            "positive resolve name=%s status=%d error=%s", name, status,
                            dartplant_last_error());
        return status;
    }
    auto* adapter = use_vm_adapter ? dartplant_fixture_dart_api_adapter() : nullptr;
    if (use_vm_adapter && !adapter) {
        dartplant_release_hook_plan(positive_plan);
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const DartPlantHookOptions options = {
        sizeof(DartPlantHookOptions), 0, PositiveEnter, PositiveLeave, nullptr, adapter};
    const auto policy =
        typed ? DARTPLANT_HOOK_REQUIRE_ALL_PROVEN : DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE;
    status = dartplant_runtime_install_hook_plan(runtime, positive_plan, &options, policy, output);
    __android_log_print(ANDROID_LOG_INFO, "DartPlantHookPlan",
                        "positive install name=%s status=%d error=%s", name, status,
                        dartplant_last_error());
    dartplant_release_hook_plan(positive_plan);
    return status;
}

struct SiteProbe {
    DartPlantHookHandle* handle = nullptr;
    std::atomic_uint32_t calls{0};
};
SiteProbe sites[4];

// Discovery consumes only the live directory and machine code. kSites is read
// afterwards as an independent compiler oracle, never as discovery input.
struct CallerDiscoveryProbe {
    DartPlantCallRelationSet* relations = nullptr;
    DartPlantCallRelationSetReceipt receipt{};
    std::array<DartPlantDiscoveredCallRelation, 2> selected{};
    std::array<DartPlantHookPlan*, 2> plans{};
    std::array<DartPlantHookHandle*, 2> handles{};
    std::array<std::atomic_uint32_t, 2> enters{};
    std::array<std::atomic_uint32_t, 2> leaves{};
    std::atomic_uint32_t failures{0};
    uint32_t checkpoints = 0;
    bool active = false;
} caller_discovery;

void CallerDiscoveryEnter(DartPlantInvocation* invocation, void* data) {
    auto& probe = caller_discovery;
    const auto index =
        static_cast<size_t>(static_cast<std::atomic_uint32_t*>(data) - probe.enters.data());
    const auto* method = dartplant_invocation_requested_method(invocation);
    if (index >= probe.enters.size() || !method ||
        method->record.library_uri != "package:dartplant_fixture/main.dart" ||
        method->record.function_name != "hookPlanAlias" ||
        dartplant_invocation_phase(invocation) != DARTPLANT_INVOCATION_ENTER) {
        ++probe.failures;
        return;
    }
    ++probe.enters[index];
}

void CallerDiscoveryLeave(DartPlantInvocation*, void* data) {
    auto& probe = caller_discovery;
    const auto index =
        static_cast<size_t>(static_cast<std::atomic_uint32_t*>(data) - probe.enters.data());
    if (index < probe.leaves.size())
        ++probe.leaves[index];
    else
        ++probe.failures;
}

bool CloseCallerDiscovery() {
    auto& probe = caller_discovery;
    bool ok = true;
    for (auto& handle : probe.handles) {
        if (handle && probe.active) {
            DartPlantSemanticCoverageReceipt receipt{};
            receipt.struct_size = sizeof(receipt);
            if (dartplant_unhook_handle(handle) != DARTPLANT_OK ||
                dartplant_hook_handle_get_semantic_coverage(handle, &receipt) != DARTPLANT_OK ||
                !receipt.has_site || receipt.site_installed || receipt.site_hits != 16 ||
                receipt.leave_count != 16)
                ok = false;
        }
        if (!Remove(&handle)) ok = false;
    }
    probe.active = !ok;
    return ok;
}

bool PrepareCallerDiscovery(DartPlantRuntime* runtime) {
#if defined(DARTPLANT_FIXTURE_SITES)
    auto& probe = caller_discovery;
    for (const auto* handle : probe.handles)
        if (handle) return false;
    for (auto& selected : probe.plans) {
        dartplant_release_hook_plan(selected);
        selected = nullptr;
    }
    dartplant_release_call_relation_set(probe.relations);
    probe.relations = nullptr;
    probe.receipt = {};
    probe.receipt.struct_size = sizeof(probe.receipt);
    for (auto& count : probe.enters) count = 0;
    for (auto& count : probe.leaves) count = 0;
    probe.failures = probe.checkpoints = 0;
    probe.active = false;
    DartPlantHookPlan* parent = nullptr;
    auto status = Build(runtime, "Global", "hookPlanAlias", &parent);
    if (status == DARTPLANT_OK)
        status =
            dartplant_runtime_discover_direct_callers(runtime, parent, nullptr, &probe.relations);
    dartplant_release_hook_plan(parent);
    if (status == DARTPLANT_OK)
        status = dartplant_call_relation_set_get_receipt(probe.relations, &probe.receipt);
    if (status != DARTPLANT_OK || probe.receipt.relation_count < 2 ||
        !probe.receipt.scanned_callers || !probe.receipt.scanned_bytes) {
        __android_log_print(ANDROID_LOG_ERROR, "DartPlantCallerDiscovery",
                            "discovery failed status=%d error=%s", status, dartplant_last_error());
        return false;
    }
    const auto* image =
        dartplant::RuntimeIsolateGroup(runtime).image_set.FindById(probe.receipt.image_id);
    if (!image) return false;
    std::array<uint32_t, 2> matches{};
    uint32_t decoys = 0;
    for (size_t index = 0; index < probe.receipt.relation_count; ++index) {
        DartPlantDiscoveredCallRelation relation{};
        relation.struct_size = sizeof(relation);
        if (dartplant_call_relation_set_get_relation(probe.relations, index, &relation) !=
            DARTPLANT_OK)
            return false;
        if (!std::strcmp(relation.caller.library_uri,
                         "package:dartplant_fixture/hook_plan_decoy.dart"))
            ++decoys;
        for (size_t selected = 0; selected < probe.selected.size(); ++selected) {
            const auto& oracle = kSites[selected];
            if (std::strcmp(relation.caller.library_uri, "package:dartplant_fixture/main.dart") ||
                std::strcmp(relation.caller.function_name, oracle.caller))
                continue;
            const auto expected_start =
                image->snapshot.ResolveInstructionVa(image->module, oracle.caller_va);
            const auto& owner = relation.caller;
            constexpr uint32_t required =
                DARTPLANT_RELATION_CURRENT_OWNER | DARTPLANT_RELATION_CALLER_IMAGE |
                DARTPLANT_RELATION_CALLER_RANGE | DARTPLANT_RELATION_CALLER_FINGERPRINT |
                DARTPLANT_RELATION_CALL_INSTRUCTION | DARTPLANT_RELATION_DIRECT_TARGET |
                DARTPLANT_RELATION_CALLER_LIVE_IDENTITY | DARTPLANT_RELATION_CALLER_UNIQUE_CODE;
            if (!expected_start || relation.caller_payload_start != *expected_start ||
                relation.caller_size != oracle.caller_size || owner.call_offset != oracle.offset ||
                owner.observed.hits || relation.call_pc != *expected_start + oracle.offset ||
                owner.observed.pc != relation.call_pc + 4 ||
                image->RuntimeAddressToElfVa(relation.target_entry) != oracle.target_va ||
                owner.runtime_generation != probe.receipt.runtime_generation ||
                owner.engine_incarnation_epoch != probe.receipt.engine_incarnation_epoch ||
                owner.isolate_group_incarnation_epoch !=
                    probe.receipt.isolate_group_incarnation_epoch ||
                owner.image_id != probe.receipt.image_id ||
                owner.image_incarnation_epoch != probe.receipt.image_incarnation_epoch ||
                (relation.instruction >> 26) != 0x25 || !relation.matched_entry_mask ||
                (relation.evidence_mask & required) != required ||
                (relation.evidence_mask & DARTPLANT_RELATION_INLINE_ATTRIBUTION))
                return false;
            if (++matches[selected] != 1) return false;
            probe.selected[selected] = relation;
            if (dartplant_runtime_build_discovered_site_hook_plan(
                    runtime, probe.relations, index, &probe.plans[selected]) != DARTPLANT_OK)
                return false;
            DartPlantHookCoverageReceipt coverage{};
            coverage.struct_size = sizeof(coverage);
            if (dartplant_hook_plan_get_coverage(probe.plans[selected], &coverage) !=
                    DARTPLANT_OK ||
                coverage.requested_entry_mask != relation.matched_entry_mask ||
                coverage.proven_entry_mask != relation.matched_entry_mask ||
                coverage.physical_target_count != 1 || coverage.all_entries_covered)
                return false;
        }
    }
    if (matches[0] != 1 || matches[1] != 1 || decoys) return false;
    __android_log_print(ANDROID_LOG_INFO, "DartPlantCallerDiscovery",
                        "phase=discovered pass=1 relations=%u scanned_callers=%u scanned_bytes=%u "
                        "direct_calls=%u shared_callers=%u unsupported_callers=%u "
                        "retained_scope_complete=%u selected=2 oracle_matches=2 decoy_relations=0 "
                        "scope=retained_same_image caller_graph_complete=0",
                        probe.receipt.relation_count, probe.receipt.scanned_callers,
                        probe.receipt.scanned_bytes, probe.receipt.direct_calls,
                        probe.receipt.shared_callers, probe.receipt.unsupported_callers,
                        unsigned(probe.receipt.retained_scope_complete));
    for (const auto& relation : probe.selected)
        __android_log_print(
            ANDROID_LOG_INFO, "DartPlantCallerDiscovery",
            "caller=%s offset=%u size=%u entry_mask=%u evidence=%u call_pc=%llu "
            "target=%llu generation=%llu engine=%llu group=%llu image=%llu epoch=%llu",
            relation.caller.function_name, relation.caller.call_offset, relation.caller_size,
            relation.matched_entry_mask, relation.evidence_mask,
            static_cast<unsigned long long>(relation.call_pc),
            static_cast<unsigned long long>(relation.target_entry),
            static_cast<unsigned long long>(probe.receipt.runtime_generation),
            static_cast<unsigned long long>(probe.receipt.engine_incarnation_epoch),
            static_cast<unsigned long long>(probe.receipt.isolate_group_incarnation_epoch),
            static_cast<unsigned long long>(probe.receipt.image_id),
            static_cast<unsigned long long>(probe.receipt.image_incarnation_epoch));
    return true;
#else
    (void) runtime;
    return false;
#endif
}

bool CheckDiscoveredSite(DartPlantRuntime* runtime, size_t index, uint32_t expected) {
    auto& probe = caller_discovery;
    DartPlantSemanticCoverageReceipt semantic{};
    semantic.struct_size = sizeof(semantic);
    if (dartplant_hook_handle_get_semantic_coverage(probe.handles[index], &semantic) !=
            DARTPLANT_OK ||
        !semantic.has_site || semantic.site_kind != DARTPLANT_SITE_DIRECT ||
        !semantic.site_installed || semantic.site_hits != expected ||
        semantic.leave_count != expected ||
        semantic.inline_attribution != DARTPLANT_COVERAGE_UNKNOWN ||
        semantic.eliminated_boundary_coverage != DARTPLANT_COVERAGE_UNSUPPORTED)
        return false;
    if (!expected) return true;
    DartPlantCallerIdentity identity{};
    identity.struct_size = sizeof(identity);
    const auto& selected = probe.selected[index];
    return dartplant_runtime_resolve_observed_caller(runtime, probe.handles[index], 0, 0,
                                                     &identity) == DARTPLANT_OK &&
           !std::strcmp(identity.library_uri, selected.caller.library_uri) &&
           !std::strcmp(identity.function_name, selected.caller.function_name) &&
           identity.observed.pc == selected.caller.observed.pc &&
           identity.observed.hits == expected &&
           identity.call_offset == selected.caller.call_offset;
}

bool RunCallerDiscovery(DartPlantRuntime* runtime, uint32_t operation, uint64_t expected,
                        int64_t body_calls) {
    auto& probe = caller_discovery;
    if (operation == 200) return PrepareCallerDiscovery(runtime);
    if (operation == 201) {
        if (probe.active || !probe.plans[0] || !probe.plans[1] ||
            dartplant_fixture::InstallLocalGateHost() != DARTPLANT_OK)
            return false;
        for (size_t index = 0; index < probe.handles.size(); ++index) {
            const DartPlantHookOptions options = {sizeof(options),      0,
                                                  CallerDiscoveryEnter, CallerDiscoveryLeave,
                                                  &probe.enters[index], nullptr};
            const auto status = dartplant_runtime_install_hook_plan(
                runtime, probe.plans[index], &options, DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE,
                &probe.handles[index]);
            if (status != DARTPLANT_OK || !CheckDiscoveredSite(runtime, index, 0)) {
                CloseCallerDiscovery();
                return false;
            }
        }
        probe.active = true;
        __android_log_print(ANDROID_LOG_INFO, "DartPlantCallerDiscovery",
                            "phase=installed pass=1 selected=2 enter=0 leave=0 active=1");
        return true;
    }
    if (operation == 202) {
        if (!probe.active || expected < 1 || expected > 64 || expected != probe.checkpoints + 1)
            return false;
        const auto round = static_cast<uint32_t>((expected - 1) / 4);
        const auto phase = static_cast<uint32_t>((expected - 1) % 4 + 1);
        const std::array<uint32_t, 2> wanted = {round + 1, round + uint32_t(phase >= 2)};
        if (body_calls != round * 3 + std::min(phase, 3u) || probe.failures) return false;
        for (size_t index = 0; index < wanted.size(); ++index)
            if (probe.enters[index] != wanted[index] || probe.leaves[index] != wanted[index] ||
                !CheckDiscoveredSite(runtime, index, wanted[index]))
                return false;
        ++probe.checkpoints;
        if (expected == 64)
            __android_log_print(
                ANDROID_LOG_INFO, "DartPlantCallerDiscovery",
                "phase=active pass=1 rounds=16 enter=32 leave=32 original=48 "
                "direct=16 optimized=16 filtered=32 checkpoints=64 failures=0 active=1");
        return true;
    }
    if (operation == 203) {
        const bool completed = probe.active && probe.checkpoints == 64;
        return CloseCallerDiscovery() && completed;
    }
    if (operation == 204) {
        const bool ok = !probe.active && !probe.handles[0] && !probe.handles[1] &&
                        probe.checkpoints == 64 && !probe.failures && body_calls == 48 &&
                        probe.enters[0] == 16 && probe.enters[1] == 16 && probe.leaves[0] == 16 &&
                        probe.leaves[1] == 16;
        if (ok)
            __android_log_print(
                ANDROID_LOG_INFO, "DartPlantCallerDiscovery",
                "phase=restored pass=1 rounds=16 enter=32 leave=32 original=48 "
                "direct=16 optimized=16 filtered=32 checkpoints=64 failures=0 active=0");
        for (auto& selected : probe.plans) {
            dartplant_release_hook_plan(selected);
            selected = nullptr;
        }
        dartplant_release_call_relation_set(probe.relations);
        probe.relations = nullptr;
        return ok;
    }
    return false;
}

bool CheckSite(const SiteProbe& probe, unsigned kind, bool installed) {
    DartPlantSemanticCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    return dartplant_hook_handle_get_semantic_coverage(probe.handle, &receipt) == DARTPLANT_OK &&
           receipt.has_site && receipt.site_kind == kind &&
           receipt.site_evidence == DARTPLANT_COVERAGE_PROVEN &&
           receipt.site_installed == installed && receipt.site_hits == probe.calls.load() &&
           receipt.leave_count == receipt.site_hits &&
           receipt.inline_attribution == (kind == DARTPLANT_SITE_INLINE_LEAF
                                              ? DARTPLANT_COVERAGE_PROVEN
                                              : DARTPLANT_COVERAGE_UNKNOWN) &&
           receipt.eliminated_boundary_coverage == DARTPLANT_COVERAGE_UNSUPPORTED;
}

bool CheckCaller(DartPlantRuntime* runtime, const SiteProbe& probe, unsigned kind, bool report) {
#if defined(DARTPLANT_FIXTURE_SITES)
    const auto& proof = kSites[kind];
    DartPlantCallerIdentity identity{};
    identity.struct_size = sizeof(identity);
    const auto status =
        dartplant_runtime_resolve_observed_caller(runtime, probe.handle, 0, 0, &identity);
    if (status != DARTPLANT_OK || std::strcmp(identity.function_name, proof.caller) ||
        std::strcmp(identity.library_uri, "package:dartplant_fixture/main.dart") ||
        identity.call_offset != proof.offset || identity.observed.hits != probe.calls) {
        __android_log_print(ANDROID_LOG_ERROR, "DartPlantRelation",
                            "caller mismatch %u status=%d name=%s offset=%u expected=%u", kind,
                            status, identity.function_name, identity.call_offset,
                            unsigned(proof.offset));
        return false;
    }
    if (report)
        __android_log_print(ANDROID_LOG_INFO, "DartPlantRelation",
                            "site=%u caller=%s hits=%u depth=%u frames=%s", kind, proof.caller,
                            probe.calls.load(), kSiteInlineDepths[kind], kSiteInlineFrames[kind]);
    return true;
#else
    (void) runtime;
    (void) probe;
    (void) kind;
    (void) report;
    return false;
#endif
}

bool CheckFutureKind(DartPlantRuntime* runtime, const char* name, bool suspendable) {
    const DartPlantMethodQuery query = {
        sizeof(query),          "package:dartplant_fixture/main.dart", "Global", name, "",
        DARTPLANT_ENTRY_DEFAULT};
    DartPlantMethod* method = nullptr;
    auto status = dartplant_runtime_find_method(runtime, &query, &method);
    bool ok = status == DARTPLANT_OK && method->function &&
              method->function->source == dartplant::DartFunctionSource::kLiveVm &&
              method->function->is_suspendable == suspendable;
    if (!ok)
        __android_log_print(ANDROID_LOG_ERROR, "DartPlantBehavior", "%s status=%d suspendable=%d",
                            name, status,
                            method && method->function && method->function->is_suspendable);
    dartplant_release_method(method);
    return ok;
}

bool RemoveSites(DartPlantRuntime* runtime) {
    bool ok = true;
    for (unsigned i = std::size(sites); i-- > 0;) {
        auto& probe = sites[i];
        if (!probe.handle) continue;
        const bool active = CheckSite(probe, i, true) && CheckCaller(runtime, probe, i, true);
        const bool stopped =
            dartplant_unhook_handle(probe.handle) == DARTPLANT_OK && CheckSite(probe, i, false);
        if (active && stopped)
            __android_log_print(ANDROID_LOG_INFO, "DartPlantHookPlan",
                                "semantic site=%u installed=1 before=0 observed=%u after=0 "
                                "inline_attributed=%u boundary_supported=0",
                                i, probe.calls.load(), unsigned(i == DARTPLANT_SITE_INLINE_LEAF));
        ok = Remove(&probe.handle) && active && stopped && ok;
    }
    return ok;
}

bool InstallSites(DartPlantRuntime* runtime) {
#if defined(DARTPLANT_FIXTURE_SITES)
    static_assert(std::size(kSites) == std::size(sites));
    for (const auto& proof : kSites) {
        auto& probe = sites[proof.kind];
        if (probe.handle) return false;
        probe.calls = 0;
        const auto* parent = proof.target_va ? alias_plan : plan;
        DartPlantHookPlan* selected = nullptr;
        auto bad = proof;
        bad.fingerprint = "stale";
        DartPlantCallRelationDiagnostics preflight{};
        preflight.struct_size = sizeof(preflight);
        if (dartplant_runtime_diagnose_call_relation(runtime, parent, &bad, &preflight) !=
                DARTPLANT_FINGERPRINT_MISMATCH ||
            preflight.reject_reason != DARTPLANT_REJECT_ARTIFACT_MISMATCH ||
            !(preflight.evidence_mask & DARTPLANT_RELATION_CALLER_RANGE) ||
            (preflight.evidence_mask & DARTPLANT_RELATION_CALLER_FINGERPRINT) ||
            dartplant_runtime_build_site_hook_plan(runtime, parent, &bad, &selected) !=
                DARTPLANT_FINGERPRINT_MISMATCH ||
            selected) {
            dartplant_release_hook_plan(selected);
            return false;
        }
        const bool direct =
            proof.kind == DARTPLANT_SITE_DIRECT || proof.kind == DARTPLANT_SITE_INLINE_LEAF;
        const uint32_t required =
            DARTPLANT_RELATION_CURRENT_OWNER | DARTPLANT_RELATION_CALLER_IMAGE |
            DARTPLANT_RELATION_CALLER_RANGE | DARTPLANT_RELATION_CALLER_FINGERPRINT |
            DARTPLANT_RELATION_CALL_INSTRUCTION |
            (direct ? DARTPLANT_RELATION_DIRECT_TARGET : DARTPLANT_RELATION_DISPATCH_FILTER) |
            (proof.kind == DARTPLANT_SITE_INLINE_LEAF ? DARTPLANT_RELATION_INLINE_ATTRIBUTION : 0u);
        constexpr uint32_t sources =
            DARTPLANT_RELATION_LIVE_ENTRY | DARTPLANT_RELATION_ARTIFACT_ENTRY;
        if (dartplant_runtime_diagnose_call_relation(runtime, parent, &proof, &preflight) !=
                DARTPLANT_OK ||
            !(preflight.evidence_mask & sources) ||
            (preflight.evidence_mask & ~sources) != required)
            return false;
        auto status = dartplant_runtime_build_site_hook_plan(runtime, parent, &proof, &selected);
        DartPlantCallRelationDiagnostics bound{};
        bound.struct_size = sizeof(bound);
        if (status == DARTPLANT_OK &&
            (dartplant_runtime_diagnose_call_relation(runtime, selected, nullptr, &bound) !=
                 DARTPLANT_OK ||
             bound.evidence_mask != preflight.evidence_mask || !bound.has_site ||
             bound.site_kind != proof.kind || bound.physical_target_count != 1 ||
             bound.eliminated_boundary_coverage != DARTPLANT_COVERAGE_UNSUPPORTED))
            status = DARTPLANT_PROFILE_MISMATCH;
        if (status == DARTPLANT_OK)
            __android_log_print(ANDROID_LOG_INFO, "DartPlantHookPlan",
                                "relation=%u evidence=%u stale_rejected=1 bound=1",
                                unsigned(proof.kind), bound.evidence_mask);
        const DartPlantHookOptions options = {
            sizeof(options),
            0,
            [](DartPlantInvocation*, void* data) { ++static_cast<SiteProbe*>(data)->calls; },
            nullptr,
            &probe,
            nullptr};
        if (status == DARTPLANT_OK)
            status = dartplant_runtime_install_hook_plan(
                runtime, selected, &options, DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE, &probe.handle);
        dartplant_release_hook_plan(selected);
        DartPlantEntryCoverage coverage{};
        DartPlantCallSiteKind kind{};
        if (status == DARTPLANT_OK)
            status = dartplant_hook_handle_get_site_coverage(probe.handle, &kind, &coverage);
        __android_log_print(ANDROID_LOG_INFO, "DartPlantHookPlan",
                            "site=%s kind=%u status=%d coverage=%d", proof.caller, kind, status,
                            coverage);
        if (status != DARTPLANT_OK || coverage != DARTPLANT_COVERAGE_HOOKED || kind != proof.kind ||
            probe.calls != 0 || !CheckSite(probe, kind, true))
            return false;
    }
    return true;
#else
    (void) runtime;
    return false;
#endif
}

constexpr char kPairUri[] = "package:dartplant_fixture/method_counterexamples.dart";
struct EntryPairProbe {
    DartPlantHookHandle* handle = nullptr;
    uint32_t targets = 0;
    uint32_t normal = 0;
    uint32_t unchecked = 0;
    uint32_t leaves = 0;
    bool valid = true;
} pair_probe;

void PairEnter(DartPlantInvocation* invocation, void*) {
    const auto* method = dartplant_invocation_requested_method(invocation);
    if (!method || method->record.library_uri != kPairUri ||
        method->record.class_name != "EntryPair" || method->record.function_name != "take") {
        pair_probe.valid = false;
    } else if (method->record.entry_kind == DARTPLANT_ENTRY_DEFAULT) {
        ++pair_probe.normal;
    } else if (method->record.entry_kind == DARTPLANT_ENTRY_UNCHECKED) {
        ++pair_probe.unchecked;
    } else {
        pair_probe.valid = false;
    }
}

void PairLeave(DartPlantInvocation*, void*) { ++pair_probe.leaves; }

bool PairReceiptMatches(bool installed) {
    DartPlantSemanticCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    return dartplant_hook_handle_get_semantic_coverage(pair_probe.handle, &receipt) ==
               DARTPLANT_OK &&
           receipt.installed_entry_mask == (installed ? 3u : 0u) &&
           receipt.target_hits[0] == pair_probe.normal &&
           receipt.target_hits[1] == pair_probe.unchecked &&
           receipt.leave_count == pair_probe.leaves && !receipt.has_site;
}

uint32_t InstallEntryPair(DartPlantRuntime* runtime) {
    if (pair_probe.handle) return 0;
    pair_probe = {};
    const DartPlantMethodQuery query = {sizeof(query), kPairUri, "EntryPair",
                                        "take",        "",       DARTPLANT_ENTRY_DEFAULT};
    DartPlantMethod* method = nullptr;
    DartPlantHookPlan* candidate = nullptr;
    auto status = dartplant_runtime_find_method(runtime, &query, &method);
    constexpr uint32_t mask = (1u << DARTPLANT_ENTRY_DEFAULT) | (1u << DARTPLANT_ENTRY_UNCHECKED);
    if (status == DARTPLANT_OK)
        status = dartplant_runtime_build_hook_plan(runtime, method, mask, &candidate);
    dartplant_release_method(method);
    DartPlantHookCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    if (status == DARTPLANT_OK) status = dartplant_hook_plan_get_coverage(candidate, &receipt);
    const auto count = receipt.physical_target_count;
    const bool planned_ok = status == DARTPLANT_OK && receipt.proven_entry_mask == mask &&
                            receipt.installed_entry_mask == 0 &&
                            receipt.requested_coverage_complete && receipt.target_indices[0] == 0 &&
                            (count == 1 || count == 2) && receipt.target_indices[1] == count - 1;
    const DartPlantHookOptions options = {sizeof(options), 0,       PairEnter,
                                          PairLeave,       nullptr, nullptr};
    if (planned_ok)
        status = dartplant_runtime_install_hook_plan(
            runtime, candidate, &options, DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &pair_probe.handle);
    dartplant_release_hook_plan(candidate);
    if (status == DARTPLANT_OK && pair_probe.handle)
        status = dartplant_hook_handle_get_coverage(pair_probe.handle, &receipt);
    const bool ok = planned_ok && status == DARTPLANT_OK && pair_probe.handle &&
                    PairReceiptMatches(true) && receipt.installed_entry_mask == mask &&
                    receipt.physical_target_count == count && receipt.requested_coverage_complete &&
                    !receipt.all_entries_covered;
    __android_log_print(ok ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantHookPlan",
                        "EntryPair.take status=%d targets=%u indices=%u/%u installed=%x error=%s",
                        status, count, receipt.target_indices[0], receipt.target_indices[1],
                        receipt.installed_entry_mask, ok ? "" : dartplant_last_error());
    if (!ok) {
        Remove(&pair_probe.handle);
        return 0;
    }
    pair_probe.targets = count;
    return count;
}

bool CheckEntryPair(uint64_t calls) {
    const auto& p = pair_probe;
    const auto unchecked = p.targets == 2 ? calls / 2 : 0;
    return p.valid && p.normal == calls - unchecked && p.unchecked == unchecked &&
           p.leaves == calls;
}

bool RemovePositive() {
    auto& state = Positive();
    bool ok = true;
    for (auto* handle : {&state.reentry, &state.throwing, &state.pair, &state.generic, &state.late})
        ok = Remove(handle) && ok;
    return ok;
}

bool PositiveHandlesClear() {
    return Positive().late == nullptr && Positive().generic == nullptr &&
           Positive().pair == nullptr && Positive().throwing == nullptr &&
           Positive().reentry == nullptr;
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

uint64_t RunHookPlanProbe(DartPlantRuntime* runtime, uint32_t operation, uint64_t expected,
                          int64_t value) {
    bool ok = false;
    DartPlantStatus status = DARTPLANT_OK;
    if (operation >= 70 && operation <= 74)
        return RunReceiverTypeProbe(runtime, operation, expected, value);
    if (operation >= 75 && operation <= 79)
        return RunReceiverSubtypeProbe(runtime, operation, expected, value);
    if (operation >= 200 && operation <= 204)
        return RunCallerDiscovery(runtime, operation, expected, value);
    if (operation >= 300 && operation <= 310)
        return RunFrameworkBackProbe(runtime, operation, expected, value);
    if (operation == 63) {
        const bool pass = CheckFutureKind(runtime, "hookPlanPlainFuture", false) &&
                          CheckFutureKind(runtime, "hookPlanAwaitFuture", true);
        __android_log_print(ANDROID_LOG_INFO, "DartPlantBehavior", "op=63 step=0 pass=%u",
                            unsigned(pass));
        return pass;
    }
    if (operation >= 60 && operation <= 69)
        return RunDispatchTargetSetProbe(runtime, operation, expected, value);
    if (IsMemberOperation(operation)) {
        if ((operation == 50 || operation == 52) &&
            dartplant_fixture::InstallLocalGateHost() != DARTPLANT_OK)
            return 0;
        return RunMemberProbe(runtime, operation, expected, value, nullptr);
    }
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
             !planned.requested_coverage_complete && !planned.all_entries_covered &&
             planned.entries[2] == DARTPLANT_COVERAGE_UNSUPPORTED &&
             planned.entries[3] == DARTPLANT_COVERAGE_UNSUPPORTED &&
             alias.proven_entry_mask == 15 && alias.physical_target_count == 1 &&
             alias.requested_coverage_complete && alias.all_entries_covered &&
             alias.installed_entry_mask == 0;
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
                                          nullptr,
                                          0};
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
        ok = status == DARTPLANT_OK && InstallSites(runtime);
        if (!ok) RemoveSites(runtime);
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
    case 14: {
        // Positive semantic corpus. Each method is installed through the same
        // HookPlan API; the callback dispatch stays method-agnostic and only
        // the fixture's assertions distinguish the ABI values.
        if (!PositiveHandlesClear()) break;
        ResetPositive();
        status = dartplant_fixture::InstallLocalGateHost();
        if (status == DARTPLANT_OK)
            status = InstallPositive(runtime, "verifiedAbiInt64", &Positive().late);
        if (status == DARTPLANT_OK)
            status =
                InstallPositive(runtime, "[tear-off] signatureProbe", &Positive().generic, true);
        if (status == DARTPLANT_OK)
            status = InstallPositive(runtime, "verifiedAbiPair", &Positive().pair, true);
        if (status == DARTPLANT_OK)
            status =
                InstallPositive(runtime, "verifiedAbiThrowingStack", &Positive().throwing, true);
        if (status == DARTPLANT_OK) {
            status = dartplant_hook_handle_set_exception_callback(Positive().throwing,
                                                                  PositiveException, nullptr);
        }
        if (status == DARTPLANT_OK)
            status = InstallPositive(runtime, "compute", &Positive().reentry);
        ok = status == DARTPLANT_OK && !PositiveHandlesClear();
        if (!ok) RemovePositive();
        __android_log_print(
            ok ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantHookPlan",
            "positive prepare pass=%u status=%d handles=%u/%u/%u/%u/%u error=%s",
            static_cast<unsigned>(ok), status, static_cast<unsigned>(Positive().late != nullptr),
            static_cast<unsigned>(Positive().generic != nullptr),
            static_cast<unsigned>(Positive().pair != nullptr),
            static_cast<unsigned>(Positive().throwing != nullptr),
            static_cast<unsigned>(Positive().reentry != nullptr), dartplant_last_error());
        break;
    }
    case 15: {
        const auto& state = Positive();
        const bool late_ok = state.late_enter == 1 && state.late_leave == 1 &&
                             state.late_argument_rewrites == 1 && state.late_original_calls == 1 &&
                             state.late_result_rewrites == 1;
        const bool generic_ok = state.generic_enter == 1 && state.generic_leave == 1 &&
                                state.generic_descriptor == 1 && state.generic_type_arguments == 1;
        const bool pair_ok = state.pair_enter == 1 && state.pair_leave == 1;
        const bool throw_ok =
            state.throw_enter == 2 && state.throw_leave == 1 && state.throw_exception == 1;
        const bool reentry_ok = state.reentry_enter == 3 && state.reentry_leave == 3;
        ok = late_ok && generic_ok && pair_ok && throw_ok && reentry_ok && state.failures == 0;
        __android_log_print(
            ok ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantHookPlan",
            "positive callbacks pass=%u late=%u/%u arg=%u original=%u result=%u generic=%u/%u descriptor=%u type_args=%u pair=%u/%u throw=%u/%u exception=%u reentry=%u/%u failures=%u",
            static_cast<unsigned>(ok), state.late_enter.load(), state.late_leave.load(),
            state.late_argument_rewrites.load(), state.late_original_calls.load(),
            state.late_result_rewrites.load(), state.generic_enter.load(),
            state.generic_leave.load(), state.generic_descriptor.load(),
            state.generic_type_arguments.load(), state.pair_enter.load(), state.pair_leave.load(),
            state.throw_enter.load(), state.throw_leave.load(), state.throw_exception.load(),
            state.reentry_enter.load(), state.reentry_leave.load(), state.failures.load());
        break;
    }
    case 16:
        ok = RemovePositive() && PositiveHandlesClear();
        break;
    case 17: {
        const auto& state = Positive();
        ok = PositiveHandlesClear() && state.late_enter == 1 && state.late_leave == 1 &&
             state.generic_enter == 1 && state.generic_leave == 1 && state.pair_enter == 1 &&
             state.pair_leave == 1 && state.throw_enter == 2 && state.throw_leave == 1 &&
             state.throw_exception == 1 && state.reentry_enter == 3 && state.reentry_leave == 3 &&
             state.failures == 0;
        break;
    }
    case 23:
        return InstallEntryPair(runtime);
    case 24:
        return pair_probe.handle && CheckEntryPair(expected);
    case 25:
        ok = PairReceiptMatches(true);
        if (dartplant_unhook_handle(pair_probe.handle) != DARTPLANT_OK ||
            !PairReceiptMatches(false))
            ok = false;
        ok = Remove(&pair_probe.handle) && ok;
        break;
    case 26:
        ok = !pair_probe.handle && CheckEntryPair(32);
        __android_log_print(
            ok ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantHookPlan",
            "EntryPair.take targets=%u normal=%u unchecked=%u leaves=%u restored=%d",
            pair_probe.targets, pair_probe.normal, pair_probe.unchecked, pair_probe.leaves, ok);
        break;
    case 36:
    case 37:
    case 38:
    case 39:
        __android_log_print(ANDROID_LOG_INFO, "DartPlantHookPlan", "site=%u calls=%u",
                            operation - 36, sites[operation - 36].calls.load());
        return sites[operation - 36].calls;
    case 3:
        ok = enters == expected && leaves == expected && observes == expected &&
             aliases == expected / 8 && failures == 0 && default_identities == expected &&
             unchecked_identities == 0 && inline_enters == 0;
        break;
    case 4:
        primary_count_at_remove = enters;
        ok = RemoveSites(runtime);
        ok = Remove(&primary) && dartplant_hook_handle_is_active(observer) && ok;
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
            RemoveSites(runtime);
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
