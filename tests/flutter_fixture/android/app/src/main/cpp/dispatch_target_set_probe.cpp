// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "dispatch_target_set_probe.h"

#include <android/log.h>

#include <array>
#include <atomic>
#include <bit>
#include <cstring>
#include <string>

#include "core/internal.h"
#include "dart_api_adapter.h"
#include "dartplant/host_api.h"
#include "dartplant/invocation.h"
#include "dartplant/runtime.h"
#include "fixture_host.h"
#include "hook_plan_sites.h"
#include "runtime/runtime_internal.h"

// Empty on the first AOT pass; exact libapp-bound registrars on the second.
#include "dispatch_base_sidecar.h"
#include "dispatch_subject_sidecar.h"
#include "dispatch_type_sidecar.h"

namespace {

constexpr char kTag[] = "DartPlantDispatchSet";
constexpr char kMain[] = "package:dartplant_fixture/main.dart";
constexpr const char* kClasses[] = {"HookPlanSubject", "HookPlanBase"};
constexpr unsigned kClassForMember[] = {0, 1, 1, 0};
[[maybe_unused]] constexpr const char* kCallerForMember[] = {"hookPlanDynamic", "hookPlanChecked",
                                                             "hookPlanDynamic", "hookPlanChecked"};

struct DispatchState {
    DartPlantRuntime* runtime = nullptr;
    DartPlantHookHandle* seed = nullptr;
    std::array<DartPlantHookHandle*, 2> observers{};
    std::array<DartPlantObjectHandle*, 3> expected_types{};
    std::array<DartPlantDispatchRelationProof*, 4> proofs{};
    std::array<DartPlantDispatchRelationInfo, 4> relations{};
    DartPlantHookPlan* plan = nullptr;
    DartPlantHookHandle* handle = nullptr;
    dartplant::DartRuntimeOwnerIdentity owner{};
    std::array<std::atomic_uint32_t, 2> observed_enters{};
    std::array<std::atomic_uint32_t, 2> observed_leaves{};
    std::atomic_uint32_t seeds{0}, enters{0}, leaves{0}, failures{0};
    uint32_t observation_steps = 0;
    uint32_t active_steps = 0;
    uint32_t rejected_generic = 0;
    uint32_t captured = 0;
    bool rollback_verified = false;
    bool active = false;
    const dartplant::HostApiBinding* backend = nullptr;
    uint32_t install_attempts = 0;
    uint32_t rollback_unhooks = 0;
};

DispatchState& State() {
    static DispatchState state;
    return state;
}

void Fail(const char* reason) {
    ++State().failures;
    __android_log_print(ANDROID_LOG_ERROR, kTag, "failure=%s error=%s", reason,
                        dartplant_last_error());
}

bool Integer(const DartPlantValue& value, int64_t* out) {
    if (value.kind == DARTPLANT_VALUE_INT64) {
        *out = std::bit_cast<int64_t>(value.raw);
        return true;
    }
    if (value.kind == DARTPLANT_VALUE_SMI) {
        *out = std::bit_cast<int32_t>(static_cast<uint32_t>(value.raw)) >> 1;
        return true;
    }
    return false;
}

bool Remove(DartPlantHookHandle*& handle) {
    if (!handle) return true;
    if (dartplant_unhook_handle(handle) != DARTPLANT_OK || !dartplant_hook_handle_is_idle(handle))
        return false;
    dartplant_release_hook_handle(handle);
    handle = nullptr;
    return true;
}

bool ReleaseEvidence() {
    auto& state = State();
    if (state.seed || state.observers[0] || state.observers[1] || state.handle) return false;
    dartplant_release_hook_plan(state.plan);
    state.plan = nullptr;
    for (auto& proof : state.proofs) {
        dartplant_release_dispatch_relation_proof(proof);
        proof = nullptr;
    }
    bool ok = true;
    for (auto& type : state.expected_types) {
        if (type && dartplant_object_release(type) != DARTPLANT_OK)
            ok = false;
        else
            type = nullptr;
    }
    return ok;
}

DartPlantStatus BuildTypedPlan(const char* cls, const char* name, DartPlantHookPlan** output) {
    auto& state = State();
    const DartPlantMethodQuery query = {sizeof(query), kMain, cls,
                                        name,          "",    DARTPLANT_ENTRY_DEFAULT};
    DartPlantMethod* method = nullptr;
    auto status = dartplant_runtime_find_method(state.runtime, &query, &method);
    DartPlantMethodAbiInfo abi{};
    abi.struct_size = sizeof(abi);
    if (status == DARTPLANT_OK)
        status = dartplant_runtime_get_method_abi_info(state.runtime, method, &abi);
    if (status == DARTPLANT_OK &&
        (abi.state != DARTPLANT_METHOD_ABI_VERIFIED || !abi.has_verified_call_layout ||
         abi.parameter_count != 2 || !method || !method->function ||
         method->function->source != dartplant::DartFunctionSource::kLiveVm))
        status = DARTPLANT_UNSUPPORTED_ABI;
    if (status == DARTPLANT_OK) {
        if (state.owner.runtime_generation && state.owner != method->function->owner)
            status = DARTPLANT_PROFILE_MISMATCH;
        else {
            state.owner = method->function->owner;
            status = dartplant_runtime_build_hook_plan(state.runtime, method, 1u, output);
        }
    }
    dartplant_release_method(method);
    return status;
}

void SeedEnter(DartPlantInvocation* invocation, void*) {
    auto& state = State();
    const auto* method = dartplant_invocation_requested_method(invocation);
    DartPlantValue value{};
    int64_t slot = -1;
    if (!method || method->record.function_name != "hookPlanDispatchType" ||
        method->record.library_uri != kMain || !dartplant_invocation_has_verified_abi(invocation) ||
        dartplant_invocation_argument_count(invocation) != 2 ||
        dartplant_invocation_get_argument(invocation, 1, &value) != DARTPLANT_OK ||
        !Integer(value, &slot) || slot < 0 || slot > 2 || state.expected_types[slot] ||
        dartplant_invocation_retain_argument_object(invocation, 0, DARTPLANT_OBJECT_STRONG,
                                                    &state.expected_types[slot]) != DARTPLANT_OK) {
        Fail("retain strong expected Type from verified argument");
        return;
    }
    ++state.seeds;
}

bool SeedTypes(DartPlantRuntime* runtime) {
    auto& state = State();
    if (!ReleaseEvidence()) return false;
    state.runtime = runtime;
    state.owner = {};
    state.seeds = state.enters = state.leaves = state.failures = 0;
    state.observation_steps = state.active_steps = state.rejected_generic = state.captured = 0;
    state.rollback_verified = false;
    state.active = false;
    for (auto& count : state.observed_enters) count = 0;
    for (auto& count : state.observed_leaves) count = 0;
    if (dartplant_fixture::InstallLocalGateHost() != DARTPLANT_OK) return false;
    DartPlantHookPlan* seed = nullptr;
    auto status = BuildTypedPlan("Global", "hookPlanDispatchType", &seed);
    const DartPlantHookOptions options = {
        sizeof(options), 0, SeedEnter, nullptr, nullptr, dartplant_fixture_dart_api_adapter()};
    if (status == DARTPLANT_OK)
        status = dartplant_runtime_install_hook_plan(
            runtime, seed, &options, DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &state.seed);
    dartplant_release_hook_plan(seed);
    return status == DARTPLANT_OK && state.seed;
}

bool OwnerMatches(const DartPlantReceiverTypeProof& proof) {
    const auto& owner = State().owner;
    return proof.runtime_generation == owner.runtime_generation &&
           proof.engine_incarnation_epoch == owner.engine_incarnation_epoch &&
           proof.isolate_group_incarnation_epoch == owner.isolate_group_incarnation_epoch &&
           proof.image_id == owner.image_id &&
           proof.image_incarnation_epoch == owner.image_incarnation_epoch &&
           proof.runtime_generation && proof.engine_incarnation_epoch &&
           proof.isolate_group_incarnation_epoch && proof.image_id && proof.image_incarnation_epoch;
}

bool RelationMatches(const DartPlantDispatchRelationInfo& relation, size_t member) {
#if defined(DARTPLANT_FIXTURE_SITES)
    const auto& owner = relation.caller;
    const auto& receiver = relation.receiver;
    constexpr uint32_t required =
        DARTPLANT_RELATION_CURRENT_OWNER | DARTPLANT_RELATION_LIVE_ENTRY |
        DARTPLANT_RELATION_CALLER_IMAGE | DARTPLANT_RELATION_CALLER_RANGE |
        DARTPLANT_RELATION_CALLER_FINGERPRINT | DARTPLANT_RELATION_CALL_INSTRUCTION |
        DARTPLANT_RELATION_DISPATCH_FILTER | DARTPLANT_RELATION_CALLER_LIVE_IDENTITY |
        DARTPLANT_RELATION_CALLER_UNIQUE_CODE | DARTPLANT_RELATION_OBSERVED_FUNCTION_ENTRY |
        DARTPLANT_RELATION_NATIVE_EXACT_RECEIVER;
    const auto* image =
        dartplant::RuntimeIsolateGroup(State().runtime).image_set.FindById(State().owner.image_id);
    const auto& oracle =
        kSites[member == 0 || member == 2 ? DARTPLANT_SITE_DYNAMIC : DARTPLANT_SITE_DISPATCH];
    if (!image) return false;
    const auto expected_start =
        image->snapshot.ResolveInstructionVa(image->module, oracle.caller_va);
    return relation.struct_size == sizeof(relation) && OwnerMatches(receiver) &&
           receiver.exact_match == 1 && receiver.class_id && receiver.type_parameter_count == 1 &&
           owner.runtime_generation == receiver.runtime_generation &&
           owner.engine_incarnation_epoch == receiver.engine_incarnation_epoch &&
           owner.isolate_group_incarnation_epoch == receiver.isolate_group_incarnation_epoch &&
           owner.image_id == receiver.image_id &&
           owner.image_incarnation_epoch == receiver.image_incarnation_epoch &&
           !std::strcmp(owner.library_uri, kMain) && !std::strcmp(owner.class_name, "Global") &&
           !std::strcmp(owner.function_name, kCallerForMember[member]) &&
           !std::strcmp(relation.target_library_uri, kMain) &&
           !std::strcmp(relation.target_class_name, kClasses[kClassForMember[member]]) &&
           !std::strcmp(relation.target_function_name, "compute") &&
           relation.entry_kind == DARTPLANT_ENTRY_DEFAULT && expected_start &&
           relation.caller_payload_start == *expected_start &&
           relation.caller_payload_size == oracle.caller_size &&
           owner.call_offset == oracle.offset &&
           owner.observed.pc == *expected_start + oracle.offset + 4 && owner.observed.hits == 1 &&
           (relation.call_instruction & 0xfffffc1fU) == 0xd63f0000U &&
           relation.target_payload_start && relation.target_payload_size &&
           relation.target_entry >= relation.target_payload_start &&
           relation.target_entry - relation.target_payload_start < relation.target_payload_size &&
           (relation.evidence_mask & required) == required &&
           !(relation.evidence_mask &
             (DARTPLANT_RELATION_DIRECT_TARGET | DARTPLANT_RELATION_INLINE_ATTRIBUTION));
#else
    (void) relation;
    (void) member;
    return false;
#endif
}

bool InvocationContract(DartPlantInvocation* invocation, size_t cls,
                        DartPlantInvocationPhase phase) {
    const auto* method = dartplant_invocation_requested_method(invocation);
    return method && method->function && method->function->owner == State().owner &&
           method->record.library_uri == kMain && method->record.class_name == kClasses[cls] &&
           method->record.function_name == "compute" &&
           method->record.entry_kind == DARTPLANT_ENTRY_DEFAULT &&
           dartplant_invocation_phase(invocation) == phase &&
           dartplant_invocation_has_verified_abi(invocation) &&
           !dartplant_invocation_identity_ambiguous(invocation) &&
           dartplant_invocation_argument_count(invocation) == 2;
}

void ObserveEnter(DartPlantInvocation* invocation, void* data) {
    auto& state = State();
    const auto cls = static_cast<size_t>(static_cast<std::atomic_uint32_t*>(data) -
                                         state.observed_enters.data());
    if (cls >= 2 || !InvocationContract(invocation, cls, DARTPLANT_INVOCATION_ENTER)) {
        Fail("observer Function/ABI");
        return;
    }
    ++state.observed_enters[cls];
    const size_t step = state.observation_steps;
    if (step < 4) {
        if (cls != kClassForMember[step] || state.proofs[step]) {
            __android_log_print(ANDROID_LOG_ERROR, kTag,
                                "capture precondition member=%zu caller=%s class=%zu "
                                "expected_class=%u proof_present=%u",
                                step, kCallerForMember[step], cls, kClassForMember[step],
                                unsigned(state.proofs[step] != nullptr));
            Fail("capture entered Function relation preconditions");
            return;
        }
        const auto capture = dartplant_runtime_capture_dispatch_relation(
            state.runtime, invocation, 0, state.expected_types[cls], &state.proofs[step]);
        if (capture != DARTPLANT_OK) {
            __android_log_print(ANDROID_LOG_ERROR, kTag,
                                "capture member=%zu caller=%s target=%s.compute status=%d "
                                "proof_present=%u error=%s",
                                step, kCallerForMember[step], kClasses[cls], capture,
                                unsigned(state.proofs[step] != nullptr), dartplant_last_error());
            Fail("capture entered Function relation status");
            return;
        }
        auto& relation = state.relations[step];
        relation.struct_size = sizeof(relation);
        const auto info = dartplant_dispatch_relation_proof_get_info(state.proofs[step], &relation);
        if (info != DARTPLANT_OK) {
            __android_log_print(ANDROID_LOG_ERROR, kTag,
                                "relation info member=%zu caller=%s status=%d error=%s", step,
                                kCallerForMember[step], info, dartplant_last_error());
            Fail("entered Function relation info status");
            return;
        }
        if (!RelationMatches(relation, step)) {
            Fail("relation native evidence and compiler oracle");
            return;
        }
        ++state.captured;
    } else if (step == 7 || step == 8) {
        DartPlantReceiverTypeProof receiver{};
        receiver.struct_size = sizeof(receiver);
        DartPlantReceiverTypeProof different{};
        different.struct_size = sizeof(different);
        DartPlantDispatchRelationProof* rejected = nullptr;
        // Public int is registered as a user class, while num uses NumberCid.
        // The exact parser proves those argument classes differ without
        // normalizing predefined integer implementation classes. Require the
        // populated negative proof and reject relation capture for that Type.
        const auto actual = dartplant_runtime_prove_receiver_type(
            state.runtime, invocation, 0, state.expected_types[2], &receiver);
        const std::string actual_error = dartplant_last_error();
        const auto comparison = dartplant_runtime_prove_receiver_type(
            state.runtime, invocation, 0, state.expected_types[0], &different);
        const std::string comparison_error = dartplant_last_error();
        const auto capture = dartplant_runtime_capture_dispatch_relation(
            state.runtime, invocation, 0, state.expected_types[0], &rejected);
        const std::string capture_error = dartplant_last_error();
        const bool valid = cls == 0 && actual == DARTPLANT_OK && OwnerMatches(receiver) &&
                           receiver.exact_match == 1 && receiver.type_parameter_count == 1 &&
                           receiver.class_id == state.relations[0].receiver.class_id &&
                           comparison == DARTPLANT_OK &&
                           different.struct_size == sizeof(different) && OwnerMatches(different) &&
                           different.class_id == receiver.class_id &&
                           different.type_parameter_count == 1 && !different.exact_match &&
                           capture == DARTPLANT_UNSUPPORTED_ABI && !rejected;
        if (!valid) {
            __android_log_print(
                ANDROID_LOG_ERROR, kTag,
                "generic check step=%zu class=%zu actual=%d comparison=%d capture=%d "
                "wanted_actual=%d wanted_comparison=%d wanted_capture=%d rejected=%p "
                "expected_class_id=%u owner_matches=%u proof_size=%zu "
                "actual_type=%p selected_type=%p",
                step, cls, actual, comparison, capture, DARTPLANT_OK, DARTPLANT_OK,
                DARTPLANT_UNSUPPORTED_ABI, static_cast<void*>(rejected),
                state.relations[0].receiver.class_id, unsigned(OwnerMatches(receiver)),
                sizeof(receiver), static_cast<void*>(state.expected_types[2]),
                static_cast<void*>(state.expected_types[0]));
            const auto log_proof = [step](const char* label,
                                          const DartPlantReceiverTypeProof& proof) {
                __android_log_print(
                    ANDROID_LOG_ERROR, kTag,
                    "generic proof step=%zu label=%s size=%u class_id=%u parameters=%u exact=%u "
                    "generation=%llu engine=%llu group=%llu image=%llu epoch=%llu",
                    step, label, proof.struct_size, proof.class_id, proof.type_parameter_count,
                    unsigned(proof.exact_match),
                    static_cast<unsigned long long>(proof.runtime_generation),
                    static_cast<unsigned long long>(proof.engine_incarnation_epoch),
                    static_cast<unsigned long long>(proof.isolate_group_incarnation_epoch),
                    static_cast<unsigned long long>(proof.image_id),
                    static_cast<unsigned long long>(proof.image_incarnation_epoch));
            };
            log_proof("actual", receiver);
            log_proof("different", different);
            __android_log_print(
                ANDROID_LOG_ERROR, kTag,
                "generic owner step=%zu generation=%llu engine=%llu group=%llu image=%llu "
                "epoch=%llu actual_error=%s comparison_error=%s capture_error=%s",
                step, static_cast<unsigned long long>(state.owner.runtime_generation),
                static_cast<unsigned long long>(state.owner.engine_incarnation_epoch),
                static_cast<unsigned long long>(state.owner.isolate_group_incarnation_epoch),
                static_cast<unsigned long long>(state.owner.image_id),
                static_cast<unsigned long long>(state.owner.image_incarnation_epoch),
                actual_error.c_str(), comparison_error.c_str(), capture_error.c_str());
            Fail("same CID generic Type differs and relation rejected");
        } else {
            ++state.rejected_generic;
        }
        dartplant_release_dispatch_relation_proof(rejected);
    } else {
        Fail("unselected Function reached observer");
    }
}

void ObserveLeave(DartPlantInvocation* invocation, void* data) {
    auto& state = State();
    const auto cls = static_cast<size_t>(static_cast<std::atomic_uint32_t*>(data) -
                                         state.observed_enters.data());
    if (cls >= 2 || !InvocationContract(invocation, cls, DARTPLANT_INVOCATION_LEAVE))
        Fail("observer leave");
    else
        ++state.observed_leaves[cls];
}

void Enter(DartPlantInvocation* invocation, void*) {
    if (!InvocationContract(invocation, 0, DARTPLANT_INVOCATION_ENTER) &&
        !InvocationContract(invocation, 1, DARTPLANT_INVOCATION_ENTER))
        Fail("target set callback Function/ABI");
    ++State().enters;
}

void Leave(DartPlantInvocation* invocation, void*) {
    DartPlantValue result{};
    int64_t number = 0;
    if ((!InvocationContract(invocation, 0, DARTPLANT_INVOCATION_LEAVE) &&
         !InvocationContract(invocation, 1, DARTPLANT_INVOCATION_LEAVE)) ||
        dartplant_invocation_get_result(invocation, &result) != DARTPLANT_OK ||
        !Integer(result, &number) ||
        (number != 22 && number != 28 && number != 1005 && number != 1007))
        Fail("target set original result");
    ++State().leaves;
}

DartPlantHookOptions Options() {
    return {sizeof(DartPlantHookOptions),        0, Enter, Leave, nullptr,
            dartplant_fixture_dart_api_adapter()};
}

bool Observe() {
    auto& state = State();
    if (!state.seed || state.seeds != 3 || !state.expected_types[0] || !state.expected_types[1] ||
        !state.expected_types[2] || !Remove(state.seed))
        return false;
    for (size_t cls = 0; cls < 2; ++cls) {
        DartPlantHookPlan* plan = nullptr;
        auto status = BuildTypedPlan(kClasses[cls], "compute", &plan);
        const DartPlantHookOptions options = {sizeof(options),
                                              0,
                                              ObserveEnter,
                                              ObserveLeave,
                                              &state.observed_enters[cls],
                                              dartplant_fixture_dart_api_adapter()};
        if (status == DARTPLANT_OK)
            status = dartplant_runtime_install_hook_plan(state.runtime, plan, &options,
                                                         DARTPLANT_HOOK_REQUIRE_ALL_PROVEN,
                                                         &state.observers[cls]);
        dartplant_release_hook_plan(plan);
        if (status != DARTPLANT_OK || !state.observers[cls]) return false;
    }
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "phase=types pass=1 seeds=3 strong=3 observer_targets=2 abi=2 verified=1");
    return state.failures == 0;
}

bool BodyCounts(uint64_t step, int64_t packed) {
    // Each checkpoint receives independent Dart body deltas for this batch.
    const auto bits = static_cast<uint64_t>(packed);
    const auto subject =
        unsigned(step >= 1) + unsigned(step >= 4) + unsigned(step >= 8) + unsigned(step >= 9);
    const auto base = unsigned(step >= 2) + unsigned(step >= 3);
    return bits >> 32 == subject && (bits & UINT32_MAX) == base;
}

bool ObservationCheckpoint(uint64_t step, int64_t originals) {
    auto& state = State();
    if (!state.observers[0] || !state.observers[1] || step < 1 || step > 9 ||
        step != state.observation_steps + 1 || !BodyCounts(step, originals) || state.failures)
        return false;
    const auto subject =
        unsigned(step >= 1) + unsigned(step >= 4) + unsigned(step >= 8) + unsigned(step >= 9);
    const auto base = unsigned(step >= 2) + unsigned(step >= 3);
    if (state.observed_enters[0] != subject || state.observed_leaves[0] != subject ||
        state.observed_enters[1] != base || state.observed_leaves[1] != base ||
        state.captured != (step < 4 ? step : 4) ||
        state.rejected_generic != unsigned(step >= 8) + unsigned(step >= 9))
        return false;
    ++state.observation_steps;
    return true;
}

void ReportRelations() {
    for (size_t index = 0; index < 4; ++index) {
        const auto& relation = State().relations[index];
        const auto& caller = relation.caller;
        __android_log_print(
            ANDROID_LOG_INFO, kTag,
            "phase=relation member=%zu caller=%s target=%s.%s library=%s caller_start=%llu "
            "caller_size=%u offset=%u call_pc=%llu instruction=%u target_entry=%llu "
            "target_start=%llu target_size=%u entry=%u evidence=%u class_id=%u parameters=%u "
            "exact=%u generation=%llu engine=%llu group=%llu image=%llu epoch=%llu oracle_matches=1",
            index, caller.function_name, relation.target_class_name, relation.target_function_name,
            relation.target_library_uri,
            static_cast<unsigned long long>(relation.caller_payload_start),
            relation.caller_payload_size, caller.call_offset,
            static_cast<unsigned long long>(caller.observed.pc - 4), relation.call_instruction,
            static_cast<unsigned long long>(relation.target_entry),
            static_cast<unsigned long long>(relation.target_payload_start),
            relation.target_payload_size, unsigned(relation.entry_kind), relation.evidence_mask,
            relation.receiver.class_id, relation.receiver.type_parameter_count,
            unsigned(relation.receiver.exact_match),
            static_cast<unsigned long long>(caller.runtime_generation),
            static_cast<unsigned long long>(caller.engine_incarnation_epoch),
            static_cast<unsigned long long>(caller.isolate_group_incarnation_epoch),
            static_cast<unsigned long long>(caller.image_id),
            static_cast<unsigned long long>(caller.image_incarnation_epoch));
    }
}

bool SetReceipt(bool installed, bool handle) {
    auto& state = State();
    DartPlantDispatchTargetSetReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    const auto status =
        handle ? dartplant_hook_handle_get_dispatch_target_set_receipt(state.handle, &receipt)
               : dartplant_hook_plan_get_dispatch_target_set_receipt(state.plan, &receipt);
    return status == DARTPLANT_OK && receipt.member_count == 4 &&
           receipt.physical_target_count == 2 &&
           receipt.installed_members == (installed ? 4u : 0u) &&
           bool(receipt.admission_open) == installed && !receipt.complete_target_set;
}

bool Members(uint64_t step, bool handle, const char* phase = nullptr) {
    auto& state = State();
    std::array<size_t, 4> physical{};
    for (size_t index = 0; index < 4; ++index) {
        DartPlantDispatchTargetMember member{};
        member.struct_size = sizeof(member);
        const auto status =
            handle ? dartplant_hook_handle_get_dispatch_target_member(state.handle, index, &member)
                   : dartplant_hook_plan_get_dispatch_target_member(state.plan, index, &member);
        const uint64_t wanted = unsigned(step > index);
        const auto coverage =
            handle && state.active ? DARTPLANT_COVERAGE_HOOKED : DARTPLANT_COVERAGE_PROVEN;
        if (status != DARTPLANT_OK || member.physical_target_index >= 2 ||
            member.coverage != coverage || member.entries != wanted || member.leaves != wanted ||
            member.unwinds || !RelationMatches(member.relation, index) ||
            member.relation.target_entry != state.relations[index].target_entry)
            return false;
        physical[index] = member.physical_target_index;
        if (phase)
            __android_log_print(ANDROID_LOG_INFO, kTag,
                                "phase=%s member=%zu physical=%zu coverage=%u entries=%llu "
                                "leaves=%llu unwinds=0",
                                phase, index, physical[index], unsigned(member.coverage),
                                static_cast<unsigned long long>(member.entries),
                                static_cast<unsigned long long>(member.leaves));
    }
    return physical[0] == physical[3] && physical[1] == physical[2] && physical[0] != physical[1];
}

int FailSecondInstall(void*, void* target, void* replacement, void** backup) {
    auto& state = State();
    if (++state.install_attempts == 2) return DARTPLANT_HOST_HOOK_FAILED_NEVER_PUBLISHED;
    return state.backend->hook(state.backend->user_data, target, replacement, backup);
}

int RollbackUnhook(void*, void* target) {
    auto& state = State();
    ++state.rollback_unhooks;
    return state.backend->unhook(state.backend->user_data, target);
}

bool PrepareAndRollback() {
    auto& state = State();
    if (state.observation_steps != 9 || state.captured != 4 || state.rejected_generic != 2 ||
        state.failures || !Remove(state.observers[0]) || !Remove(state.observers[1]) ||
        state.relations[0].target_entry != state.relations[3].target_entry ||
        state.relations[1].target_entry != state.relations[2].target_entry ||
        state.relations[0].target_entry == state.relations[1].target_entry)
        return false;
    ReportRelations();
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "phase=observed pass=1 proofs=4 functions=2 observer_enter=6 observer_leave=6 "
        "generic_rejected=2 same_cid=1 generic_native_different=2 "
        "checkpoints=9 observers_removed=1 failures=0");
    // The opaque proofs retain independent root leases. Releasing these source
    // wrappers must not invalidate set construction or subsequent exact gates.
    for (auto& type : state.expected_types) {
        if (dartplant_object_release(type) != DARTPLANT_OK) return false;
        type = nullptr;
    }
    const std::array<const DartPlantDispatchRelationProof*, 4> proofs{
        state.proofs[0], state.proofs[1], state.proofs[2], state.proofs[3]};
    if (dartplant_runtime_build_dispatch_target_set(state.runtime, proofs.data(), proofs.size(),
                                                    &state.plan) != DARTPLANT_OK ||
        !SetReceipt(false, false) || !Members(0, false))
        return false;
    DartPlantHookCoverageReceipt old_coverage{};
    old_coverage.struct_size = sizeof(old_coverage);
    if (dartplant_hook_plan_get_coverage(state.plan, &old_coverage) != DARTPLANT_UNSUPPORTED_ABI)
        return false;
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "phase=planned pass=1 members=4 physical=2 installed=0 admission=0 "
                        "complete_target_set=0 source_types_released=3 old_api_rejected=1");
    state.backend = dartplant::State().host.binding.load(std::memory_order_acquire);
    if (!state.backend || !state.backend->hook || !state.backend->unhook ||
        state.backend->hook_with_publication)
        return false;
    state.install_attempts = state.rollback_unhooks = 0;
    const DartPlantHostApi failing = {
        sizeof(failing),
        DARTPLANT_HOST_API_VERSION,
        nullptr,
        FailSecondInstall,
        RollbackUnhook,
        nullptr,
        state.backend->retains_backup ? uint32_t(DARTPLANT_HOST_RETAINS_BACKUP) : 0u};
    dartplant::InstallHostApi(&failing, state.backend->publication_policy);
    const auto options = Options();
    const auto status = dartplant_runtime_install_hook_plan(
        state.runtime, state.plan, &options, DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &state.handle);
    dartplant::State().host.binding.store(state.backend, std::memory_order_release);
    state.rollback_verified = status == DARTPLANT_HOOK_FAILED && !state.handle &&
                              state.install_attempts == 2 && state.rollback_unhooks == 1 &&
                              !state.enters && !state.leaves && !state.failures &&
                              SetReceipt(false, false);
    if (state.rollback_verified)
        __android_log_print(ANDROID_LOG_INFO, kTag,
                            "phase=rollback pass=1 attempts=2 unhooks=1 active_handle=0 "
                            "enter=0 leave=0 admission=0 complete_target_set=0");
    return state.rollback_verified;
}

bool Install() {
    auto& state = State();
    if (!state.rollback_verified || state.handle ||
        dartplant_fixture::InstallLocalGateHost() != DARTPLANT_OK)
        return false;
    const auto options = Options();
    const auto status = dartplant_runtime_install_hook_plan(
        state.runtime, state.plan, &options, DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &state.handle);
    state.active = status == DARTPLANT_OK && state.handle;
    DartPlantHookCoverageReceipt old_coverage{};
    old_coverage.struct_size = sizeof(old_coverage);
    DartPlantSemanticCoverageReceipt old_semantic{};
    old_semantic.struct_size = sizeof(old_semantic);
    state.active = state.active && SetReceipt(true, true) && Members(0, true) &&
                   dartplant_hook_handle_get_coverage(state.handle, &old_coverage) ==
                       DARTPLANT_UNSUPPORTED_ABI &&
                   dartplant_hook_handle_get_semantic_coverage(state.handle, &old_semantic) ==
                       DARTPLANT_UNSUPPORTED_ABI;
    if (state.active)
        __android_log_print(ANDROID_LOG_INFO, kTag,
                            "phase=installed pass=1 members=4 physical=2 installed=4 admission=1 "
                            "complete_target_set=0 enter=0 leave=0");
    return state.active;
}

bool ActiveCheckpoint(uint64_t step, int64_t originals) {
    auto& state = State();
    if (!state.active || step < 1 || step > 9 || step != state.active_steps + 1 ||
        !BodyCounts(step, originals) || !SetReceipt(true, true) || !Members(step, true) ||
        state.enters != (step < 4 ? step : 4) || state.leaves != state.enters || state.failures)
        return false;
    ++state.active_steps;
    if (step == 9) {
        if (!Members(4, true, "active_member")) return false;
        __android_log_print(ANDROID_LOG_INFO, kTag,
                            "phase=active pass=1 checkpoints=9 enter=4 leave=4 original=6 "
                            "generic_filtered=2 negative_filtered=3 failures=0 admission=1 "
                            "complete_target_set=0");
    }
    return true;
}

bool Unhook() {
    auto& state = State();
    const bool completed = state.active && state.active_steps == 9;
    if (!state.handle) {
        if (Remove(state.seed) && Remove(state.observers[0]) && Remove(state.observers[1]))
            ReleaseEvidence();
        return false;
    }
    if (dartplant_unhook_handle(state.handle) != DARTPLANT_OK ||
        !dartplant_hook_handle_is_idle(state.handle))
        return false;
    state.active = false;
    if (!completed || !SetReceipt(false, true) || !Members(4, true) || state.failures) return false;
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "phase=unhooked pass=1 members=4 physical=2 installed=0 admission=0 "
                        "complete_target_set=0 enter=4 leave=4");
    return true;
}

bool Restored(int64_t originals) {
    auto& state = State();
    const bool ok = !state.active && state.handle && state.active_steps == 9 &&
                    BodyCounts(9, originals) && SetReceipt(false, true) &&
                    Members(4, true, "restored_member") && state.enters == 4 && state.leaves == 4 &&
                    !state.failures;
    if (!ok) return false;
    dartplant_release_hook_handle(state.handle);
    state.handle = nullptr;
    if (!ReleaseEvidence()) return false;
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "phase=restored pass=1 checkpoints=9 enter=4 leave=4 original=6 "
        "callbacks_after_unhook=0 failures=0 admission=0 complete_target_set=0 resources_released=1");
    return true;
}

}  // namespace

uint64_t RunDispatchTargetSetProbe(DartPlantRuntime* runtime, uint32_t operation, uint64_t expected,
                                   int64_t value) {
    bool ok = false;
    switch (operation) {
    case 60:
        ok = SeedTypes(runtime);
        break;
    case 65:
        ok = Observe();
        break;
    case 66:
        ok = ObservationCheckpoint(expected, value);
        break;
    case 67:
        ok = PrepareAndRollback();
        break;
    case 69:
        ok = State().rollback_verified && !State().handle && !State().enters && !State().leaves &&
             !State().failures && BodyCounts(9, value);
        break;
    case 68:
        ok = Install();
        break;
    case 64:
        ok = ActiveCheckpoint(expected, value);
        break;
    case 61:
        ok = Unhook();
        break;
    case 62:
        ok = Restored(value);
        break;
    default:
        break;
    }
    if (!ok) {
        Fail("probe operation");
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "operation=%u step=%llu observed_steps=%u active_steps=%u "
                            "captured=%u rejected_generic=%u enter=%u leave=%u failures=%u",
                            operation, static_cast<unsigned long long>(expected),
                            State().observation_steps, State().active_steps, State().captured,
                            State().rejected_generic, State().enters.load(), State().leaves.load(),
                            State().failures.load());
    }
    return ok;
}
