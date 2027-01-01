// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "framework_back_probe.h"

#include <android/log.h>

#include <array>
#include <atomic>
#include <bit>
#include <cstring>
#include <string>
#include <vector>

#include "core/internal.h"
#include "dart_api_adapter.h"
#include "dartplant/host_api.h"
#include "dartplant/invocation.h"
#include "dartplant/runtime.h"
#include "fixture_host.h"
#include "runtime/runtime_internal.h"

// Empty on the first AOT pass and on unsupported compiler families. The exact
// second-pass bundles bind source Framework declarations to retained mixin
// Functions without assuming a generated mixin number or private-name key.
#include "framework_back_sidecars.h"

namespace {

constexpr char kTag[] = "DartPlantFrameworkBack";

#if DARTPLANT_FRAMEWORK_BACK_AVAILABLE

constexpr char kOrigin[] = "package:flutter/src/widgets/binding.dart";
constexpr uint32_t kDefault = 1u << DARTPLANT_ENTRY_DEFAULT;
constexpr std::array<uint32_t, 8> kSequence{0, 1, 2, 0, 3, 0, 1, 3};
constexpr std::array<const char*, 4> kNames{"_handleStartBackGesture",
                                            "_handleUpdateBackGestureProgress",
                                            "_handleCancelBackGesture", "_handleCommitBackGesture"};
constexpr std::array<const DartPlantSnapshotFunctionInfo*, 4> kFunctions{
    &kDartPlantFrameworkStartFunctions[0], &kDartPlantFrameworkUpdateFunctions[0],
    &kDartPlantFrameworkCancelFunctions[0], &kDartPlantFrameworkCommitFunctions[0]};
constexpr std::array<const DartPlantCompilerAbiEvidence*, 4> kAbi{
    &kDartPlantFrameworkStartAbiEvidence, &kDartPlantFrameworkUpdateAbiEvidence,
    &kDartPlantFrameworkCancelAbiEvidence, &kDartPlantFrameworkCommitAbiEvidence};
constexpr std::array<unsigned, 4> kImplicitParameters{
    kDartPlantFrameworkStartImplicitParameterCount, kDartPlantFrameworkUpdateImplicitParameterCount,
    kDartPlantFrameworkCancelImplicitParameterCount,
    kDartPlantFrameworkCommitImplicitParameterCount};
constexpr std::array<bool, 4> kMixinOriginProven{
    kDartPlantFrameworkStartMixinOriginProven, kDartPlantFrameworkUpdateMixinOriginProven,
    kDartPlantFrameworkCancelMixinOriginProven, kDartPlantFrameworkCommitMixinOriginProven};
constexpr std::array<unsigned, 4> kCallerReturnOffsets{
    kDartPlantFrameworkStartCallerReturnOffset, kDartPlantFrameworkUpdateCallerReturnOffset,
    kDartPlantFrameworkCancelCallerReturnOffset, kDartPlantFrameworkCommitCallerReturnOffset};

enum class Phase { kIdle, kObserving, kActive, kRemoved };

struct FrameworkState {
    DartPlantRuntime* runtime = nullptr;
    DartPlantHookHandle* seed = nullptr;
    DartPlantObjectHandle* expected_type = nullptr;
    std::array<DartPlantMethod*, 4> methods{};
    DartPlantMethod* caller_method = nullptr;
    std::array<DartPlantHookPlan*, 4> plans{};
    std::array<DartPlantHookHandle*, 4> handles{};
    std::array<DartPlantLiveVmFunctionInfo, 4> functions{};
    DartPlantLiveVmFunctionInfo caller_function{};
    std::array<DartPlantCallerIdentity, 4> callers{};
    std::array<uint32_t, 4> instructions{};
    std::array<std::atomic_uint32_t, 4> enters{}, leaves{};
    dartplant::DartRuntimeOwnerIdentity owner{};
    std::atomic_uint32_t seeds{0}, seed_leaves{0}, receiver_proofs{0};
    std::atomic_uint32_t async_receiver_unsupported{0}, failures{0};
    uint32_t receiver_class_id = 0;
    uint32_t checkpoints = 0, rollback_checkpoints = 0, restored_checkpoints = 0;
    uint32_t install_attempts = 0, rollback_unhooks = 0;
    const dartplant::HostApiBinding* backend = nullptr;
    Phase phase = Phase::kIdle;
    bool rollback_verified = false;
};

FrameworkState& State() {
    static FrameworkState state;
    return state;
}

void Fail(const char* where) {
    ++State().failures;
    __android_log_print(ANDROID_LOG_ERROR, kTag, "failure=%s error=%s", where,
                        dartplant_last_error());
}

bool OwnerMatches(uint64_t generation, uint64_t engine, uint64_t group, uint64_t image,
                  uint64_t epoch) {
    const auto& owner = State().owner;
    return generation && engine && group && image && epoch &&
           generation == owner.runtime_generation && engine == owner.engine_incarnation_epoch &&
           group == owner.isolate_group_incarnation_epoch && image == owner.image_id &&
           epoch == owner.image_incarnation_epoch;
}

bool OwnerMatches(const DartPlantLiveVmFunctionInfo& function) {
    return OwnerMatches(function.runtime_generation, function.engine_incarnation_epoch,
                        function.isolate_group_incarnation_epoch, function.runtime_image_id,
                        function.runtime_image_incarnation_epoch);
}

bool OwnerMatches(const DartPlantCallerIdentity& caller) {
    return OwnerMatches(caller.runtime_generation, caller.engine_incarnation_epoch,
                        caller.isolate_group_incarnation_epoch, caller.image_id,
                        caller.image_incarnation_epoch);
}

bool Remove(DartPlantHookHandle*& handle, const char* stage = "remove", size_t member = SIZE_MAX) {
    if (!handle) return true;
    const auto status = dartplant_unhook_handle(handle);
    const bool active = dartplant_hook_handle_is_active(handle);
    const bool idle = dartplant_hook_handle_is_idle(handle);
    if (status != DARTPLANT_OK || active || !idle) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "failure_stage=%s member=%zu unhook_status=%d active=%u idle=%u "
                            "error=%s",
                            stage, member, status, unsigned(active), unsigned(idle),
                            dartplant_last_error());
        return false;
    }
    DartPlantHookCoverageReceipt coverage{};
    coverage.struct_size = sizeof(coverage);
    const auto receipt_status = dartplant_hook_handle_get_coverage(handle, &coverage);
    if (receipt_status != DARTPLANT_OK || coverage.installed_entry_mask) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "failure_stage=%s member=%zu receipt_status=%d installed=%u "
                            "proven=%u requested=%u error=%s",
                            stage, member, receipt_status, coverage.installed_entry_mask,
                            coverage.proven_entry_mask, coverage.requested_entry_mask,
                            dartplant_last_error());
        return false;
    }
    dartplant_release_hook_handle(handle);
    handle = nullptr;
    return true;
}

bool RemoveAll() {
    bool ok = true;
    for (size_t index = State().handles.size(); index > 0; --index)
        if (!Remove(State().handles[index - 1], "remove_member", index - 1)) ok = false;
    return ok;
}

bool NoHandles() {
    if (State().seed) return false;
    for (auto* handle : State().handles)
        if (handle) return false;
    return true;
}

bool ReleaseEvidence() {
    auto& state = State();
    if (!NoHandles()) return false;
    if (state.expected_type && dartplant_object_release(state.expected_type) != DARTPLANT_OK)
        return false;
    state.expected_type = nullptr;
    for (auto*& plan : state.plans) {
        dartplant_release_hook_plan(plan);
        plan = nullptr;
    }
    for (auto*& method : state.methods) {
        dartplant_release_method(method);
        method = nullptr;
    }
    dartplant_release_method(state.caller_method);
    state.caller_method = nullptr;
    return true;
}

void ResetCounters() {
    auto& state = State();
    for (auto& count : state.enters) count = 0;
    for (auto& count : state.leaves) count = 0;
    state.receiver_proofs = state.async_receiver_unsupported = 0;
    state.checkpoints = 0;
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

void SeedEnter(DartPlantInvocation* invocation, void*) {
    auto& state = State();
    const auto* method = dartplant_invocation_requested_method(invocation);
    DartPlantValue slot{};
    int64_t token = -1;
    if (!method || !method->function || method->function->owner != state.owner ||
        method->record.library_uri != "package:dartplant_fixture/main.dart" ||
        method->record.function_name != "hookPlanFrameworkType" ||
        !dartplant_invocation_has_verified_abi(invocation) ||
        dartplant_invocation_argument_count(invocation) != 2 || state.expected_type ||
        dartplant_invocation_get_argument(invocation, 1, &slot) != DARTPLANT_OK ||
        !Integer(slot, &token) || token != 0 ||
        dartplant_invocation_retain_argument_object(invocation, 0, DARTPLANT_OBJECT_STRONG,
                                                    &state.expected_type) != DARTPLANT_OK) {
        Fail("strong expected Type seed");
        return;
    }
    ++state.seeds;
}

void SeedLeave(DartPlantInvocation* invocation, void*) {
    DartPlantValue result{};
    int64_t number = 0;
    if (dartplant_invocation_get_result(invocation, &result) != DARTPLANT_OK ||
        !Integer(result, &number) || number != 811) {
        Fail("Type seed original result");
        return;
    }
    ++State().seed_leaves;
}

bool VerifiedMethod(const DartPlantMethod* method, const DartPlantCompilerAbiEvidence& abi,
                    uint32_t parameters, bool suspendable) {
    if (!method || !method->function || !method->function->code_target) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "failure_stage=verified_method_missing function=%s method=%u "
                            "live_function=%u code_target=%u error=%s",
                            abi.function_name, unsigned(method != nullptr),
                            unsigned(method && method->function),
                            unsigned(method && method->function && method->function->code_target),
                            dartplant_last_error());
        return false;
    }
    const auto& function = *method->function;
    const auto& target = function.code_target;
    const bool shared = target->IsShared();
    const bool unique = target->HasProvenUniqueIdentity();
    if (function.source != dartplant::DartFunctionSource::kLiveVm ||
        !function.live_observation_receipt || function.closure_call_entry_only ||
        function.is_suspendable != suspendable || shared || !unique) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "failure_stage=verified_method_identity library=%s class=%s "
            "function=%s source=%u live_receipt=%u closure=%u suspendable=%u "
            "expected_suspendable=%u shared=%u unique=%u aliases=%u error=%s",
            method->record.library_uri.c_str(), method->record.class_name.c_str(),
            method->record.function_name.c_str(), unsigned(function.source),
            unsigned(function.live_observation_receipt), unsigned(function.closure_call_entry_only),
            unsigned(function.is_suspendable), unsigned(suspendable), unsigned(shared),
            unsigned(unique), target->KnownAliasCount(), dartplant_last_error());
        return false;
    }
    auto& state = State();
    if (!state.owner.runtime_generation) state.owner = function.owner;
    const auto& owner = function.owner;
    const auto payload = target->Payload();
    const bool complete_owner = OwnerMatches(
        owner.runtime_generation, owner.engine_incarnation_epoch,
        owner.isolate_group_incarnation_epoch, owner.image_id, owner.image_incarnation_epoch);
    if (owner != state.owner || !payload || !payload->HasExactIdentity() ||
        payload->owner != owner || target->owner != owner || !complete_owner) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "failure_stage=verified_method_owner function=%s owner_match=%u payload=%u "
            "code_exact=%u payload_owner_match=%u target_owner_match=%u complete_owner=%u "
            "generation=%llu engine=%llu group=%llu image=%llu epoch=%llu error=%s",
            abi.function_name, unsigned(owner == state.owner), unsigned(bool(payload)),
            unsigned(payload && payload->HasExactIdentity()),
            unsigned(payload && payload->owner == owner), unsigned(target->owner == owner),
            unsigned(complete_owner), static_cast<unsigned long long>(owner.runtime_generation),
            static_cast<unsigned long long>(owner.engine_incarnation_epoch),
            static_cast<unsigned long long>(owner.isolate_group_incarnation_epoch),
            static_cast<unsigned long long>(owner.image_id),
            static_cast<unsigned long long>(owner.image_incarnation_epoch), dartplant_last_error());
        return false;
    }
    const auto fingerprint = dartplant::FingerprintCodeWithManagedPatches(
        reinterpret_cast<const void*>(dartplant::MethodTarget(method)),
        dartplant::MethodCodeSize(method));
    if (fingerprint != abi.code_fingerprint) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "failure_stage=verified_method_fingerprint function=%s target=%llu size=%u "
            "actual=%s expected=%s snapshot_hash=%s app_build_id=%s error=%s",
            abi.function_name, static_cast<unsigned long long>(dartplant::MethodTarget(method)),
            dartplant::MethodCodeSize(method), fingerprint.c_str(), abi.code_fingerprint,
            abi.snapshot_hash, abi.app_build_id, dartplant_last_error());
        return false;
    }
    DartPlantMethodAbiInfo info{};
    info.struct_size = sizeof(info);
    const auto status = dartplant_runtime_get_method_abi_info(state.runtime, method, &info);
    const bool verified = status == DARTPLANT_OK && info.state == DARTPLANT_METHOD_ABI_VERIFIED &&
                          info.has_verified_call_layout && info.parameter_count == parameters &&
                          abi.parameter_count == parameters;
    if (!verified)
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "failure_stage=verified_method_abi function=%s abi_status=%d "
                            "abi_state=%u verified_layout=%u parameters=%u expected_parameters=%u "
                            "compiler_parameters=%u stack_words=%u error=%s",
                            abi.function_name, status, unsigned(info.state),
                            unsigned(info.has_verified_call_layout), info.parameter_count,
                            parameters, abi.parameter_count, info.stack_words,
                            dartplant_last_error());
    return verified;
}

bool FindUnique(const DartPlantSnapshotFunctionInfo& identity, DartPlantLiveVmFunctionInfo* output,
                DartPlantMethod** method) {
    auto& state = State();
    DartPlantLiveVmFunctionIndexInfo index{};
    index.struct_size = sizeof(index);
    const auto index_status = dartplant_runtime_get_function_index_info(state.runtime, &index);
    if (index_status != DARTPLANT_OK) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "failure_stage=find_unique_index library=%s class=%s function=%s "
                            "status=%d error=%s",
                            identity.library_uri, identity.class_name, identity.function_name,
                            index_status, dartplant_last_error());
        return false;
    }
    const std::string name = identity.function_name;
    const auto private_key = name.find('@');
    const auto base_name = name.substr(0, private_key);
    std::vector<DartPlantLiveVmFunctionInfo> candidates;
    const auto report_candidates = [&] {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "failure_stage=find_unique_key library=%s class=%s function=%s "
                            "class_length=%zu function_length=%zu directory_functions=%u "
                            "candidate_count=%zu",
                            identity.library_uri, identity.class_name, identity.function_name,
                            std::strlen(identity.class_name), std::strlen(identity.function_name),
                            index.function_count, candidates.size());
        for (const auto& candidate : candidates)
            __android_log_print(
                ANDROID_LOG_ERROR, kTag,
                "failure_stage=find_unique_candidate library=%s class=%s function=%s "
                "class_length=%zu function_length=%zu owner_class=%u owner_function=%u "
                "entry=%llu entry_mask=%u aliases=%u shared=%u code_owner_matches=%u "
                "owner_matches=%u generation=%llu engine=%llu group=%llu image=%llu epoch=%llu",
                candidate.library_uri, candidate.class_name, candidate.function_name,
                std::strlen(candidate.class_name), std::strlen(candidate.function_name),
                candidate.owner_class_id, candidate.owner_function_index,
                static_cast<unsigned long long>(candidate.function_entry_point),
                unsigned(candidate.entry_kind_mask), candidate.entry_alias_counts[0],
                unsigned(candidate.entry_is_shared),
                unsigned(candidate.code_owner_matches_function), unsigned(OwnerMatches(candidate)),
                static_cast<unsigned long long>(candidate.runtime_generation),
                static_cast<unsigned long long>(candidate.engine_incarnation_epoch),
                static_cast<unsigned long long>(candidate.isolate_group_incarnation_epoch),
                static_cast<unsigned long long>(candidate.runtime_image_id),
                static_cast<unsigned long long>(candidate.runtime_image_incarnation_epoch));
    };
    uint32_t matches = 0;
    for (uint32_t position = 0; position < index.function_count; ++position) {
        DartPlantLiveVmFunctionInfo function{};
        function.struct_size = sizeof(function);
        const auto status = dartplant_runtime_get_function_info(state.runtime, position, &function);
        if (status != DARTPLANT_OK) {
            __android_log_print(ANDROID_LOG_ERROR, kTag,
                                "failure_stage=find_unique_record function=%s position=%u "
                                "directory_functions=%u status=%d error=%s",
                                identity.function_name, position, index.function_count, status,
                                dartplant_last_error());
            return false;
        }
        if (candidates.size() < 16 && std::strstr(function.function_name, base_name.c_str()))
            candidates.push_back(function);
        if (std::strcmp(function.library_uri, identity.library_uri) ||
            std::strcmp(function.class_name, identity.class_name) ||
            std::strcmp(function.function_name, identity.function_name))
            continue;
        if (++matches != 1 || !OwnerMatches(function) || !(function.entry_kind_mask & kDefault) ||
            function.entry_alias_counts[0] != 1 || function.entry_is_shared ||
            !function.code_owner_matches_function || !function.owner_class_id ||
            function.owner_function_index == UINT32_MAX || function.function || function.code ||
            function.owner_class || function.library) {
            __android_log_print(
                ANDROID_LOG_ERROR, kTag,
                "failure_stage=find_unique_receipt function=%s matches=%u owner_matches=%u "
                "entry_mask=%u aliases=%u shared=%u code_owner_matches=%u owner_class=%u "
                "owner_function=%u function_ptr=%llu code_ptr=%llu class_ptr=%llu library_ptr=%llu",
                identity.function_name, matches, unsigned(OwnerMatches(function)),
                unsigned(function.entry_kind_mask), function.entry_alias_counts[0],
                unsigned(function.entry_is_shared), unsigned(function.code_owner_matches_function),
                function.owner_class_id, function.owner_function_index,
                static_cast<unsigned long long>(function.function),
                static_cast<unsigned long long>(function.code),
                static_cast<unsigned long long>(function.owner_class),
                static_cast<unsigned long long>(function.library));
            report_candidates();
            return false;
        }
        *output = function;
    }
    if (matches != 1) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "failure_stage=find_unique_count function=%s matches=%u",
                            identity.function_name, matches);
        report_candidates();
        return false;
    }
    const DartPlantMethodQuery query{sizeof(query),
                                     identity.library_uri,
                                     identity.class_name,
                                     identity.function_name,
                                     "",
                                     DARTPLANT_ENTRY_DEFAULT};
    const auto status = dartplant_runtime_find_method(state.runtime, &query, method);
    const auto target = *method ? dartplant::MethodTarget(*method) : 0;
    if (status != DARTPLANT_OK || !*method || target != output->function_entry_point) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "failure_stage=find_unique_resolve library=%s class=%s function=%s "
            "status=%d method=%u target=%llu directory_entry=%llu error=%s",
            identity.library_uri, identity.class_name, identity.function_name, status,
            unsigned(*method != nullptr), static_cast<unsigned long long>(target),
            static_cast<unsigned long long>(output->function_entry_point), dartplant_last_error());
        return false;
    }
    return true;
}

bool PlanCoverage(const DartPlantHookPlan* plan, const char* function) {
    DartPlantHookCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    const auto status = dartplant_hook_plan_get_coverage(plan, &receipt);
    const bool proven = status == DARTPLANT_OK && receipt.requested_entry_mask == kDefault &&
                        receipt.proven_entry_mask == kDefault &&
                        receipt.physical_target_count == 1 && receipt.target_indices[0] == 0 &&
                        receipt.entries[0] == DARTPLANT_COVERAGE_PROVEN &&
                        receipt.requested_coverage_complete && !receipt.all_entries_covered;
    if (!proven)
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "failure_stage=plan_coverage function=%s status=%d requested=%u "
                            "proven=%u physical=%u default_index=%u default_coverage=%u "
                            "requested_complete=%u all_entries=%u error=%s",
                            function, status, receipt.requested_entry_mask,
                            receipt.proven_entry_mask, receipt.physical_target_count,
                            receipt.target_indices[0], unsigned(receipt.entries[0]),
                            unsigned(receipt.requested_coverage_complete),
                            unsigned(receipt.all_entries_covered), dartplant_last_error());
    return proven;
}

bool Prepare(DartPlantRuntime* runtime) {
    auto& state = State();
    if (!ReleaseEvidence()) return false;
    state.runtime = runtime;
    state.owner = {};
    state.seeds = state.seed_leaves = state.failures = 0;
    state.receiver_class_id = state.rollback_checkpoints = state.restored_checkpoints = 0;
    state.rollback_verified = false;
    state.phase = Phase::kIdle;
    state.callers = {};
    state.instructions = {};
    ResetCounters();
    if (dartplant_fixture::InstallLocalGateHost() != DARTPLANT_OK) return false;
    const auto& identity = kDartPlantFrameworkTypeFunctions[0];
    const DartPlantMethodQuery query{sizeof(query),
                                     identity.library_uri,
                                     identity.class_name,
                                     identity.function_name,
                                     "",
                                     DARTPLANT_ENTRY_DEFAULT};
    DartPlantMethod* method = nullptr;
    DartPlantHookPlan* plan = nullptr;
    auto status = dartplant_runtime_find_method(runtime, &query, &method);
    if (status == DARTPLANT_OK &&
        !VerifiedMethod(method, kDartPlantFrameworkTypeAbiEvidence, 2, false))
        status = DARTPLANT_UNSUPPORTED_ABI;
    if (status == DARTPLANT_OK)
        status = dartplant_runtime_build_hook_plan(runtime, method, kDefault, &plan);
    const DartPlantHookOptions options{
        sizeof(options), 0, SeedEnter, SeedLeave, nullptr, dartplant_fixture_dart_api_adapter()};
    if (status == DARTPLANT_OK && PlanCoverage(plan, identity.function_name))
        status = dartplant_runtime_install_hook_plan(
            runtime, plan, &options, DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &state.seed);
    dartplant_release_hook_plan(plan);
    dartplant_release_method(method);
    return status == DARTPLANT_OK && state.seed;
}

bool InvocationContract(DartPlantInvocation* invocation, size_t member) {
    const auto& state = State();
    const auto* method = dartplant_invocation_requested_method(invocation);
    const auto& identity = *kFunctions[member];
    return (state.phase == Phase::kObserving || state.phase == Phase::kActive) &&
           state.checkpoints < kSequence.size() && kSequence[state.checkpoints] == member &&
           method && method->function && method->function->owner == state.owner &&
           method->record.library_uri == identity.library_uri &&
           method->record.class_name == identity.class_name &&
           method->record.function_name == identity.function_name &&
           method->record.entry_kind == DARTPLANT_ENTRY_DEFAULT &&
           dartplant_invocation_code_target_address(invocation) ==
               dartplant::MethodTarget(state.methods[member]) &&
           !dartplant_invocation_identity_ambiguous(invocation) &&
           dartplant_invocation_has_verified_abi(invocation) &&
           dartplant_invocation_argument_count(invocation) == (member < 2 ? 2u : 1u);
}

void Enter(DartPlantInvocation* invocation, void* data) {
    auto& state = State();
    const auto member =
        static_cast<size_t>(static_cast<std::atomic_uint32_t*>(data) - state.enters.data());
    if (member >= state.enters.size() || !InvocationContract(invocation, member)) {
        Fail("Framework target identity and verified ABI");
        return;
    }
    DartPlantReceiverTypeProof receiver{};
    receiver.struct_size = sizeof(receiver);
    if (member == 3) {
        if (dartplant_invocation_phase(invocation) != DARTPLANT_INVOCATION_OBSERVE_ENTRY ||
            dartplant_runtime_prove_receiver_type(state.runtime, invocation, 0, state.expected_type,
                                                  &receiver) !=
                DARTPLANT_INVALID_INVOCATION_PHASE ||
            receiver.runtime_generation || receiver.class_id || receiver.exact_match) {
            Fail("async receiver proof remains phase unsupported");
            return;
        }
        ++state.async_receiver_unsupported;
    } else {
        if (dartplant_invocation_phase(invocation) != DARTPLANT_INVOCATION_ENTER ||
            dartplant_runtime_prove_receiver_type(state.runtime, invocation, 0, state.expected_type,
                                                  &receiver) != DARTPLANT_OK ||
            !OwnerMatches(receiver.runtime_generation, receiver.engine_incarnation_epoch,
                          receiver.isolate_group_incarnation_epoch, receiver.image_id,
                          receiver.image_incarnation_epoch) ||
            !receiver.class_id || receiver.type_parameter_count || !receiver.exact_match ||
            (state.receiver_class_id && receiver.class_id != state.receiver_class_id)) {
            Fail("native exact WidgetsFlutterBinding receiver");
            return;
        }
        state.receiver_class_id = receiver.class_id;
        ++state.receiver_proofs;
        if (member < 2) {
            DartPlantValue arguments{};
            if (dartplant_invocation_get_argument(invocation, 1, &arguments) != DARTPLANT_OK ||
                arguments.kind != DARTPLANT_VALUE_HEAP_OBJECT) {
                Fail("Framework original map argument");
                return;
            }
        }
    }
    ++state.enters[member];
}

void Leave(DartPlantInvocation* invocation, void* data) {
    auto& state = State();
    const auto member =
        static_cast<size_t>(static_cast<std::atomic_uint32_t*>(data) - state.enters.data());
    DartPlantValue result{};
    if (member >= 3 || !InvocationContract(invocation, member) ||
        dartplant_invocation_phase(invocation) != DARTPLANT_INVOCATION_LEAVE ||
        dartplant_invocation_get_result(invocation, &result) != DARTPLANT_OK ||
        (member == 0 &&
         (result.kind != DARTPLANT_VALUE_BOOL || result.raw != uint64_t(state.checkpoints < 5))) ||
        (member != 0 && result.kind != DARTPLANT_VALUE_NULL)) {
        Fail("Framework original synchronous result");
        return;
    }
    ++state.leaves[member];
}

DartPlantHookOptions Options(size_t member) {
    return {sizeof(DartPlantHookOptions),
            member == 3 ? uint32_t(DARTPLANT_HOOK_OBSERVE_ENTRY) : 0u,
            Enter,
            member == 3 ? nullptr : Leave,
            &State().enters[member],
            member == 3 ? nullptr : dartplant_fixture_dart_api_adapter()};
}

bool InstallAll(Phase phase) {
    auto& state = State();
    if (!NoHandles()) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "failure_stage=install_precondition seed=%u handles=%u/%u/%u/%u",
                            unsigned(state.seed != nullptr), unsigned(state.handles[0] != nullptr),
                            unsigned(state.handles[1] != nullptr),
                            unsigned(state.handles[2] != nullptr),
                            unsigned(state.handles[3] != nullptr));
        return false;
    }
    const auto host_status = dartplant_fixture::InstallLocalGateHost();
    if (host_status != DARTPLANT_OK) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "failure_stage=install_host status=%d error=%s", host_status,
                            dartplant_last_error());
        return false;
    }
    state.phase = phase;
    ResetCounters();
    for (size_t member = 0; member < state.handles.size(); ++member) {
        const auto options = Options(member);
        const auto status = dartplant_runtime_install_hook_plan(
            state.runtime, state.plans[member], &options, DARTPLANT_HOOK_REQUIRE_ALL_PROVEN,
            &state.handles[member]);
        if (status != DARTPLANT_OK) {
            const auto* binding = dartplant::State().host.binding.load(std::memory_order_acquire);
            __android_log_print(
                ANDROID_LOG_ERROR, kTag,
                "failure_stage=install_member member=%zu function=%s status=%d flags=%u "
                "on_enter=%u on_leave=%u vm_adapter=%u retains_backup=%u handle=%u error=%s",
                member, kFunctions[member]->function_name, status, options.flags,
                unsigned(options.on_enter != nullptr), unsigned(options.on_leave != nullptr),
                unsigned(options.vm_adapter != nullptr),
                unsigned(binding && binding->retains_backup),
                unsigned(state.handles[member] != nullptr), dartplant_last_error());
            const bool removed = RemoveAll();
            if (!removed)
                __android_log_print(ANDROID_LOG_ERROR, kTag,
                                    "failure_stage=install_rollback member=%zu retained=1", member);
            state.phase = Phase::kIdle;
            return false;
        }
    }
    return true;
}

bool Observe() {
    auto& state = State();
    if (!state.seed || state.seeds != 1 || state.seed_leaves != 1 || !state.expected_type ||
        state.failures) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "failure_stage=observe_seed seed=%u seeds=%u seed_leaves=%u "
                            "strong_type=%u failures=%u error=%s",
                            unsigned(state.seed != nullptr), state.seeds.load(),
                            state.seed_leaves.load(), unsigned(state.expected_type != nullptr),
                            state.failures.load(), dartplant_last_error());
        return false;
    }
    if (!Remove(state.seed, "observe_seed_remove")) return false;
    for (size_t member = 0; member < state.methods.size(); ++member) {
        const auto parameters = member < 2 ? 2u : 1u;
        // Stock PRODUCT AOT keeps these Functions but drops their signatures.
        // The exact transformed-DILL oracle proves the implicit `this` slot;
        // production still verifies the artifact call layout and roots it in
        // the normal VM bridge before any native receiver comparison.
        const bool same_library =
            !std::strcmp(kFunctions[member]->library_uri, kFunctions[0]->library_uri);
        const bool same_class =
            !std::strcmp(kFunctions[member]->class_name, kFunctions[0]->class_name);
        if (kImplicitParameters[member] != 1 || !kMixinOriginProven[member] || !same_library ||
            !same_class) {
            __android_log_print(
                ANDROID_LOG_ERROR, kTag,
                "failure_stage=member_source_proof member=%zu library=%s class=%s function=%s "
                "implicit_parameters=%u mixin_origin=%u same_library=%u same_class=%u",
                member, kFunctions[member]->library_uri, kFunctions[member]->class_name,
                kFunctions[member]->function_name, kImplicitParameters[member],
                unsigned(kMixinOriginProven[member]), unsigned(same_library), unsigned(same_class));
            return false;
        }
        if (!FindUnique(*kFunctions[member], &state.functions[member], &state.methods[member]) ||
            !VerifiedMethod(state.methods[member], *kAbi[member], parameters, member == 3))
            return false;
        const auto plan_status = dartplant_runtime_build_hook_plan(
            state.runtime, state.methods[member], kDefault, &state.plans[member]);
        if (plan_status != DARTPLANT_OK) {
            __android_log_print(ANDROID_LOG_ERROR, kTag,
                                "failure_stage=member_plan member=%zu function=%s status=%d "
                                "plan=%u error=%s",
                                member, kFunctions[member]->function_name, plan_status,
                                unsigned(state.plans[member] != nullptr), dartplant_last_error());
            return false;
        }
        if (!PlanCoverage(state.plans[member], kFunctions[member]->function_name)) return false;
        const auto payload = state.methods[member]->function->code_target->Payload();
        for (size_t earlier = 0; earlier < member; ++earlier) {
            const auto previous = state.methods[earlier]->function->code_target->Payload();
            if (payload->start < previous->end() && previous->start < payload->end()) {
                __android_log_print(
                    ANDROID_LOG_ERROR, kTag,
                    "failure_stage=member_payload_overlap member=%zu earlier=%zu "
                    "start=%llu size=%u earlier_start=%llu earlier_size=%u",
                    member, earlier, static_cast<unsigned long long>(payload->start),
                    payload->instructions_length, static_cast<unsigned long long>(previous->start),
                    previous->instructions_length);
                return false;
            }
        }
    }
    const bool caller_library_matches =
        !std::strcmp(kDartPlantFrameworkCallerFunctions[0].library_uri, kFunctions[0]->library_uri);
    const bool caller_class_matches =
        !std::strcmp(kDartPlantFrameworkCallerFunctions[0].class_name, kFunctions[0]->class_name);
    if (kDartPlantFrameworkCallerImplicitParameterCount != 1 ||
        !kDartPlantFrameworkCallerMixinOriginProven || !caller_library_matches ||
        !caller_class_matches) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "failure_stage=caller_source_proof implicit_parameters=%u mixin_origin=%u "
            "same_library=%u same_class=%u library=%s class=%s function=%s",
            kDartPlantFrameworkCallerImplicitParameterCount,
            unsigned(kDartPlantFrameworkCallerMixinOriginProven), unsigned(caller_library_matches),
            unsigned(caller_class_matches), kDartPlantFrameworkCallerFunctions[0].library_uri,
            kDartPlantFrameworkCallerFunctions[0].class_name,
            kDartPlantFrameworkCallerFunctions[0].function_name);
        return false;
    }
    if (!FindUnique(kDartPlantFrameworkCallerFunctions[0], &state.caller_function,
                    &state.caller_method) ||
        !VerifiedMethod(state.caller_method, kDartPlantFrameworkCallerAbiEvidence, 2, true) ||
        !InstallAll(Phase::kObserving))
        return false;
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "phase=seeded pass=1 seeds=1 strong=1 abi=artifact_assisted");
    return true;
}

std::array<uint32_t, 4> Counts(uint32_t steps) {
    std::array<uint32_t, 4> wanted{};
    for (uint32_t step = 0; step < steps; ++step) ++wanted[kSequence[step]];
    return wanted;
}

bool CheckCounts(uint32_t steps) {
    const auto& state = State();
    const auto wanted = Counts(steps);
    uint32_t proofs = 0;
    for (size_t member = 0; member < wanted.size(); ++member) {
        if (state.enters[member] != wanted[member] ||
            state.leaves[member] != (member == 3 ? 0u : wanted[member]))
            return false;
        if (member != 3) proofs += wanted[member];
    }
    return state.receiver_proofs == proofs && state.async_receiver_unsupported == wanted[3] &&
           !state.failures;
}

bool CheckCaller(size_t member, uint32_t hits, bool freeze) {
    auto& state = State();
    DartPlantHookCoverageReceipt coverage{};
    coverage.struct_size = sizeof(coverage);
    DartPlantTargetReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    if (!dartplant_hook_handle_is_active(state.handles[member]) ||
        dartplant_hook_handle_get_coverage(state.handles[member], &coverage) != DARTPLANT_OK ||
        coverage.requested_entry_mask != kDefault || coverage.proven_entry_mask != kDefault ||
        coverage.installed_entry_mask != kDefault || coverage.physical_target_count != 1 ||
        coverage.entries[0] != DARTPLANT_COVERAGE_HOOKED || !coverage.requested_coverage_complete ||
        coverage.all_entries_covered ||
        dartplant_hook_handle_get_target_receipt(state.handles[member], 0, &receipt) !=
            DARTPLANT_OK ||
        receipt.entries != hits || receipt.leaves != (member == 3 ? 0u : hits) || receipt.unwinds ||
        receipt.unclassified_callers || receipt.observed_callers != uint32_t(hits != 0))
        return false;
    if (!hits) return true;
    DartPlantCallerIdentity caller{};
    caller.struct_size = sizeof(caller);
    const auto& expected = kDartPlantFrameworkCallerFunctions[0];
    if (dartplant_runtime_resolve_observed_caller(state.runtime, state.handles[member], 0, 0,
                                                  &caller) != DARTPLANT_OK ||
        !OwnerMatches(caller) || caller.observed.hits != hits ||
        std::strcmp(caller.library_uri, expected.library_uri) ||
        std::strcmp(caller.class_name, expected.class_name) ||
        std::strcmp(caller.function_name, expected.function_name))
        return false;
    const auto payload = state.caller_method->function->code_target->Payload();
    if (!payload || !payload->HasExactIdentity() || payload->owner != state.owner ||
        kCallerReturnOffsets[member] < 4 || kCallerReturnOffsets[member] % 4 ||
        kCallerReturnOffsets[member] >= payload->instructions_length ||
        caller.observed.pc != payload->start + kCallerReturnOffsets[member] ||
        caller.call_offset != kCallerReturnOffsets[member] - 4 || caller.observed.pc < 4 ||
        caller.observed.pc - 4 != payload->start + caller.call_offset ||
        !payload->Contains(caller.observed.pc - 4, 4) ||
        dartplant::FingerprintCodeWithManagedPatches(
            reinterpret_cast<const void*>(dartplant::MethodTarget(state.caller_method)),
            dartplant::MethodCodeSize(state.caller_method)) !=
            kDartPlantFrameworkCallerAbiEvidence.code_fingerprint)
        return false;
    std::vector<uint8_t> bytes;
    if (!dartplant::ReadCodeWithManagedPatches(reinterpret_cast<const void*>(payload->start),
                                               payload->instructions_length, &bytes))
        return false;
    uint32_t instruction = 0;
    std::memcpy(&instruction, bytes.data() + caller.call_offset, sizeof(instruction));
    const auto call_pc = static_cast<uintptr_t>(caller.observed.pc - 4);
    if (instruction >> 26 != 0x25 || call_pc + (static_cast<int32_t>(instruction << 6) >> 4) !=
                                         dartplant::MethodTarget(state.methods[member]))
        return false;
    if (freeze) {
        state.callers[member] = caller;
        state.instructions[member] = instruction;
    } else if (caller.observed.pc != state.callers[member].observed.pc ||
               caller.call_offset != state.callers[member].call_offset ||
               instruction != state.instructions[member]) {
        return false;
    }
    return true;
}

bool Checkpoint(uint64_t step, Phase phase) {
    auto& state = State();
    if (state.phase != phase || step < 1 || step > kSequence.size() ||
        step != state.checkpoints + 1 || !CheckCounts(static_cast<uint32_t>(step)))
        return false;
    const auto wanted = Counts(static_cast<uint32_t>(step));
    for (size_t member = 0; member < wanted.size(); ++member)
        if (!CheckCaller(member, wanted[member], phase == Phase::kObserving)) return false;
    ++state.checkpoints;
    return true;
}

void ReportSnapshot(const char* phase, bool released = false) {
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "phase=%s pass=1 start=3 update=2 cancel=1 commit=2 sync_enter=6 sync_leave=6 "
        "receiver_proofs=6 receiver_class_id=%u async_enter=2 async_leave=0 "
        "async_receiver_unsupported=2 checkpoints=8 failures=0%s",
        phase, State().receiver_class_id,
        released ? " callbacks_after_unhook=0 resources_released=1" : "");
}

void ReportTarget(size_t member) {
    const auto& state = State();
    const auto& owner = state.owner;
    const auto& function = state.functions[member];
    const auto& method = *state.methods[member];
    const auto& abi = *kAbi[member];
    const auto payload = method.function->code_target->Payload();
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "phase=target member=%zu origin_library=%s library=%s class=%s function=%s "
        "runtime_function=%s entry=0 live=1 unique=1 code_exact=1 "
        "receipt=stable_live_directory stable_slot=1 function_ptr=0 code_ptr=0 "
        "owner_class=%u owner_function=%u target_entry=%llu target_start=%llu target_size=%u "
        "requested=1 proven=1 physical=1 abi=2 verified=1 parameters=%u suspendable=%u "
        "abi_source=artifact_assisted callback_mode=%s receiver_proof=%s runtime_type=%s "
        "receiver_class_id=%u snapshot_hash=%s app_build_id=%s code_fingerprint=%s "
        "generation=%llu engine=%llu group=%llu image=%llu epoch=%llu",
        member, kOrigin, function.library_uri, function.class_name, kNames[member],
        function.function_name, function.owner_class_id, function.owner_function_index,
        static_cast<unsigned long long>(dartplant::MethodTarget(&method)),
        static_cast<unsigned long long>(payload->start), payload->instructions_length,
        abi.parameter_count, unsigned(member == 3), member == 3 ? "observe_entry" : "typed_sync",
        member == 3 ? "unsupported" : "exact",
        member == 3 ? "unsupported" : "WidgetsFlutterBinding",
        member == 3 ? 0u : state.receiver_class_id, abi.snapshot_hash, abi.app_build_id,
        abi.code_fingerprint, static_cast<unsigned long long>(owner.runtime_generation),
        static_cast<unsigned long long>(owner.engine_incarnation_epoch),
        static_cast<unsigned long long>(owner.isolate_group_incarnation_epoch),
        static_cast<unsigned long long>(owner.image_id),
        static_cast<unsigned long long>(owner.image_incarnation_epoch));
    const auto& caller = state.callers[member];
    const auto caller_payload = state.caller_method->function->code_target->Payload();
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "phase=relation member=%zu origin_library=%s caller_library=%s caller_class=%s "
        "caller=_handleBackGestureInvocation runtime_caller=%s caller_start=%llu caller_size=%u "
        "offset=%u call_pc=%llu instruction=%u direct_target=%llu target_entry=%llu "
        "live=1 unique=1 code_exact=1 stable_slot=1 owner_class=%u owner_function=%u "
        "caller_fingerprint=%s generation=%llu engine=%llu group=%llu image=%llu epoch=%llu",
        member, kOrigin, caller.library_uri, caller.class_name, caller.function_name,
        static_cast<unsigned long long>(caller_payload->start), caller_payload->instructions_length,
        caller.call_offset, static_cast<unsigned long long>(caller.observed.pc - 4),
        state.instructions[member],
        static_cast<unsigned long long>(dartplant::MethodTarget(&method)),
        static_cast<unsigned long long>(dartplant::MethodTarget(&method)),
        state.caller_function.owner_class_id, state.caller_function.owner_function_index,
        kDartPlantFrameworkCallerAbiEvidence.code_fingerprint,
        static_cast<unsigned long long>(owner.runtime_generation),
        static_cast<unsigned long long>(owner.engine_incarnation_epoch),
        static_cast<unsigned long long>(owner.isolate_group_incarnation_epoch),
        static_cast<unsigned long long>(owner.image_id),
        static_cast<unsigned long long>(owner.image_incarnation_epoch));
}

int ReplaceHostAfterInstall(void*, void* target, void* replacement, void** backup) {
    auto& state = State();
    ++state.install_attempts;
    const int status = state.backend->hook(state.backend->user_data, target, replacement, backup);
    if (!status) dartplant::State().host.binding.store(state.backend, std::memory_order_release);
    return status;
}

int RollbackUnhook(void*, void* target) {
    auto& state = State();
    ++state.rollback_unhooks;
    return state.backend->unhook(state.backend->user_data, target);
}

bool FinishObservation() {
    auto& state = State();
    if (state.phase != Phase::kObserving || state.checkpoints != 8 || !CheckCounts(8) ||
        !state.receiver_class_id)
        return false;
    for (size_t member = 0; member < state.handles.size(); ++member)
        if (!CheckCaller(member, Counts(8)[member], false)) return false;
    if (!RemoveAll()) return false;
    for (size_t member = 0; member < state.methods.size(); ++member) ReportTarget(member);
    ReportSnapshot("observed");
    state.phase = Phase::kIdle;
    ResetCounters();
    state.backend = dartplant::State().host.binding.load(std::memory_order_acquire);
    if (!state.backend || !state.backend->hook || !state.backend->unhook ||
        state.backend->hook_with_publication)
        return false;
    state.install_attempts = state.rollback_unhooks = 0;
    const DartPlantHostApi failing{
        sizeof(failing),
        DARTPLANT_HOST_API_VERSION,
        nullptr,
        ReplaceHostAfterInstall,
        RollbackUnhook,
        nullptr,
        state.backend->retains_backup ? uint32_t(DARTPLANT_HOST_RETAINS_BACKUP) : 0u};
    dartplant::InstallHostApi(&failing, state.backend->publication_policy);
    const auto options = Options(0);
    const auto status =
        dartplant_runtime_install_hook_plan(state.runtime, state.plans[0], &options,
                                            DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &state.handles[0]);
    dartplant::State().host.binding.store(state.backend, std::memory_order_release);
    state.rollback_verified = status == DARTPLANT_PROFILE_MISMATCH && NoHandles() &&
                              state.install_attempts == 1 && state.rollback_unhooks == 1 &&
                              CheckCounts(0);
    if (state.rollback_verified)
        __android_log_print(ANDROID_LOG_INFO, kTag,
                            "phase=rollback pass=1 attempts=1 unhooks=1 active_handles=0 "
                            "admission=0 callbacks=0");
    return state.rollback_verified;
}

bool Run(DartPlantRuntime* runtime, uint32_t operation, uint64_t expected) {
    auto& state = State();
    switch (operation) {
    case 300:
        return Prepare(runtime);
    case 301:
        return Observe();
    case 302:
        return Checkpoint(expected, Phase::kObserving);
    case 303:
        return FinishObservation();
    case 304:
        if (!state.rollback_verified || !NoHandles() || !CheckCounts(0) || expected < 1 ||
            expected > 8 || expected != state.rollback_checkpoints + 1)
            return false;
        ++state.rollback_checkpoints;
        return true;
    case 305:
        if (!state.rollback_verified || state.rollback_checkpoints != 8 ||
            !InstallAll(Phase::kActive))
            return false;
        __android_log_print(ANDROID_LOG_INFO, kTag,
                            "phase=installed pass=1 plans=4 physical=4 complete_function=0 "
                            "complete_async=0");
        return true;
    case 306:
        if (!Checkpoint(expected, Phase::kActive)) return false;
        if (expected == 8) ReportSnapshot("active");
        return true;
    case 307: {
        const bool completed =
            state.phase == Phase::kActive && state.checkpoints == 8 && CheckCounts(8);
        const bool removed = RemoveAll();
        if (removed) state.phase = Phase::kRemoved;
        if (!completed || !removed) return false;
        __android_log_print(
            ANDROID_LOG_INFO, kTag,
            "phase=unhooked pass=1 plans=4 physical=4 active_handles=0 admission=0");
        return true;
    }
    case 308:
        if (state.phase != Phase::kRemoved || !NoHandles() || !CheckCounts(8) || expected < 1 ||
            expected > 8 || expected != state.restored_checkpoints + 1)
            return false;
        ++state.restored_checkpoints;
        return true;
    case 309:
        if (state.phase != Phase::kRemoved || state.restored_checkpoints != 8 || !CheckCounts(8) ||
            !ReleaseEvidence())
            return false;
        ReportSnapshot("restored", true);
        state.phase = Phase::kIdle;
        return true;
    case 310: {
        const bool seed_removed = Remove(state.seed);
        const bool handles_removed = RemoveAll();
        if (!seed_removed || !handles_removed || !ReleaseEvidence()) return false;
        state.phase = Phase::kIdle;
        return true;
    }
    default:
        return false;
    }
}

#endif  // DARTPLANT_FRAMEWORK_BACK_AVAILABLE

}  // namespace

uint64_t RunFrameworkBackProbe(DartPlantRuntime* runtime, uint32_t operation, uint64_t expected,
                               int64_t value) {
    (void) value;
#if DARTPLANT_FRAMEWORK_BACK_AVAILABLE
    const bool ok = Run(runtime, operation, expected);
    if (!ok) {
        Fail("Framework probe operation");
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "operation=%u step=%llu checkpoints=%u rollback_checkpoints=%u "
                            "restored_checkpoints=%u failures=%u",
                            operation, static_cast<unsigned long long>(expected),
                            State().checkpoints, State().rollback_checkpoints,
                            State().restored_checkpoints, State().failures.load());
    }
    return ok;
#else
    (void) runtime;
    (void) expected;
    __android_log_print(ANDROID_LOG_ERROR, kTag,
                        "operation=%u failure=exact_Framework_artifact_unavailable", operation);
    return 0;
#endif
}
