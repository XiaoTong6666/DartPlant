// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "receiver_subtype_probe.h"

#include <android/log.h>

#include <array>
#include <atomic>
#include <bit>

#include "core/internal.h"
#include "dart_api_adapter.h"
#include "dart_api_dl.h"
#include "dartplant/invocation.h"
#include "dartplant/runtime.h"
#include "fixture_host.h"

// The first AOT build supplies a placeholder. The second native build embeds
// the exact app-bound compiler layout for this ordinary typed entry.
#include "receiver_subtype_sidecar.h"

namespace {

constexpr char kTag[] = "DartPlantReceiverSubtype";
constexpr char kMain[] = "package:dartplant_fixture/main.dart";
constexpr uint32_t kCases = 32;
constexpr uint32_t kSupportedCases = 24;
constexpr uint32_t kReceiverClasses = 7;
constexpr uint32_t kDefaultMask = 1u << DARTPLANT_ENTRY_DEFAULT;
constexpr std::array<uint8_t, kCases> kExpectations = {
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 3, 3, 3, 3, 2, 2, 3, 2};
constexpr std::array<uint8_t, kCases> kTypeParameters = {
    1, 1, 1, 1, 1, 2, 2, 0, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 2, 0, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1};

struct ReceiverSubtypeState {
    DartPlantRuntime* runtime = nullptr;
    DartPlantHookHandle* handle = nullptr;
    dartplant::DartRuntimeOwnerIdentity owner{};
    Dart_Port pressure_port = ILLEGAL_PORT;
    std::atomic_uint32_t enters{0};
    std::atomic_uint32_t leaves{0};
    std::atomic_uint32_t originals{0};
    std::atomic_uint32_t proofs{0};
    std::atomic_uint32_t subtype{0};
    std::atomic_uint32_t not_subtype{0};
    std::atomic_uint32_t unsupported{0};
    std::atomic_uint32_t failures{0};
    std::atomic_uint32_t gc_attempts{0};
    std::atomic_uint32_t relocated{0};
    std::atomic_uint64_t allocations{0};
    std::array<uint32_t, kCases> calls{};
    std::array<uint32_t, kSupportedCases> class_ids{};
};

ReceiverSubtypeState& State() {
    static ReceiverSubtypeState state;
    return state;
}

void Fail(const char* where, uint32_t case_id = 0) {
    ++State().failures;
    __android_log_print(ANDROID_LOG_ERROR, kTag, "case=%u failure=%s error=%s", case_id, where,
                        dartplant_last_error());
}

bool Integer(const DartPlantValue& value, int64_t* out) {
    if (value.kind == DARTPLANT_VALUE_INT64) {
        *out = std::bit_cast<int64_t>(value.raw);
        return true;
    }
    if (value.kind == DARTPLANT_VALUE_SMI) {
        // This fixture targets compressed-pointer ARM64. LoadCompressed may
        // leave the heap-base bits in a Smi's upper word; RawSmiValue in the
        // VM sign-extends only the low int32_t before removing the tag.
        *out = std::bit_cast<int32_t>(static_cast<uint32_t>(value.raw)) >> 1;
        return true;
    }
    return false;
}

bool ArgumentInteger(DartPlantInvocation* invocation, uint32_t index, int64_t* out) {
    DartPlantValue value{};
    return dartplant_invocation_get_argument(invocation, index, &value) == DARTPLANT_OK &&
           Integer(value, out);
}

bool Contract(DartPlantInvocation* invocation, int64_t* expectation, int64_t* parameters,
              int64_t* case_id) {
    const auto* method = dartplant_invocation_requested_method(invocation);
    const bool valid =
        method && method->function && method->record.library_uri == kMain &&
        method->record.class_name == "Global" &&
        method->record.function_name == "hookPlanReceiverSubtype" &&
        method->record.entry_kind == DARTPLANT_ENTRY_DEFAULT &&
        method->function->owner == State().owner &&
        dartplant_invocation_has_verified_abi(invocation) &&
        dartplant_invocation_argument_count(invocation) == 5 &&
        ArgumentInteger(invocation, 2, expectation) && *expectation >= 0 && *expectation <= 3 &&
        ArgumentInteger(invocation, 3, parameters) && *parameters >= 0 && *parameters <= 2 &&
        ArgumentInteger(invocation, 4, case_id) && *case_id >= 1 && *case_id <= kCases &&
        *expectation == kExpectations[*case_id - 1] && *parameters == kTypeParameters[*case_id - 1];
    if (!valid && State().failures == 0) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "contract library=%s class=%s function=%s entry=%u owner=%u abi=%u arguments=%u",
            method ? method->record.library_uri.c_str() : "null",
            method ? method->record.class_name.c_str() : "null",
            method ? method->record.function_name.c_str() : "null",
            method ? unsigned(method->record.entry_kind) : UINT32_MAX,
            unsigned(method && method->function && method->function->owner == State().owner),
            unsigned(dartplant_invocation_has_verified_abi(invocation)),
            dartplant_invocation_argument_count(invocation));
        for (uint32_t index = 0; index < 5; ++index) {
            DartPlantValue value{};
            const auto status = dartplant_invocation_get_argument(invocation, index, &value);
            __android_log_print(ANDROID_LOG_ERROR, kTag,
                                "contract argument=%u status=%d kind=%u raw=0x%llx", index, status,
                                unsigned(value.kind), static_cast<unsigned long long>(value.raw));
        }
    }
    return valid;
}

bool OwnerMatches(const DartPlantReceiverSubtypeProof& proof) {
    const auto& owner = State().owner;
    return proof.runtime_generation == owner.runtime_generation &&
           proof.engine_incarnation_epoch == owner.engine_incarnation_epoch &&
           proof.isolate_group_incarnation_epoch == owner.isolate_group_incarnation_epoch &&
           proof.image_id == owner.image_id &&
           proof.image_incarnation_epoch == owner.image_incarnation_epoch &&
           proof.runtime_generation && proof.engine_incarnation_epoch &&
           proof.isolate_group_incarnation_epoch && proof.image_id && proof.image_incarnation_epoch;
}

bool Prove(DartPlantInvocation* invocation, DartPlantObjectHandle* expected, uint32_t case_id,
           uint32_t expectation, uint32_t parameters) {
    // Seed every observation field so an unsupported comparison also proves
    // the API cleared its output rather than returning a false inequality.
    DartPlantReceiverSubtypeProof proof{
        .struct_size = sizeof(proof),
        .runtime_generation = UINT64_MAX,
        .engine_incarnation_epoch = UINT64_MAX,
        .isolate_group_incarnation_epoch = UINT64_MAX,
        .image_id = UINT64_MAX,
        .image_incarnation_epoch = UINT64_MAX,
        .class_id = UINT32_MAX,
        .type_parameter_count = UINT32_MAX,
        .is_subtype = UINT8_MAX,
    };
    const auto status =
        dartplant_runtime_prove_receiver_subtype(State().runtime, invocation, 0, expected, &proof);
    ++State().proofs;
    const auto wanted = expectation < 2 ? DARTPLANT_OK : DARTPLANT_UNSUPPORTED_ABI;
    if (status != wanted) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "case=%u status=%d wanted=%d subtype=%u parameters=%u error=%s",
                            case_id, status, wanted, unsigned(proof.is_subtype),
                            proof.type_parameter_count, dartplant_last_error());
        Fail("proof status", case_id);
        return false;
    }
    if (wanted == DARTPLANT_UNSUPPORTED_ABI) {
        if (proof.struct_size != sizeof(proof) || proof.runtime_generation ||
            proof.engine_incarnation_epoch || proof.isolate_group_incarnation_epoch ||
            proof.image_id || proof.image_incarnation_epoch || proof.class_id ||
            proof.type_parameter_count || proof.is_subtype) {
            Fail("unsupported comparison exposed an observation", case_id);
            return false;
        }
        ++State().unsupported;
        return true;
    }
    if (case_id > kSupportedCases || proof.struct_size != sizeof(proof) || !OwnerMatches(proof) ||
        !proof.class_id || proof.type_parameter_count != parameters ||
        proof.is_subtype != (expectation & 1u)) {
        Fail("owner/class/parameter/subtype receipt", case_id);
        return false;
    }
    auto& class_id = State().class_ids[case_id - 1];
    if (class_id && class_id != proof.class_id) {
        Fail("class identity changed across proof/GC", case_id);
        return false;
    }
    class_id = proof.class_id;
    if (proof.is_subtype)
        ++State().subtype;
    else
        ++State().not_subtype;
    return true;
}

bool AllocationPressure(DartPlantInvocation* invocation) {
    auto& state = State();
    if (state.pressure_port == ILLEGAL_PORT || !Dart_NewSendPort_DL || !Dart_EnterScope_DL ||
        !Dart_ExitScope_DL || !Dart_IsError_DL)
        return false;
    DartPlantValue before{};
    if (dartplant_invocation_get_argument(invocation, 0, &before) != DARTPLANT_OK ||
        before.kind != DARTPLANT_VALUE_HEAP_OBJECT)
        return false;
    ++state.gc_attempts;
    // Allocation is guaranteed; relocation is an observation, never a gate.
    for (uint32_t batch = 0; batch < 8; ++batch) {
        bool ok = true;
        Dart_EnterScope_DL();
        for (uint32_t index = 0; index < 8192; ++index) {
            const auto allocated = Dart_NewSendPort_DL(state.pressure_port);
            ++state.allocations;
            if (!allocated || Dart_IsError_DL(allocated)) {
                ok = false;
                break;
            }
        }
        Dart_ExitScope_DL();
        if (!ok) return false;
        DartPlantValue after{};
        if (dartplant_invocation_get_argument(invocation, 0, &after) != DARTPLANT_OK ||
            after.kind != DARTPLANT_VALUE_HEAP_OBJECT)
            return false;
        if (before.raw != after.raw) {
            ++state.relocated;
            break;
        }
    }
    return true;
}

void Enter(DartPlantInvocation* invocation, void*) {
    ++State().enters;
    int64_t expectation = 0, parameters = 0, case_id = 0;
    if (dartplant_invocation_phase(invocation) != DARTPLANT_INVOCATION_ENTER ||
        !Contract(invocation, &expectation, &parameters, &case_id)) {
        Fail("enter ABI/identity");
        return;
    }
    ++State().calls[case_id - 1];
    DartPlantObjectHandle* expected = nullptr;
    if (dartplant_invocation_retain_argument_object(invocation, 1, DARTPLANT_OBJECT_STRONG,
                                                    &expected) != DARTPLANT_OK ||
        !expected) {
        Fail("retain expected Type argument", case_id);
        return;
    }
    Prove(invocation, expected, case_id, expectation, parameters);
    if (case_id == 1 && State().gc_attempts == 0 && !AllocationPressure(invocation))
        Fail("allocation pressure", case_id);
    Prove(invocation, expected, case_id, expectation, parameters);
    if (dartplant_object_release(expected) != DARTPLANT_OK) Fail("release expected Type", case_id);
    // The existing generated/native bridge resumes the original after Enter
    // returns. Synchronous call_original is deliberately unsupported here.
}

void Leave(DartPlantInvocation* invocation, void*) {
    ++State().leaves;
    int64_t expectation = 0, parameters = 0, case_id = 0, result = 0;
    DartPlantValue value{};
    if (dartplant_invocation_phase(invocation) != DARTPLANT_INVOCATION_LEAVE ||
        !Contract(invocation, &expectation, &parameters, &case_id) ||
        dartplant_invocation_get_result(invocation, &value) != DARTPLANT_OK ||
        !Integer(value, &result) ||
        result != case_id * 1000 + parameters * 10 + expectation * 100 + (expectation & 1))
        Fail("Dart static is oracle/result", case_id);
    else
        ++State().originals;
}

bool Remove() {
    auto& state = State();
    if (!state.handle) return true;
    if (dartplant_unhook_handle(state.handle) != DARTPLANT_OK ||
        !dartplant_hook_handle_is_idle(state.handle))
        return false;
    dartplant_release_hook_handle(state.handle);
    state.handle = nullptr;
    return true;
}

bool ClassIdentities() {
    const auto& ids = State().class_ids;
    // Type arguments do not allocate a new Class. Flattened inherited type
    // arguments must not change which actual Class owns the instance.
    constexpr unsigned groups[] = {1,  1, 1,  4, 4, 6, 6, 8, 9, 9, 11, 11,
                                   11, 1, 15, 1, 1, 1, 4, 6, 8, 9, 11, 1};
    static_assert(std::size(groups) == kSupportedCases);
    uint32_t classes = 0;
    for (size_t index = 0; index < ids.size(); ++index) {
        if (!ids[index]) return false;
        bool first = true;
        for (size_t other = 0; other < index; ++other)
            if (ids[index] == ids[other]) first = false;
        classes += first;
        for (size_t other = 0; other < index; ++other)
            if ((ids[index] == ids[other]) != (groups[index] == groups[other])) return false;
    }
    return classes == kReceiverClasses;
}

bool Counts(uint32_t rounds) {
    const auto& state = State();
    const uint32_t calls = kCases * rounds;
    if (rounds != 2 || state.enters != calls || state.leaves != calls || state.originals != calls ||
        state.proofs != 2 * calls || state.subtype != 32 * rounds ||
        state.not_subtype != 16 * rounds || state.unsupported != 16 * rounds || state.failures ||
        state.gc_attempts != 1 || state.allocations == 0 || !ClassIdentities())
        return false;
    for (const auto count : state.calls)
        if (count != rounds) return false;
    return true;
}

void Reset(DartPlantRuntime* runtime, uint64_t port) {
    auto& state = State();
    state.runtime = runtime;
    state.owner = {};
    state.pressure_port = static_cast<Dart_Port>(port);
    state.enters = state.leaves = state.originals = state.proofs = 0;
    state.subtype = state.not_subtype = state.unsupported = state.failures = 0;
    state.gc_attempts = state.relocated = 0;
    state.allocations = 0;
    state.calls.fill(0);
    state.class_ids.fill(0);
}

bool Install(DartPlantRuntime* runtime, uint64_t port) {
    if (!runtime || State().handle || port == static_cast<uint64_t>(ILLEGAL_PORT)) return false;
    Reset(runtime, port);
    auto status = dartplant_fixture::InstallLocalGateHost();
    const DartPlantMethodQuery query = {
        sizeof(query), kMain, "Global", "hookPlanReceiverSubtype", "", DARTPLANT_ENTRY_DEFAULT};
    DartPlantMethod* method = nullptr;
    DartPlantHookPlan* plan = nullptr;
    DartPlantMethodAbiInfo abi{};
    abi.struct_size = sizeof(abi);
    DartPlantHookCoverageReceipt coverage{};
    coverage.struct_size = sizeof(coverage);
    if (status == DARTPLANT_OK) status = dartplant_runtime_find_method(runtime, &query, &method);
    // find_method consumes the embedded ArtifactBundle and binds its compiler
    // evidence to this runtime owner. Do not install a raw-layout fallback if
    // the sidecar is missing or incompatible with the live app.
    if (status == DARTPLANT_OK)
        status = dartplant_runtime_get_method_abi_info(runtime, method, &abi);
    if (status == DARTPLANT_OK && (abi.state != DARTPLANT_METHOD_ABI_VERIFIED ||
                                   !abi.has_verified_call_layout || abi.parameter_count != 5))
        status = DARTPLANT_UNSUPPORTED_ABI;
    if (status == DARTPLANT_OK && method && method->function) {
        State().owner = method->function->owner;
        // The generated evidence certifies DEFAULT only. This probe makes no
        // typed-ABI claim for sibling entries without their own evidence.
        status = dartplant_runtime_build_hook_plan(runtime, method, kDefaultMask, &plan);
    } else if (status == DARTPLANT_OK) {
        status = DARTPLANT_METHOD_NOT_FOUND;
    }
    dartplant_release_method(method);
    if (status == DARTPLANT_OK) status = dartplant_hook_plan_get_coverage(plan, &coverage);
    if (status == DARTPLANT_OK &&
        (coverage.requested_entry_mask != kDefaultMask ||
         coverage.proven_entry_mask != kDefaultMask || coverage.physical_target_count != 1 ||
         !coverage.requested_coverage_complete ||
         coverage.entries[DARTPLANT_ENTRY_DEFAULT] != DARTPLANT_COVERAGE_PROVEN))
        status = DARTPLANT_UNSUPPORTED_ABI;
    auto* adapter = dartplant_fixture_dart_api_adapter();
    if (!adapter) status = DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    const DartPlantHookOptions options = {sizeof(options), 0, Enter, Leave, nullptr, adapter};
    if (status == DARTPLANT_OK)
        status = dartplant_runtime_install_hook_plan(
            runtime, plan, &options, DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &State().handle);
    dartplant_release_hook_plan(plan);
    __android_log_print(
        status == DARTPLANT_OK ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "install status=%d abi=%u verified=%u parameters=%u requested=0x%x proven=0x%x targets=%u",
        status, unsigned(abi.state), unsigned(abi.has_verified_call_layout), abi.parameter_count,
        coverage.requested_entry_mask, coverage.proven_entry_mask, coverage.physical_target_count);
    if (status != DARTPLANT_OK || !State().handle) {
        __android_log_print(ANDROID_LOG_ERROR, kTag, "install status=%d error=%s", status,
                            dartplant_last_error());
        Remove();
        return false;
    }
    return true;
}

void Report(bool passed, uint32_t rounds, const char* phase) {
    const auto& state = State();
    __android_log_print(
        passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "phase=%s pass=%u rounds=%u cases=%u enter=%u leave=%u original=%u proofs=%u subtype=%u not_subtype=%u unsupported=%u failures=%u gc_attempts=%u allocations=%llu relocated=%u receiver_classes=%u active=%u",
        phase, unsigned(passed), rounds, kCases, state.enters.load(), state.leaves.load(),
        state.originals.load(), state.proofs.load(), state.subtype.load(), state.not_subtype.load(),
        state.unsupported.load(), state.failures.load(), state.gc_attempts.load(),
        static_cast<unsigned long long>(state.allocations.load()), state.relocated.load(),
        ClassIdentities() ? kReceiverClasses : 0, unsigned(state.handle != nullptr));
}

}  // namespace

uint64_t RunReceiverSubtypeProbe(DartPlantRuntime* runtime, uint32_t operation, uint64_t expected,
                                 int64_t value) {
    switch (operation) {
    case 75:
        return value == 0 && Install(runtime, expected);
    case 76: {
        const bool passed = State().handle && Counts(expected);
        Report(passed, expected, "active");
        return passed;
    }
    case 77:
        return Remove();
    case 78: {
        const bool passed = !State().handle && Counts(expected);
        Report(passed, expected, "unhooked");
        return passed;
    }
    case 79:
        return (uint64_t(State().relocated.load()) << 32) | State().allocations.load();
    default:
        return 0;
    }
}
