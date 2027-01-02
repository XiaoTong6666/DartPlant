// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "dartplant/runtime.h"

#include <dlfcn.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include "abi/calling_convention.h"
#include "core/internal.h"
#include "dartplant/advanced/artifact.h"
#include "dartplant/invocation.h"
#include "dartplant/runtime_profile.h"
#include "dartplant/vm_adapter.h"
#include "interceptor/hook_plan.h"
#include "interceptor/jit_plan.h"
#include "runtime/default_runtime.h"
#include "runtime/runtime_image_transition.h"
#include "runtime/runtime_internal.h"
#include "test_runner.h"
#include "vm/abi/resolver.h"
#include "vm/live_vm_internal.h"
#include "vm/runtime_profiles.h"

namespace {

int Replacement(int left, int right) { return left + right + 10; }

int RetiredReplacement(int left, int right) { return left + right + 20; }

int RetiredReplacementLater(int left, int right) { return left + right + 30; }

int ImageScopedRootTarget(int left, int right) { return left + right + 40; }

int ImageScopedDeferredTarget(int left, int right) { return left + right + 50; }

int DeferredLifecycleTarget(int left, int right) { return left + right + 60; }

int MultiOwnerPublicTarget(int left, int right) { return left + right + 70; }

int MultiOwnerInvalidationTarget(int left, int right) { return left + right + 80; }

int MultiOwnerQuiesceTarget(int left, int right) { return left + right + 90; }

int g_enter_calls = 0;
int g_leave_calls = 0;
uint32_t g_enter_depth = 0;
uint32_t g_leave_depth = 0;
DartPlantInvocation* g_last_invocation = nullptr;
std::vector<int> g_callback_order;
std::vector<std::string> g_requested_functions;
std::vector<uint8_t> g_requested_identity_ambiguous;
std::vector<uint32_t> g_requested_alias_counts;
std::vector<uint32_t> g_requested_known_alias_counts;
std::vector<uint8_t> g_logical_method_present;
std::vector<std::vector<std::string>> g_known_alias_functions;
DartPlantListener* g_self_removing_listener = nullptr;
int g_self_remove_leave_calls = 0;
int g_fake_unhook_calls = 0;
bool g_fake_fail_unhook_enabled = true;
int g_backend_a_unhook_calls = 0;
int g_backend_b_unhook_calls = 0;
DartPlantObjectHandle* g_object_argument_handle = nullptr;
uint64_t g_leave_x1 = 0;
uint64_t g_leave_v0 = 0;
DartPlantStatus g_callback_status = DARTPLANT_OK;
int g_late_shared_enter_calls = 0;
int g_late_shared_leave_calls = 0;
uint8_t g_late_shared_identity_ambiguous = 0;
uint8_t g_late_shared_verified_abi = 0;
DartPlantStatus g_late_shared_raw_status = DARTPLANT_NOT_INITIALIZED;
DartPlantStatus g_late_shared_typed_status = DARTPLANT_NOT_INITIALIZED;
int g_exception_observer_calls = 0;
DartPlantStatus g_exception_object_status = DARTPLANT_NOT_INITIALIZED;
DartPlantStatus g_exception_stacktrace_status = DARTPLANT_NOT_INITIALIZED;
uint64_t g_exception_object_raw = 0;
uint64_t g_exception_stacktrace_raw = 0;
int g_exception_probe_enter_calls = 0;
int g_exception_probe_leave_calls = 0;

struct FakeVmObject {
    uint64_t raw;
    DartPlantObjectKind kind;
    bool alive;
};

struct FakeVmState {
    int enters = 0;
    int leaves = 0;
    int scope_enters = 0;
    int scope_leaves = 0;
    int retains = 0;
    int releases = 0;
    int generated_pins = 0;
    int generated_unpins = 0;
    int generated_enters = 0;
    int generated_leaves = 0;
    int type_argument_reads = 0;
    int exception_reads = 0;
    int stacktrace_reads = 0;
    int capability_proofs = 0;
    int live_heap_observation_begins = 0;
    int live_heap_observation_ends = 0;
    uint64_t observed_thread = 0;
    uint64_t proof_capability = DARTPLANT_VM_CAP_FUNCTION_CODE_LAYOUT;
    uint64_t proof_artifact_generation = 7;
    uint64_t proof_isolate_generation = 0;
    DartPlantStatus proof_status = DARTPLANT_OK;
    bool proof_capability_from_evidence = false;
    std::vector<DartPlantVmCapabilityEvidence> capability_evidence;
    bool fail_generated_leave = false;
    std::array<uint64_t, 2> type_arguments = {0x901, 0xa01};
    uint64_t active_exception = 0xb01;
    uint64_t active_stacktrace = 0xc01;
    DartPlantGeneratedTransitionFrame last_transition{};
};

struct FakeGeneratedRootLease {
    std::vector<uint64_t> values;
};

DartPlantStatus FakeEnter(void* user_data, const DartPlantIsolateIdentity*) {
    ++static_cast<FakeVmState*>(user_data)->enters;
    return DARTPLANT_OK;
}

DartPlantStatus FakeLeave(void* user_data, const DartPlantIsolateIdentity*) {
    ++static_cast<FakeVmState*>(user_data)->leaves;
    return DARTPLANT_OK;
}

DartPlantStatus FakeEnterScope(void* user_data, const DartPlantIsolateIdentity*) {
    ++static_cast<FakeVmState*>(user_data)->scope_enters;
    return DARTPLANT_OK;
}

DartPlantStatus FakeLeaveScope(void* user_data, const DartPlantIsolateIdentity*) {
    ++static_cast<FakeVmState*>(user_data)->scope_leaves;
    return DARTPLANT_OK;
}

DartPlantStatus FakeRetain(void* user_data, const DartPlantIsolateIdentity*, uint64_t raw,
                           DartPlantObjectStrength, void** out_handle) {
    ++static_cast<FakeVmState*>(user_data)->retains;
    *out_handle = new FakeVmObject{raw, DARTPLANT_OBJECT_OTHER, true};
    return DARTPLANT_OK;
}

DartPlantStatus FakeRelease(void* user_data, const DartPlantIsolateIdentity*, void* backend_handle,
                            DartPlantObjectStrength) {
    ++static_cast<FakeVmState*>(user_data)->releases;
    delete static_cast<FakeVmObject*>(backend_handle);
    return DARTPLANT_OK;
}

DartPlantStatus FakeKind(void*, const DartPlantIsolateIdentity*, void* backend_handle,
                         DartPlantObjectKind* out_kind) {
    *out_kind = static_cast<FakeVmObject*>(backend_handle)->kind;
    return DARTPLANT_OK;
}

DartPlantStatus FakeRaw(void*, const DartPlantIsolateIdentity*, void* backend_handle,
                        uint64_t* out_raw) {
    *out_raw = static_cast<FakeVmObject*>(backend_handle)->raw;
    return DARTPLANT_OK;
}

DartPlantStatus FakeAlive(void*, const DartPlantIsolateIdentity*, void* backend_handle,
                          uint8_t* out_alive) {
    *out_alive = static_cast<FakeVmObject*>(backend_handle)->alive;
    return DARTPLANT_OK;
}

DartPlantStatus FakePinGeneratedRoots(void* user_data, const DartPlantIsolateIdentity*,
                                      const uint64_t* raw_values, uint32_t value_count,
                                      void** out_root_lease) {
    if (raw_values == nullptr || value_count == 0 || out_root_lease == nullptr) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    auto* state = static_cast<FakeVmState*>(user_data);
    ++state->generated_pins;
    auto* lease = new FakeGeneratedRootLease;
    lease->values.assign(raw_values, raw_values + value_count);
    *out_root_lease = lease;
    return DARTPLANT_OK;
}

DartPlantStatus FakeGeneratedRootGet(void*, const DartPlantIsolateIdentity*, void* root_lease,
                                     uint32_t index, uint64_t* out_raw) {
    auto* lease = static_cast<FakeGeneratedRootLease*>(root_lease);
    if (lease == nullptr || out_raw == nullptr || index >= lease->values.size()) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    *out_raw = lease->values[index];
    return DARTPLANT_OK;
}

DartPlantStatus FakeGeneratedRootSet(void*, const DartPlantIsolateIdentity*, void* root_lease,
                                     uint32_t index, uint64_t raw) {
    auto* lease = static_cast<FakeGeneratedRootLease*>(root_lease);
    if (lease == nullptr || index >= lease->values.size()) return DARTPLANT_INVALID_ARGUMENT;
    lease->values[index] = raw;
    return DARTPLANT_OK;
}

DartPlantStatus FakeUnpinGeneratedRoots(void* user_data, const DartPlantIsolateIdentity*,
                                        void* root_lease, uint64_t* out_raw_values,
                                        uint32_t value_count) {
    auto* state = static_cast<FakeVmState*>(user_data);
    auto* lease = static_cast<FakeGeneratedRootLease*>(root_lease);
    if (lease == nullptr || out_raw_values == nullptr || value_count != lease->values.size()) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    ++state->generated_unpins;
    std::copy(lease->values.begin(), lease->values.end(), out_raw_values);
    delete lease;
    return DARTPLANT_OK;
}

DartPlantStatus FakeEnterGeneratedToNative(void* user_data, const DartPlantIsolateIdentity*,
                                           const DartPlantGeneratedTransitionFrame* frame,
                                           void* root_lease) {
    auto* state = static_cast<FakeVmState*>(user_data);
    if (frame == nullptr || frame->struct_size < sizeof(*frame) || root_lease == nullptr ||
        (frame->flags & DARTPLANT_GENERATED_TRANSITION_SYNTHETIC_EXIT_FRAME) == 0 ||
        frame->exit_frame == 0) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    ++state->generated_enters;
    state->last_transition = *frame;
    return DARTPLANT_OK;
}

DartPlantStatus FakeLeaveNativeToGenerated(void* user_data, const DartPlantIsolateIdentity*,
                                           const DartPlantGeneratedTransitionFrame* frame,
                                           void* root_lease) {
    auto* state = static_cast<FakeVmState*>(user_data);
    if (frame == nullptr || frame->struct_size < sizeof(*frame) || root_lease == nullptr) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (static_cast<FakeVmState*>(user_data)->fail_generated_leave) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    ++state->generated_leaves;
    state->last_transition = *frame;
    return DARTPLANT_OK;
}

DartPlantStatus FakeReadTypeArgumentsElement(void* user_data, const DartPlantIsolateIdentity*,
                                             uint64_t, uint32_t index, uint64_t* out_raw) {
    auto* state = static_cast<FakeVmState*>(user_data);
    if (state == nullptr || out_raw == nullptr || index >= state->type_arguments.size()) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    ++state->type_argument_reads;
    *out_raw = state->type_arguments[index];
    return DARTPLANT_OK;
}

DartPlantStatus FakeReadActiveException(void* user_data, const DartPlantIsolateIdentity*,
                                        uint64_t* out_raw) {
    auto* state = static_cast<FakeVmState*>(user_data);
    if (state == nullptr || out_raw == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    ++state->exception_reads;
    *out_raw = state->active_exception;
    return DARTPLANT_OK;
}

DartPlantStatus FakeReadActiveStacktrace(void* user_data, const DartPlantIsolateIdentity*,
                                         uint64_t* out_raw) {
    auto* state = static_cast<FakeVmState*>(user_data);
    if (state == nullptr || out_raw == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    ++state->stacktrace_reads;
    *out_raw = state->active_stacktrace;
    return DARTPLANT_OK;
}

DartPlantStatus FakeProveCapability(void* user_data, const DartPlantIsolateIdentity* isolate,
                                    const DartPlantVmCapabilityEvidence* evidence,
                                    DartPlantVmCapabilityProof* out_proof) {
    auto* state = static_cast<FakeVmState*>(user_data);
    if (state == nullptr || isolate == nullptr || out_proof == nullptr) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    ++state->capability_proofs;
    if (evidence != nullptr) state->capability_evidence.push_back(*evidence);
    if (state->proof_status != DARTPLANT_OK) return state->proof_status;
    out_proof->struct_size = sizeof(*out_proof);
    if (state->proof_capability_from_evidence && evidence != nullptr) {
        switch (evidence->kind) {
        case DARTPLANT_VM_EVIDENCE_FUNCTION_CODE:
            out_proof->capability = DARTPLANT_VM_CAP_FUNCTION_CODE_LAYOUT;
            break;
        case DARTPLANT_VM_EVIDENCE_AOT_ENTRY:
            out_proof->capability = DARTPLANT_VM_CAP_AOT_ENTRY_LAYOUT;
            break;
        case DARTPLANT_VM_EVIDENCE_ARGUMENTS_DESCRIPTOR:
            out_proof->capability = DARTPLANT_VM_CAP_ARGUMENTS_DESCRIPTOR_LAYOUT;
            break;
        case DARTPLANT_VM_EVIDENCE_FUNCTION_TYPE:
            out_proof->capability = DARTPLANT_VM_CAP_FUNCTION_TYPE_LAYOUT;
            break;
        case DARTPLANT_VM_EVIDENCE_CLOSURE_CALL:
            out_proof->capability = DARTPLANT_VM_CAP_CLOSURE_CALL_LAYOUT;
            break;
        case DARTPLANT_VM_EVIDENCE_INVOCATION_CALL_ABI:
            out_proof->capability = DARTPLANT_VM_CAP_INVOCATION_CALL_ABI;
            break;
        case DARTPLANT_VM_EVIDENCE_EXCEPTION_BRIDGE:
            out_proof->capability = DARTPLANT_VM_CAP_EXCEPTION_BRIDGE_LAYOUT;
            out_proof->resolved_target = reinterpret_cast<uintptr_t>(Replacement);
            break;
        }
    } else {
        out_proof->capability = state->proof_capability;
    }
    out_proof->profile_version = 1;
    out_proof->artifact_generation = state->proof_artifact_generation;
    out_proof->isolate_generation = state->proof_isolate_generation == 0
                                        ? isolate->generation
                                        : state->proof_isolate_generation;
    return DARTPLANT_OK;
}

DartPlantStatus FakeBeginLiveHeapObservation(void* user_data, const DartPlantIsolateIdentity*,
                                             uint64_t thread, void** out_lease) {
    auto* state = static_cast<FakeVmState*>(user_data);
    if (state == nullptr || thread == 0 || out_lease == nullptr) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    ++state->live_heap_observation_begins;
    state->observed_thread = thread;
    *out_lease = state;
    return DARTPLANT_OK;
}

DartPlantStatus FakeEndLiveHeapObservation(void* user_data, const DartPlantIsolateIdentity*,
                                           void* lease) {
    auto* state = static_cast<FakeVmState*>(user_data);
    if (state == nullptr || lease != state) return DARTPLANT_INVALID_ARGUMENT;
    ++state->live_heap_observation_ends;
    return DARTPLANT_OK;
}

void ObserveException(DartPlantInvocation* invocation, void*) {
    ++g_exception_observer_calls;
    DartPlantValue exception{};
    DartPlantValue stacktrace{};
    g_exception_object_status = dartplant_invocation_get_exception(invocation, &exception);
    g_exception_stacktrace_status = dartplant_invocation_get_stacktrace(invocation, &stacktrace);
    g_exception_object_raw = exception.raw;
    g_exception_stacktrace_raw = stacktrace.raw;
}

void ExceptionProbeEnter(DartPlantInvocation*, void*) { ++g_exception_probe_enter_calls; }

void ExceptionProbeLeave(DartPlantInvocation*, void*) { ++g_exception_probe_leave_calls; }

void OnEnter(DartPlantInvocation* invocation, void*) {
    g_last_invocation = invocation;
    ++g_enter_calls;
    g_enter_depth = dartplant_invocation_depth(invocation);
    DartPlantValue value{};
    if (dartplant_invocation_get_argument(invocation, 0, &value) == DARTPLANT_OK) {
        value.raw += 10;
        dartplant_invocation_set_argument(invocation, 0, &value);
    }
}

void OnLeave(DartPlantInvocation* invocation, void*) {
    g_last_invocation = invocation;
    ++g_leave_calls;
    g_leave_depth = dartplant_invocation_depth(invocation);
    DartPlantValue value{};
    if (dartplant_invocation_get_result(invocation, &value) == DARTPLANT_OK) {
        value.raw += 100;
        dartplant_invocation_set_result(invocation, &value);
    }
}

void CaptureWideReturnRegisters(DartPlantInvocation* invocation, void*) {
    dartplant_invocation_get_gp_register(invocation, 1, &g_leave_x1);
    dartplant_invocation_get_fp_register(invocation, 0, &g_leave_v0);
}

void SkipWithResult(DartPlantInvocation* invocation, void*) {
    g_last_invocation = invocation;
    const DartPlantValue value = {DARTPLANT_VALUE_RAW_WORD, 0, 77};
    dartplant_invocation_set_result(invocation, &value);
}

void CallOriginal(DartPlantInvocation* invocation, void*) {
    g_last_invocation = invocation;
    g_callback_status = dartplant_invocation_call_original(invocation);
}

void RetainObjectAndSkip(DartPlantInvocation* invocation, void* user_data) {
    (void) user_data;
    dartplant_invocation_retain_argument_object(invocation, 0, DARTPLANT_OBJECT_STRONG,
                                                &g_object_argument_handle);
    dartplant_invocation_set_result_object(invocation, g_object_argument_handle);
}

void OrderedEnter(DartPlantInvocation*, void* user_data) {
    g_callback_order.push_back(*static_cast<int*>(user_data));
}

void OrderedLeave(DartPlantInvocation*, void* user_data) {
    g_callback_order.push_back(-*static_cast<int*>(user_data));
}

void LateSharedEnter(DartPlantInvocation* invocation, void*) {
    ++g_late_shared_enter_calls;
    g_late_shared_identity_ambiguous = dartplant_invocation_identity_ambiguous(invocation);
    g_late_shared_verified_abi = dartplant_invocation_has_verified_abi(invocation);
    uint64_t raw = 0;
    g_late_shared_raw_status = dartplant_invocation_get_gp_register(invocation, 1, &raw);
    DartPlantValue value{};
    g_late_shared_typed_status = dartplant_invocation_get_argument(invocation, 0, &value);
}

void LateSharedLeave(DartPlantInvocation*, void*) { ++g_late_shared_leave_calls; }

void RecordRequestedIdentity(DartPlantInvocation* invocation, void*) {
    g_last_invocation = invocation;
    const DartPlantMethod* method = dartplant_invocation_requested_method(invocation);
    g_requested_functions.push_back(method == nullptr ? std::string()
                                                      : method->record.function_name);
    g_requested_identity_ambiguous.push_back(dartplant_invocation_identity_ambiguous(invocation));
    g_requested_alias_counts.push_back(dartplant_invocation_code_alias_count(invocation));
    const uint32_t known_alias_count = dartplant_invocation_known_code_alias_count(invocation);
    g_requested_known_alias_counts.push_back(known_alias_count);
    g_logical_method_present.push_back(dartplant_invocation_logical_method(invocation) != nullptr);
    std::vector<std::string> aliases;
    for (uint32_t index = 0; index < known_alias_count; ++index) {
        DartPlantMethodIdentityInfo alias{};
        alias.struct_size = sizeof(alias);
        if (dartplant_invocation_get_code_alias(invocation, index, &alias) == DARTPLANT_OK) {
            aliases.emplace_back(alias.function_name == nullptr ? "" : alias.function_name);
        }
    }
    g_known_alias_functions.push_back(std::move(aliases));
}

void RemoveSelfOnEnter(DartPlantInvocation*, void*) {
    dartplant_remove_listener(g_self_removing_listener);
}

void SelfRemovedLeave(DartPlantInvocation*, void*) { ++g_self_remove_leave_calls; }

int FakeHook(void* target, void*, void** backup) {
    *backup = target;
    return 0;
}

int FakeFailHook(void*, void*, void**) { return -1; }

int FakeUnhook(void*) {
    ++g_fake_unhook_calls;
    return 0;
}

int FakeFailUnhook(void*) {
    ++g_fake_unhook_calls;
    return g_fake_fail_unhook_enabled ? -1 : 0;
}

int BackendAUnhook(void*) {
    ++g_backend_a_unhook_calls;
    return 0;
}

int BackendBUnhook(void*) {
    ++g_backend_b_unhook_calls;
    return 0;
}

using TestHostHook = int (*)(void* target, void* replacement, void** backup);
using TestHostUnhook = int (*)(void* target);

struct TestHostBridge {
    TestHostHook hook = nullptr;
    TestHostUnhook unhook = nullptr;
};

int TestHostHookAdapter(void* user_data, void* target, void* replacement, void** backup) {
    const auto* bridge = static_cast<const TestHostBridge*>(user_data);
    return bridge == nullptr || bridge->hook == nullptr ? -1
                                                        : bridge->hook(target, replacement, backup);
}

int TestHostUnhookAdapter(void* user_data, void* target) {
    const auto* bridge = static_cast<const TestHostBridge*>(user_data);
    return bridge == nullptr || bridge->unhook == nullptr ? -1 : bridge->unhook(target);
}

struct BlockingPublicationHostState {
    std::atomic_bool replacement_published{false};
    std::atomic_bool allow_hook_return{false};
    std::atomic_bool hook_returned{false};
    std::atomic_bool backup_alive{false};
    std::atomic_int unhook_calls{0};
    void* replacement = nullptr;
};

struct StrictPublicationHostState {
    std::atomic_bool backup_ready{false};
    std::atomic_bool replacement_published{false};
    std::atomic_int unhook_calls{0};
};

int BlockingPublicationHook(void* user_data, void* target, void* replacement, void** backup) {
    auto* state = static_cast<BlockingPublicationHostState*>(user_data);
    if (state == nullptr || target == nullptr || replacement == nullptr || backup == nullptr) {
        return -1;
    }
    state->replacement = replacement;
    // Model Vector/Irena's legacy synchronous ABI: target becomes reachable
    // before hook() has returned the original trampoline to DartPlant.
    state->replacement_published.store(true, std::memory_order_release);
    while (!state->allow_hook_return.load(std::memory_order_acquire)) std::this_thread::yield();
    *backup = target;
    state->backup_alive.store(true, std::memory_order_release);
    state->hook_returned.store(true, std::memory_order_release);
    return 0;
}

int BlockingPublicationUnhook(void* user_data, void*) {
    auto* state = static_cast<BlockingPublicationHostState*>(user_data);
    if (state == nullptr) return -1;
    state->unhook_calls.fetch_add(1, std::memory_order_acq_rel);
    // Model a backend that immediately reclaims its relocated trampoline once
    // physical unhook succeeds. DartPlant must never route a stale gate there.
    state->backup_alive.store(false, std::memory_order_release);
    return 0;
}

int StrictFailureAfterPublicationHook(void*, void* target, void*,
                                      DartPlantHostHookTransaction* transaction) {
    if (target == nullptr || transaction == nullptr ||
        transaction->struct_size < sizeof(DartPlantHostHookTransaction) ||
        transaction->backup_ready == nullptr) {
        return DARTPLANT_HOST_HOOK_FAILED_NEVER_PUBLISHED;
    }
    // The strict contract publishes a callable backup first, makes replacement
    // reachable, restores target, then reports that stale replacement fetches
    // may still exist.
    transaction->backup_ready(transaction->user_data, target);
    return DARTPLANT_HOST_HOOK_FAILED_AFTER_PUBLISHED;
}

int StrictRecoveryRequiredHook(void*, void* target, void*,
                               DartPlantHostHookTransaction* transaction) {
    if (target == nullptr || transaction == nullptr ||
        transaction->struct_size < sizeof(DartPlantHostHookTransaction) ||
        transaction->backup_ready == nullptr) {
        return DARTPLANT_HOST_HOOK_FAILED_NEVER_PUBLISHED;
    }
    // The physical backend has committed a branch, failed both synchronization
    // and rollback, and retained its recovery ticket. Its replacement can
    // still be fetched; preserve the publication gate until host unhook.
    transaction->backup_ready(transaction->user_data, target);
    return DARTPLANT_HOST_HOOK_FAILED_RECOVERY_REQUIRED;
}

int StrictBrokenSuccessWithoutBackupHook(void*, void*, void*, DartPlantHostHookTransaction*) {
    // A faulty backend already returned success but did not provide a callable
    // original. The core must not trap or free a possibly published stub.
    return 0;
}

int StrictNeverPublishedHook(void*, void*, void*, DartPlantHostHookTransaction*) {
    return DARTPLANT_HOST_HOOK_FAILED_NEVER_PUBLISHED;
}

int StrictSuccessfulPublicationHook(void* user_data, void* target, void*,
                                    DartPlantHostHookTransaction* transaction) {
    auto* state = static_cast<StrictPublicationHostState*>(user_data);
    if (state == nullptr || target == nullptr || transaction == nullptr ||
        transaction->struct_size < sizeof(DartPlantHostHookTransaction) ||
        transaction->backup_ready == nullptr) {
        return DARTPLANT_HOST_HOOK_FAILED_NEVER_PUBLISHED;
    }
    transaction->backup_ready(transaction->user_data, target);
    state->backup_ready.store(true, std::memory_order_release);
    state->replacement_published.store(true, std::memory_order_release);
    return 0;
}

int StrictPublicationUnhook(void* user_data, void*) {
    auto* state = static_cast<StrictPublicationHostState*>(user_data);
    if (state == nullptr) return -1;
    state->unhook_calls.fetch_add(1, std::memory_order_acq_rel);
    return 0;
}

void InstallTestHost(TestHostHook hook, TestHostUnhook unhook) {
    // HostApi.user_data is borrowed for as long as hooks created from the
    // binding can exist. Keep these tiny test bridges process-lifetime so test
    // order cannot leave the current default binding pointing at stack data.
    auto* bridge = new TestHostBridge{.hook = hook, .unhook = unhook};
    const DartPlantHostApi api = {
        .struct_size = sizeof(DartPlantHostApi),
        .version = DARTPLANT_HOST_API_VERSION,
        .user_data = bridge,
        .hook = TestHostHookAdapter,
        .unhook = TestHostUnhookAdapter,
        .hook_with_publication = nullptr,
    };
    dartplant::InstallHostApi(&api);
}

void SeedSyntheticLiveFunctionIndex(DartPlantRuntime* runtime, const dartplant::ModuleImage& module,
                                    void* target) {
    EXPECT_TRUE(runtime != nullptr);
    dartplant::RuntimeProcess(runtime).modules = dartplant::EnumerateModules();
    dartplant::RuntimeEngine(runtime).retired = false;
    dartplant::RuntimeIsolateGroup(runtime).retired = false;
    dartplant::RuntimeIsolateGroup(runtime).app_module = module;
    dartplant::RuntimeEngine(runtime).module = module;
    dartplant::RuntimeEngine(runtime).incarnation_epoch = 1;
    dartplant::RuntimeIsolateGroup(runtime).incarnation_epoch = 1;
    dartplant::SetActiveProfileMatched(runtime, true);

    dartplant::FlutterSnapshotSource snapshot;
    snapshot.module_name = module.name;
    snapshot.module_path = module.path;
    snapshot.module_build_id = module.build_id;
    snapshot.snapshot_hash = "synthetic-live-index";
    snapshot.snapshot_features = "arm64 product compressed-pointers";
    snapshot.profile_name = "synthetic-live-index";
    snapshot.isolate_instructions_va = 0x1000;
    snapshot.isolate_instructions_runtime = reinterpret_cast<uintptr_t>(target);
    snapshot.isolate_instructions_size = 1;
    for (const auto& range : module.executable_ranges) {
        if (snapshot.isolate_instructions_runtime < range.start ||
            snapshot.isolate_instructions_runtime >= range.end) {
            continue;
        }
        snapshot.isolate_instructions_size =
            std::min<uint64_t>(0x100, range.end - snapshot.isolate_instructions_runtime);
        break;
    }
    dartplant::RuntimeIsolateGroup(runtime).snapshot = snapshot;
    std::string image_error;
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(runtime).image_set.SetRoot(
        module, snapshot, runtime->generation->load(std::memory_order_acquire), &image_error));
    dartplant::RuntimeIsolateGroup(runtime).image_set.BindOwnerEpochs(
        dartplant::RuntimeEngine(runtime).incarnation_epoch,
        dartplant::RuntimeIsolateGroup(runtime).incarnation_epoch);
    dartplant::RuntimeIsolateGroup(runtime).image_set.ActivateAll();
    const auto* root_image = dartplant::RuntimeIsolateGroup(runtime).image_set.Root();
    EXPECT_TRUE(root_image != nullptr);

    DartPlantLiveVmContext context{};
    context.struct_size = sizeof(context);
    dartplant::RuntimeIsolateGroup(runtime).live_vm_context = context;

    dartplant::SnapshotIndex index;
    index.module_name = module.name;
    index.module_path = module.path;
    index.build_id = module.build_id;
    index.snapshot_hash = "synthetic-live-index";
    index.dart_version = "test";
    index.profile_version = "synthetic-live-index";
    dartplant::SnapshotFunction function;
    function.runtime_image_id = root_image->id;
    function.runtime_image_incarnation_epoch = root_image->incarnation_epoch;
    function.engine_incarnation_epoch = root_image->engine_incarnation_epoch;
    function.isolate_group_incarnation_epoch = root_image->isolate_group_incarnation_epoch;
    function.runtime_generation = root_image->runtime_generation;
    function.loading_unit_id = 1;
    function.owner_class_id = 42;
    function.owner_function_index = 0;
    function.library_uri = "package:fixture/main.dart";
    function.class_name = "Fixture";
    function.function_name = "add";
    function.signature = "";
    function.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    function.code_size = 1;
    function.function_object = 0x1001;
    function.code_object = 0x2001;
    function.code_payload_start = reinterpret_cast<uintptr_t>(target);
    function.code_instructions_length = 1;
    function.runtime_entry = reinterpret_cast<uintptr_t>(target);
    function.code_entry = function.runtime_entry;
    function.entry_alias_count = 1;
    function.live = true;
    index.functions.push_back(std::move(function));
    DartPlantLiveVmFunctionInfo live_info{};
    live_info.struct_size = sizeof(live_info);
    live_info.entry_alias_count = 1;
    live_info.function = 0x1001;
    live_info.code = 0x2001;
    live_info.function_entry_point = reinterpret_cast<uintptr_t>(target);
    live_info.code_entry_point = reinterpret_cast<uintptr_t>(target);
    live_info.entry_va = 0x1000;
    live_info.code_section_va = 0x1000;
    live_info.code_size = 1;
    live_info.runtime_image_id = root_image->id;
    live_info.runtime_image_incarnation_epoch = root_image->incarnation_epoch;
    live_info.engine_incarnation_epoch = root_image->engine_incarnation_epoch;
    live_info.isolate_group_incarnation_epoch = root_image->isolate_group_incarnation_epoch;
    live_info.runtime_generation = root_image->runtime_generation;
    live_info.loading_unit_id = 1;
    live_info.owner_class_id = 42;
    live_info.owner_function_index = 0;
    live_info.entry_alias_counts[DARTPLANT_ENTRY_DEFAULT] = 1;
    live_info.entry_kind_mask = 0x01;
    std::snprintf(live_info.library_uri, sizeof(live_info.library_uri), "%s",
                  "package:fixture/main.dart");
    std::snprintf(live_info.class_name, sizeof(live_info.class_name), "%s", "Fixture");
    std::snprintf(live_info.function_name, sizeof(live_info.function_name), "%s", "add");
    index.live_function_infos.push_back(live_info);
    const std::array<dartplant::RuntimeImageId, 1> live_bindings = {root_image->id};
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(runtime).image_set.BindLiveEntries(live_bindings));
    dartplant::RuntimeIsolateGroup(runtime).live_snapshot_index = std::move(index);
    dartplant::RuntimeIsolateGroup(runtime).live_function_index_info.struct_size =
        sizeof(DartPlantLiveVmFunctionIndexInfo);
    dartplant::RuntimeIsolateGroup(runtime).live_function_index_info.function_count = 1;
    dartplant::RuntimeIsolateGroup(runtime).live_function_index_info.code_target_count = 1;
    dartplant::SetActiveRuntimeState(runtime, DARTPLANT_RUNTIME_READY);
}

void SeedSyntheticArtifactImage(DartPlantRuntime* runtime, const dartplant::ModuleImage& module,
                                void* target, const char* snapshot_hash) {
    EXPECT_TRUE(runtime != nullptr);
    dartplant::RuntimeProcess(runtime).modules = dartplant::EnumerateModules();
    dartplant::RuntimeEngine(runtime).retired = false;
    dartplant::RuntimeIsolateGroup(runtime).retired = false;
    dartplant::RuntimeIsolateGroup(runtime).app_module = module;
    dartplant::RuntimeEngine(runtime).module = module;
    dartplant::RuntimeEngine(runtime).incarnation_epoch = 1;
    dartplant::RuntimeIsolateGroup(runtime).incarnation_epoch = 1;
    dartplant::SetActiveProfileMatched(runtime, true);

    dartplant::FlutterSnapshotSource snapshot;
    snapshot.module_name = module.name;
    snapshot.module_path = module.path;
    snapshot.module_build_id = module.build_id;
    snapshot.snapshot_hash = snapshot_hash;
    snapshot.snapshot_features = "arm64 product compressed-pointers";
    snapshot.profile_name = "synthetic-artifact-index";
    snapshot.isolate_instructions_va = 0x1000;
    snapshot.isolate_instructions_runtime = reinterpret_cast<uintptr_t>(target);
    snapshot.isolate_instructions_size = 1;
    for (const auto& range : module.executable_ranges) {
        if (snapshot.isolate_instructions_runtime < range.start ||
            snapshot.isolate_instructions_runtime >= range.end) {
            continue;
        }
        snapshot.isolate_instructions_size =
            std::min<uint64_t>(0x100, range.end - snapshot.isolate_instructions_runtime);
        break;
    }
    dartplant::RuntimeIsolateGroup(runtime).snapshot = snapshot;
    std::string image_error;
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(runtime).image_set.SetRoot(
        module, snapshot, runtime->generation->load(std::memory_order_acquire), &image_error));
    dartplant::RuntimeIsolateGroup(runtime).image_set.BindOwnerEpochs(
        dartplant::RuntimeEngine(runtime).incarnation_epoch,
        dartplant::RuntimeIsolateGroup(runtime).incarnation_epoch);
    dartplant::RuntimeIsolateGroup(runtime).image_set.ActivateAll();
    dartplant::SetActiveRuntimeState(runtime, DARTPLANT_RUNTIME_IMAGES_READY);
}

}  // namespace

TEST_CASE(FunctionHandlesShareEntryTargetByEntry) {
    dartplant::DartEntryTargetRegistry registry;
    auto first_target = registry.GetOrCreate(0x123456, 76, 0x7300000011, 2);
    auto second_target = registry.GetOrCreate(0x123456, 76, 0x7300000011, 2);
    EXPECT_TRUE(first_target != nullptr);
    EXPECT_TRUE(first_target == second_target);

    dartplant::DartMethodIdentity first_identity = {
        .library_uri = "package:fixture/main.dart",
        .class_name = "Global",
        .function_name = "instrumentedAdd",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    dartplant::DartMethodIdentity second_identity = {
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "addInt",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    first_target->AddAlias(first_identity);
    second_target->AddAlias(second_identity);

    auto first_function = std::make_shared<dartplant::DartFunctionHandle>();
    first_function->identity = first_identity;
    first_function->function_object = 0x7300001011;
    first_function->code_object = 0x7300000011;
    first_function->source = dartplant::DartFunctionSource::kLiveVm;
    first_function->code_target = first_target;

    auto second_function = std::make_shared<dartplant::DartFunctionHandle>();
    second_function->identity = second_identity;
    second_function->function_object = 0x7300002011;
    second_function->code_object = 0x7300000011;
    second_function->source = dartplant::DartFunctionSource::kLiveVm;
    second_function->code_target = second_target;

    EXPECT_TRUE(first_function->code_target == second_function->code_target);
    EXPECT_TRUE(first_target->IsShared());
    EXPECT_EQ(2U, first_target->KnownAliasCount());
    EXPECT_TRUE(first_target->HasAlias(first_identity));
    EXPECT_TRUE(first_target->HasAlias(second_identity));

    DartPlantHook hook{};
    hook.code_target = first_target;
    first_target->BindHookRecord(&hook);
    EXPECT_TRUE(hook.code_target == first_function->code_target);
    EXPECT_TRUE(first_target->HookRecord() == &hook);
    first_target->UnbindHookRecord(&hook);
    EXPECT_TRUE(first_target->HookRecord() == nullptr);
}

TEST_CASE(EntryTargetRegistrySeparatesIdenticalAddressesAcrossRuntimeImages) {
    dartplant::DartEntryTargetRegistry registry;
    auto root = registry.GetOrCreate(0x123456, 64, 0x1001, 1, DARTPLANT_CODE_IDENTITY_UNIQUE,
                                     0x123400, 0x96, 1);
    auto deferred = registry.GetOrCreate(0x123456, 64, 0x2001, 1, DARTPLANT_CODE_IDENTITY_UNIQUE,
                                         0x123400, 0x96, 2);
    auto root_again = registry.GetOrCreate(0x123456, 64, 0x1001, 1, DARTPLANT_CODE_IDENTITY_UNIQUE,
                                           0x123400, 0x96, 1);
    EXPECT_TRUE(root != nullptr);
    EXPECT_TRUE(deferred != nullptr);
    EXPECT_TRUE(root != deferred);
    EXPECT_TRUE(root == root_again);
    EXPECT_EQ(1U, root->image_id);
    EXPECT_EQ(2U, deferred->image_id);
    EXPECT_TRUE(root->payload != nullptr);
    EXPECT_TRUE(deferred->payload != nullptr);
    EXPECT_TRUE(root->payload != deferred->payload);
    EXPECT_EQ(1U, root->payload->image_id);
    EXPECT_EQ(2U, deferred->payload->image_id);
}

TEST_CASE(SharedCodeCallbacksFailClosedAndExposeRequestedIdentity) {
    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = reinterpret_cast<uintptr_t>(Replacement);
    target->entry = reinterpret_cast<uintptr_t>(Replacement);
    target->code_size = 16;
    target->reported_alias_count = 2;

    auto first_function = std::make_shared<dartplant::DartFunctionHandle>();
    first_function->identity = {
        .library_uri = "package:fixture/main.dart",
        .class_name = "Global",
        .function_name = "instrumentedAdd",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    first_function->source = dartplant::DartFunctionSource::kSynthetic;
    first_function->code_target = target;
    auto second_function = std::make_shared<dartplant::DartFunctionHandle>();
    second_function->identity = {
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "addInt",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    second_function->source = dartplant::DartFunctionSource::kSynthetic;
    second_function->code_target = target;
    target->AddAlias(first_function->identity);
    target->AddAlias(second_function->identity);

    DartPlantMethod first{};
    first.record.function_name = "instrumentedAdd";
    first.function = first_function;
    DartPlantMethod second{};
    second.record.function_name = "addInt";
    second.function = second_function;

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT |
                    DARTPLANT_PROFILE_TAGGED_GP_ARGUMENTS | DARTPLANT_PROFILE_TAGGED_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.shared_code_opt_in = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = target;
    hook.method_storage = std::make_unique<DartPlantMethod>(first);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);

    DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = RecordRequestedIdentity,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* rejected = nullptr;
    EXPECT_EQ(DARTPLANT_SHARED_CODE_ENTRY,
              dartplant::AddCallbackListener(&hook, &first, options, 0, &rejected));
    EXPECT_TRUE(rejected == nullptr);

    options.flags = DARTPLANT_HOOK_ALLOW_SHARED_CODE;
    DartPlantListener* first_listener = nullptr;
    DartPlantListener* second_listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(&hook, &first, options, 0, &first_listener));
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(&hook, &second, options, 0, &second_listener));

    g_requested_functions.clear();
    g_requested_identity_ambiguous.clear();
    g_requested_alias_counts.clear();
    g_requested_known_alias_counts.clear();
    g_logical_method_present.clear();
    g_known_alias_functions.clear();
    DartPlantArm64Context context{};
    const auto enter = dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_EQ(reinterpret_cast<void*>(Replacement), enter.original);
    EXPECT_EQ(2U, g_requested_functions.size());
    EXPECT_EQ(std::string("instrumentedAdd"), g_requested_functions[0]);
    EXPECT_EQ(std::string("addInt"), g_requested_functions[1]);
    EXPECT_EQ(1U, static_cast<uint32_t>(g_requested_identity_ambiguous[0]));
    EXPECT_EQ(1U, static_cast<uint32_t>(g_requested_identity_ambiguous[1]));
    EXPECT_EQ(2U, g_requested_alias_counts[0]);
    EXPECT_EQ(2U, g_requested_alias_counts[1]);
    EXPECT_EQ(2U, g_requested_known_alias_counts[0]);
    EXPECT_EQ(2U, g_requested_known_alias_counts[1]);
    EXPECT_EQ(0U, static_cast<uint32_t>(g_logical_method_present[0]));
    EXPECT_EQ(0U, static_cast<uint32_t>(g_logical_method_present[1]));
    EXPECT_EQ(2U, g_known_alias_functions[0].size());
    EXPECT_EQ(std::string("instrumentedAdd"), g_known_alias_functions[0][0]);
    EXPECT_EQ(std::string("addInt"), g_known_alias_functions[0][1]);
    EXPECT_EQ(2U, g_known_alias_functions[1].size());
    EXPECT_EQ(std::string("instrumentedAdd"), g_known_alias_functions[1][0]);
    EXPECT_EQ(std::string("addInt"), g_known_alias_functions[1][1]);
    EXPECT_EQ(reinterpret_cast<uintptr_t>(Replacement),
              dartplant_invocation_code_target_address(g_last_invocation));
    dartplant_arm64_dispatch_leave_from_tls(0, 0, 0);

    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(first_listener));
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(second_listener));
    dartplant_release_listener(first_listener);
    dartplant_release_listener(second_listener);
}

TEST_CASE(SharedCodeExceptionCallbacksExposeCurrentListenerIdentity) {
    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = reinterpret_cast<uintptr_t>(Replacement);
    target->entry = reinterpret_cast<uintptr_t>(Replacement);
    target->code_size = 16;
    target->reported_alias_count = 2;

    auto first_function = std::make_shared<dartplant::DartFunctionHandle>();
    first_function->identity = {
        .library_uri = "package:fixture/main.dart",
        .class_name = "Global",
        .function_name = "instrumentedAdd",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    first_function->source = dartplant::DartFunctionSource::kSynthetic;
    first_function->code_target = target;
    auto second_function = std::make_shared<dartplant::DartFunctionHandle>();
    second_function->identity = {
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "addInt",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    second_function->source = dartplant::DartFunctionSource::kSynthetic;
    second_function->code_target = target;
    target->AddAlias(first_function->identity);
    target->AddAlias(second_function->identity);

    DartPlantMethod first{};
    first.record.function_name = "instrumentedAdd";
    first.function = first_function;
    DartPlantMethod second{};
    second.record.function_name = "addInt";
    second.function = second_function;

    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.shared_code_opt_in = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = target;
    hook.method_storage = std::make_unique<DartPlantMethod>(first);
    hook.backup = reinterpret_cast<void*>(Replacement);

    DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = DARTPLANT_HOOK_ALLOW_SHARED_CODE,
        .on_enter = ExceptionProbeEnter,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* first_listener = nullptr;
    DartPlantListener* second_listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(&hook, &first, options, 0, &first_listener));
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(&hook, &second, options, 0, &second_listener));
    first_listener->record->on_exception.store(RecordRequestedIdentity, std::memory_order_release);
    second_listener->record->on_exception.store(RecordRequestedIdentity, std::memory_order_release);

    g_requested_functions.clear();
    DartPlantArm64Context context{};
    context.x[15] = 0x1000;
    context.x[29] = 0x2000;
    const auto enter = dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_EQ(reinterpret_cast<void*>(Replacement), enter.original);
    dartplant_arm64_dispatch_exception_unwind(0x1100, 0x2000);

    EXPECT_EQ(2U, g_requested_functions.size());
    EXPECT_EQ(std::string("addInt"), g_requested_functions[0]);
    EXPECT_EQ(std::string("instrumentedAdd"), g_requested_functions[1]);
    EXPECT_EQ(0ULL, hook.in_flight);

    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(first_listener));
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(second_listener));
    dartplant_release_listener(first_listener);
    dartplant_release_listener(second_listener);
}

TEST_CASE(RuntimeProfileStartsConservative) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    EXPECT_EQ(sizeof(DartPlantRuntimeProfile), profile.struct_size);
    EXPECT_EQ(1U, profile.profile_version);
    EXPECT_EQ(8U, profile.pointer_size);
    EXPECT_EQ(0U, profile.flags);
    EXPECT_EQ(std::string("libapp.so"), std::string(profile.app_module_name));
}

TEST_CASE(VmAdapterOwnsOpaqueObjectLifetime) {
    FakeVmState state{};
    const DartPlantVmAdapterCallbacks callbacks = {
        .struct_size = sizeof(DartPlantVmAdapterCallbacks),
        .adapter_version = 1,
        .enter_isolate = FakeEnter,
        .leave_isolate = FakeLeave,
        .enter_scope = FakeEnterScope,
        .leave_scope = FakeLeaveScope,
        .retain_object = FakeRetain,
        .release_object = FakeRelease,
        .object_kind = FakeKind,
        .object_to_raw = FakeRaw,
        .object_is_alive = FakeAlive,
        .pin_generated_roots = FakePinGeneratedRoots,
        .generated_root_get = FakeGeneratedRootGet,
        .generated_root_set = FakeGeneratedRootSet,
        .unpin_generated_roots = FakeUnpinGeneratedRoots,
        .enter_generated_to_native = FakeEnterGeneratedToNative,
        .leave_native_to_generated = FakeLeaveNativeToGenerated,
        .read_active_exception = nullptr,
        .read_active_stacktrace = nullptr,
        .read_type_arguments_element = nullptr,
        .prove_capability = nullptr,
        .begin_live_heap_observation = nullptr,
        .end_live_heap_observation = nullptr,
        .prove_receiver_type = nullptr,
        .prove_receiver_subtype = nullptr,
    };
    DartPlantVmAdapter* adapter = nullptr;
    DartPlantObjectHandle* handle = nullptr;
    const DartPlantIsolateIdentity isolate = {1, 2, 3};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_VM_SCOPE_REQUIRED,
              dartplant_object_retain(adapter, 0x101, DARTPLANT_OBJECT_STRONG, &handle));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(adapter));
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_object_retain(adapter, 0x101, DARTPLANT_OBJECT_STRONG, &handle));
    EXPECT_EQ(1, state.retains);
    uint64_t raw = 0;
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_to_raw(handle, &raw));
    EXPECT_EQ(0x101ULL, raw);
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, dartplant_vm_adapter_destroy(adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(handle));
    EXPECT_EQ(1, state.releases);
    EXPECT_EQ(DARTPLANT_OBJECT_HANDLE_INVALID, dartplant_object_is_alive(handle, nullptr));
    EXPECT_EQ(DARTPLANT_OBJECT_HANDLE_INVALID, dartplant_object_to_raw(handle, &raw));
    EXPECT_EQ(DARTPLANT_OBJECT_HANDLE_INVALID, dartplant_object_release(handle));
    EXPECT_EQ(1, state.releases);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(adapter));
    EXPECT_EQ(1, state.scope_enters);
    EXPECT_EQ(1, state.scope_leaves);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(VmAdapterGeneratedCallbackBridgePinsRootsAcrossSafepointTransition) {
    FakeVmState state{};
    DartPlantVmAdapterCallbacks callbacks{};
    callbacks.struct_size = sizeof(callbacks);
    callbacks.adapter_version = 3;
    callbacks.enter_isolate = FakeEnter;
    callbacks.leave_isolate = FakeLeave;
    callbacks.enter_scope = FakeEnterScope;
    callbacks.leave_scope = FakeLeaveScope;
    callbacks.retain_object = FakeRetain;
    callbacks.release_object = FakeRelease;
    callbacks.object_kind = FakeKind;
    callbacks.object_to_raw = FakeRaw;
    callbacks.object_is_alive = FakeAlive;
    callbacks.pin_generated_roots = FakePinGeneratedRoots;
    callbacks.generated_root_get = FakeGeneratedRootGet;
    callbacks.generated_root_set = FakeGeneratedRootSet;
    callbacks.unpin_generated_roots = FakeUnpinGeneratedRoots;
    callbacks.enter_generated_to_native = FakeEnterGeneratedToNative;
    callbacks.leave_native_to_generated = FakeLeaveNativeToGenerated;

    DartPlantVmAdapter* adapter = nullptr;
    const DartPlantIsolateIdentity isolate = {31, 32, 33};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    EXPECT_TRUE(dartplant::VmAdapterSupportsGeneratedRootBridge(adapter));
    EXPECT_TRUE(dartplant::VmAdapterSupportsGeneratedCallbackBridge(adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));

    const uint64_t roots[] = {0x101, 0x201};
    void* lease = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterPinGeneratedRoots(adapter, roots, 2, &lease));
    EXPECT_TRUE(lease != nullptr);
    EXPECT_EQ(1, state.generated_pins);

    DartPlantGeneratedTransitionFrame frame = {
        .struct_size = sizeof(frame),
        .flags = DARTPLANT_GENERATED_TRANSITION_SYNTHETIC_EXIT_FRAME,
        .thread = 0x1000,
        .dart_sp = 0x2000,
        .exit_frame = 0x1ff0,
        .caller_fp = 0x3000,
        .caller_lr = 0x4000,
    };
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterEnterGeneratedToNative(adapter, &frame, lease));
    EXPECT_EQ(1, state.generated_enters);
    EXPECT_EQ(frame.thread, state.last_transition.thread);
    EXPECT_EQ(frame.dart_sp, state.last_transition.dart_sp);

    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(adapter));
    uint64_t relocated = 0;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterGeneratedRootGet(adapter, lease, 0, &relocated));
    EXPECT_EQ(0x101ULL, relocated);
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterGeneratedRootSet(adapter, lease, 1, 0x301));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(adapter));
    state.fail_generated_leave = true;
    EXPECT_EQ(DARTPLANT_VM_BRIDGE_UNAVAILABLE,
              dartplant::VmAdapterLeaveNativeToGenerated(adapter, &frame, lease));
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, dartplant_vm_adapter_destroy(adapter));
    state.fail_generated_leave = false;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterLeaveNativeToGenerated(adapter, &frame, lease));
    EXPECT_EQ(1, state.generated_leaves);

    uint64_t refreshed[2] = {};
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterUnpinGeneratedRoots(adapter, lease, refreshed, 2));
    EXPECT_EQ(1, state.generated_unpins);
    EXPECT_EQ(0x101ULL, refreshed[0]);
    EXPECT_EQ(0x301ULL, refreshed[1]);

    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(VmAdapterQuiescenceLetsAdmittedGeneratedTransitionDrain) {
    FakeVmState state{};
    DartPlantVmAdapterCallbacks callbacks{};
    callbacks.struct_size = sizeof(callbacks);
    callbacks.adapter_version = 3;
    callbacks.enter_isolate = FakeEnter;
    callbacks.leave_isolate = FakeLeave;
    callbacks.enter_scope = FakeEnterScope;
    callbacks.leave_scope = FakeLeaveScope;
    callbacks.retain_object = FakeRetain;
    callbacks.release_object = FakeRelease;
    callbacks.object_kind = FakeKind;
    callbacks.object_to_raw = FakeRaw;
    callbacks.object_is_alive = FakeAlive;
    callbacks.pin_generated_roots = FakePinGeneratedRoots;
    callbacks.generated_root_get = FakeGeneratedRootGet;
    callbacks.generated_root_set = FakeGeneratedRootSet;
    callbacks.unpin_generated_roots = FakeUnpinGeneratedRoots;
    callbacks.enter_generated_to_native = FakeEnterGeneratedToNative;
    callbacks.leave_native_to_generated = FakeLeaveNativeToGenerated;

    DartPlantVmAdapter* adapter = nullptr;
    const DartPlantIsolateIdentity isolate = {61, 62, 63};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));

    const uint64_t roots[] = {0x101};
    void* lease = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterPinGeneratedRoots(adapter, roots, 1, &lease));
    DartPlantGeneratedTransitionFrame frame = {
        .struct_size = sizeof(frame),
        .flags = DARTPLANT_GENERATED_TRANSITION_SYNTHETIC_EXIT_FRAME,
        .thread = 0x1000,
        .dart_sp = 0x2000,
        .exit_frame = 0x1ff0,
        .caller_fp = 0x3000,
        .caller_lr = 0x4000,
    };
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterEnterGeneratedToNative(adapter, &frame, lease));

    dartplant::VmAdapterCloseAdmission(adapter);
    EXPECT_FALSE(dartplant::VmAdapterAdmissionOpen(adapter));
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, dartplant::VmAdapterCheckQuiescent(adapter));
    // The transition itself is the admission token for an already-entered Dart
    // callback. It must still be able to create/leave its scope while drain is
    // in progress; unrelated new scope entries remain closed after it exits.
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(adapter));
    DartPlantObjectHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_object_retain(adapter, 0x101, DARTPLANT_OBJECT_STRONG, &handle));
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(handle));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterLeaveNativeToGenerated(adapter, &frame, lease));
    uint64_t refreshed = 0;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterUnpinGeneratedRoots(adapter, lease, &refreshed, 1));
    EXPECT_EQ(0x101ULL, refreshed);
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterCheckQuiescent(adapter));
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, dartplant_vm_enter_scope(adapter));

    dartplant::VmAdapterOpenAdmission(adapter);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(VmAdapterDetachAndActiveObjectReadsRequireIdleGeneratedState) {
    FakeVmState state{};
    DartPlantVmAdapterCallbacks callbacks{};
    callbacks.struct_size = sizeof(callbacks);
    callbacks.adapter_version = 3;
    callbacks.enter_isolate = FakeEnter;
    callbacks.leave_isolate = FakeLeave;
    callbacks.enter_scope = FakeEnterScope;
    callbacks.leave_scope = FakeLeaveScope;
    callbacks.retain_object = FakeRetain;
    callbacks.release_object = FakeRelease;
    callbacks.object_kind = FakeKind;
    callbacks.object_to_raw = FakeRaw;
    callbacks.object_is_alive = FakeAlive;
    callbacks.pin_generated_roots = FakePinGeneratedRoots;
    callbacks.generated_root_get = FakeGeneratedRootGet;
    callbacks.generated_root_set = FakeGeneratedRootSet;
    callbacks.unpin_generated_roots = FakeUnpinGeneratedRoots;
    callbacks.enter_generated_to_native = FakeEnterGeneratedToNative;
    callbacks.leave_native_to_generated = FakeLeaveNativeToGenerated;
    callbacks.read_active_exception = FakeReadActiveException;
    callbacks.read_active_stacktrace = FakeReadActiveStacktrace;

    DartPlantVmAdapter* adapter = nullptr;
    const DartPlantIsolateIdentity isolate = {41, 42, 43};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));
    dartplant::VmAdapterRetainHook(adapter);
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    dartplant::VmAdapterReleaseHook(adapter);

    const uint64_t roots[] = {0};
    void* lease = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterPinGeneratedRoots(adapter, roots, 1, &lease));
    uint64_t raw = 0;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterReadActiveException(adapter, &raw));
    EXPECT_EQ(state.active_exception, raw);
    DartPlantGeneratedTransitionFrame frame = {
        .struct_size = sizeof(frame),
        .flags = DARTPLANT_GENERATED_TRANSITION_SYNTHETIC_EXIT_FRAME,
        .thread = 0x1000,
        .dart_sp = 0x2000,
        .exit_frame = 0x1ff0,
        .caller_fp = 0x3000,
        .caller_lr = 0x4000,
    };
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterEnterGeneratedToNative(adapter, &frame, lease));
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, dartplant::VmAdapterReadActiveException(adapter, &raw));
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterLeaveNativeToGenerated(adapter, &frame, lease));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(adapter));
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, dartplant::VmAdapterReadActiveException(adapter, &raw));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(adapter));
    uint64_t refreshed = 0;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterUnpinGeneratedRoots(adapter, lease, &refreshed, 1));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(TypeArgumentsElementsAreCapturedBeforeSafepointAndReadFromRoots) {
    FakeVmState state{};
    DartPlantVmAdapterCallbacks callbacks{};
    callbacks.struct_size = sizeof(callbacks);
    callbacks.adapter_version = 3;
    callbacks.enter_isolate = FakeEnter;
    callbacks.leave_isolate = FakeLeave;
    callbacks.enter_scope = FakeEnterScope;
    callbacks.leave_scope = FakeLeaveScope;
    callbacks.retain_object = FakeRetain;
    callbacks.release_object = FakeRelease;
    callbacks.object_kind = FakeKind;
    callbacks.object_to_raw = FakeRaw;
    callbacks.object_is_alive = FakeAlive;
    callbacks.pin_generated_roots = FakePinGeneratedRoots;
    callbacks.generated_root_get = FakeGeneratedRootGet;
    callbacks.generated_root_set = FakeGeneratedRootSet;
    callbacks.unpin_generated_roots = FakeUnpinGeneratedRoots;
    callbacks.enter_generated_to_native = FakeEnterGeneratedToNative;
    callbacks.leave_native_to_generated = FakeLeaveNativeToGenerated;
    callbacks.read_type_arguments_element = FakeReadTypeArgumentsElement;

    DartPlantVmAdapter* adapter = nullptr;
    const DartPlantIsolateIdentity isolate = {41, 42, 43};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));
    EXPECT_TRUE(dartplant::VmAdapterSupportsTypeArgumentsElementRead(adapter));

    uint64_t captured = 0;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::VmAdapterReadTypeArgumentsElementGenerated(adapter, 0x801, 1, &captured));
    EXPECT_EQ(0xa01ULL, captured);
    EXPECT_EQ(1, state.type_argument_reads);

    const uint64_t roots[] = {0x801, state.type_arguments[0], state.type_arguments[1]};
    void* lease = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterPinGeneratedRoots(adapter, roots, 3, &lease));
    DartPlantGeneratedTransitionFrame frame = {
        .struct_size = sizeof(frame),
        .flags = DARTPLANT_GENERATED_TRANSITION_SYNTHETIC_EXIT_FRAME,
        .thread = 0x1000,
        .dart_sp = 0x2000,
        .exit_frame = 0x1ff0,
        .caller_fp = 0x3000,
        .caller_lr = 0x4000,
    };
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterEnterGeneratedToNative(adapter, &frame, lease));
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY,
              dartplant::VmAdapterReadTypeArgumentsElementGenerated(adapter, 0x801, 0, &captured));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(adapter));

    DartPlantInvocation invocation{};
    invocation.phase = DARTPLANT_INVOCATION_ENTER;
    invocation.vm_adapter = adapter;
    invocation.vm_scope_entered = true;
    invocation.generated_vm_bridge_active = true;
    invocation.generated_root_lease = lease;
    invocation.closure_type_argument_root_base = 1;
    invocation.closure_type_argument_root_count = 2;

    DartPlantValue value{};
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_closure_type_argument(&invocation, 0, &value));
    EXPECT_EQ(DARTPLANT_VALUE_HEAP_OBJECT, value.kind);
    EXPECT_EQ(0x901ULL, value.raw);
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterGeneratedRootSet(adapter, lease, 2, 0xd01));
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_closure_type_argument(&invocation, 1, &value));
    EXPECT_EQ(0xd01ULL, value.raw);
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT,
              dartplant_invocation_get_closure_type_argument(&invocation, 2, &value));

    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(adapter));
    invocation.vm_scope_entered = false;
    invocation.generated_vm_bridge_active = false;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterLeaveNativeToGenerated(adapter, &frame, lease));
    uint64_t refreshed[3] = {};
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterUnpinGeneratedRoots(adapter, lease, refreshed, 3));
    EXPECT_EQ(0xd01ULL, refreshed[2]);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(VmAdapterOldPrefixDoesNotPretendToSupportGeneratedCallbacks) {
    FakeVmState state{};
    DartPlantVmAdapterCallbacks callbacks{};
    callbacks.struct_size = offsetof(DartPlantVmAdapterCallbacks, pin_generated_roots);
    callbacks.adapter_version = 1;
    callbacks.enter_isolate = FakeEnter;
    callbacks.leave_isolate = FakeLeave;
    callbacks.enter_scope = FakeEnterScope;
    callbacks.leave_scope = FakeLeaveScope;
    callbacks.retain_object = FakeRetain;
    callbacks.release_object = FakeRelease;
    callbacks.object_kind = FakeKind;
    callbacks.object_to_raw = FakeRaw;
    callbacks.object_is_alive = FakeAlive;
    // Deliberately populate fields beyond struct_size. dartplant_vm_adapter_create
    // must not read/copy them from an old caller ABI.
    callbacks.pin_generated_roots = FakePinGeneratedRoots;
    callbacks.generated_root_get = FakeGeneratedRootGet;
    callbacks.generated_root_set = FakeGeneratedRootSet;
    callbacks.unpin_generated_roots = FakeUnpinGeneratedRoots;
    callbacks.enter_generated_to_native = FakeEnterGeneratedToNative;
    callbacks.leave_native_to_generated = FakeLeaveNativeToGenerated;

    DartPlantVmAdapter* adapter = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    EXPECT_FALSE(dartplant::VmAdapterSupportsGeneratedRootBridge(adapter));
    EXPECT_FALSE(dartplant::VmAdapterSupportsGeneratedCallbackBridge(adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(VmAdapterV3PrefixDoesNotReadFutureTypeArgumentsCallback) {
    FakeVmState state{};
    DartPlantVmAdapterCallbacks callbacks{};
    callbacks.struct_size = offsetof(DartPlantVmAdapterCallbacks, read_type_arguments_element);
    callbacks.adapter_version = 3;
    callbacks.enter_isolate = FakeEnter;
    callbacks.leave_isolate = FakeLeave;
    callbacks.enter_scope = FakeEnterScope;
    callbacks.leave_scope = FakeLeaveScope;
    callbacks.retain_object = FakeRetain;
    callbacks.release_object = FakeRelease;
    callbacks.object_kind = FakeKind;
    callbacks.object_to_raw = FakeRaw;
    callbacks.object_is_alive = FakeAlive;
    callbacks.pin_generated_roots = FakePinGeneratedRoots;
    callbacks.generated_root_get = FakeGeneratedRootGet;
    callbacks.generated_root_set = FakeGeneratedRootSet;
    callbacks.unpin_generated_roots = FakeUnpinGeneratedRoots;
    callbacks.enter_generated_to_native = FakeEnterGeneratedToNative;
    callbacks.leave_native_to_generated = FakeLeaveNativeToGenerated;
    callbacks.read_active_exception = FakeReadActiveException;
    callbacks.read_active_stacktrace = FakeReadActiveStacktrace;
    // Deliberately populate the first field beyond struct_size. Creation must
    // preserve the old V3 prefix and zero this future capability.
    callbacks.read_type_arguments_element = FakeReadTypeArgumentsElement;

    DartPlantVmAdapter* adapter = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    EXPECT_TRUE(dartplant::VmAdapterSupportsGeneratedCallbackBridge(adapter));
    EXPECT_FALSE(dartplant::VmAdapterSupportsTypeArgumentsElementRead(adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(VmAdapterV4RequiresAndValidatesCapabilityProofBridge) {
    FakeVmState state{};
    DartPlantVmAdapterCallbacks callbacks{};
    callbacks.struct_size = sizeof(callbacks);
    callbacks.adapter_version = 4;
    callbacks.enter_isolate = FakeEnter;
    callbacks.leave_isolate = FakeLeave;
    callbacks.enter_scope = FakeEnterScope;
    callbacks.leave_scope = FakeLeaveScope;
    callbacks.retain_object = FakeRetain;
    callbacks.release_object = FakeRelease;
    callbacks.object_kind = FakeKind;
    callbacks.object_to_raw = FakeRaw;
    callbacks.object_is_alive = FakeAlive;

    DartPlantVmAdapter* adapter = nullptr;
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT,
              dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    callbacks.prove_capability = FakeProveCapability;
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    const DartPlantIsolateIdentity isolate = {31, 32, 33};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));

    DartPlantVmCapabilityEvidence evidence{};
    evidence.struct_size = sizeof(evidence);
    evidence.kind = DARTPLANT_VM_EVIDENCE_FUNCTION_CODE;
    DartPlantVmCapabilityProof proof{};
    proof.struct_size = sizeof(proof);
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterProveCapability(adapter, evidence, &proof));
    EXPECT_EQ(1, state.capability_proofs);
    EXPECT_EQ(DARTPLANT_VM_CAP_FUNCTION_CODE_LAYOUT, proof.capability);
    EXPECT_EQ(7ULL, proof.artifact_generation);
    EXPECT_EQ(33ULL, proof.isolate_generation);
    DartPlantVmCapabilityProof bound{};
    bound.struct_size = sizeof(bound);
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterGetCapabilityBinding(
                                adapter, DARTPLANT_VM_CAP_FUNCTION_CODE_LAYOUT, &bound));
    EXPECT_EQ(proof.profile_version, bound.profile_version);
    EXPECT_EQ(proof.artifact_generation, bound.artifact_generation);
    dartplant::VmAdapterInvalidateAbiBinding(adapter);
    bound.struct_size = sizeof(bound);
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant::VmAdapterGetCapabilityBinding(
                  adapter, DARTPLANT_VM_CAP_FUNCTION_CODE_LAYOUT, &bound));
    proof.struct_size = sizeof(proof);
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterProveCapability(adapter, evidence, &proof));

    state.proof_status = DARTPLANT_VM_ADAPTER_BUSY;
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY,
              dartplant::VmAdapterProveCapability(adapter, evidence, &proof));
    state.proof_status = DARTPLANT_OK;
    state.proof_isolate_generation = 34;
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant::VmAdapterProveCapability(adapter, evidence, &proof));
    state.proof_isolate_generation = 0;
    state.proof_capability = DARTPLANT_VM_CAP_AOT_ENTRY_LAYOUT;
    state.proof_artifact_generation = 8;
    evidence.kind = DARTPLANT_VM_EVIDENCE_AOT_ENTRY;
    proof.struct_size = sizeof(proof);
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterProveCapability(adapter, evidence, &proof));
    bound.struct_size = sizeof(bound);
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant::VmAdapterGetCapabilityBinding(
                  adapter, DARTPLANT_VM_CAP_FUNCTION_CODE_LAYOUT, &bound));
    bound.struct_size = sizeof(bound);
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterGetCapabilityBinding(
                                adapter, DARTPLANT_VM_CAP_AOT_ENTRY_LAYOUT, &bound));
    EXPECT_EQ(8ULL, bound.artifact_generation);

    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(VmAdapterV5OwnsLiveHeapObservationLease) {
    FakeVmState state{};
    DartPlantVmAdapterCallbacks callbacks{};
    callbacks.struct_size = sizeof(callbacks);
    callbacks.adapter_version = 5;
    callbacks.enter_isolate = FakeEnter;
    callbacks.leave_isolate = FakeLeave;
    callbacks.enter_scope = FakeEnterScope;
    callbacks.leave_scope = FakeLeaveScope;
    callbacks.retain_object = FakeRetain;
    callbacks.release_object = FakeRelease;
    callbacks.object_kind = FakeKind;
    callbacks.object_to_raw = FakeRaw;
    callbacks.object_is_alive = FakeAlive;
    callbacks.prove_capability = FakeProveCapability;
    callbacks.pin_generated_roots = FakePinGeneratedRoots;
    callbacks.generated_root_get = FakeGeneratedRootGet;
    callbacks.generated_root_set = FakeGeneratedRootSet;
    callbacks.unpin_generated_roots = FakeUnpinGeneratedRoots;
    callbacks.enter_generated_to_native = FakeEnterGeneratedToNative;
    callbacks.leave_native_to_generated = FakeLeaveNativeToGenerated;

    DartPlantVmAdapter* adapter = nullptr;
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT,
              dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    callbacks.begin_live_heap_observation = FakeBeginLiveHeapObservation;
    callbacks.end_live_heap_observation = FakeEndLiveHeapObservation;
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    const DartPlantIsolateIdentity isolate = {41, 42, 43};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));

    void* lease = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterBeginLiveHeapObservation(adapter, 0x1234, &lease));
    EXPECT_TRUE(lease == &state);
    EXPECT_TRUE(dartplant::VmAdapterOwnsLiveHeapObservation(adapter, 0x1234, lease));
    EXPECT_FALSE(dartplant::VmAdapterOwnsLiveHeapObservation(adapter, 0x1235, lease));
    EXPECT_EQ(1, state.live_heap_observation_begins);
    EXPECT_EQ(0x1234ULL, state.observed_thread);
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, dartplant_vm_enter_scope(adapter));
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, dartplant_vm_adapter_destroy(adapter));

    DartPlantStatus foreign_release = DARTPLANT_OK;
    std::thread other(
        [&] { foreign_release = dartplant::VmAdapterEndLiveHeapObservation(adapter, lease); });
    other.join();
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, foreign_release);
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterEndLiveHeapObservation(adapter, lease));
    EXPECT_FALSE(dartplant::VmAdapterOwnsLiveHeapObservation(adapter, 0x1234, lease));
    EXPECT_EQ(1, state.live_heap_observation_ends);

    lease = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterBeginLiveHeapObservation(adapter, 0x5678, &lease));
    EXPECT_EQ(2, state.live_heap_observation_begins);
    EXPECT_EQ(0x5678ULL, state.observed_thread);
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterEndLiveHeapObservation(adapter, lease));
    EXPECT_EQ(2, state.live_heap_observation_ends);

    const uint64_t roots[] = {0x101};
    void* root_lease = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterPinGeneratedRoots(adapter, roots, 1, &root_lease));
    DartPlantGeneratedTransitionFrame frame = {
        .struct_size = sizeof(frame),
        .flags = DARTPLANT_GENERATED_TRANSITION_SYNTHETIC_EXIT_FRAME,
        .thread = 0x7778,
        .dart_sp = 0x2000,
        .exit_frame = 0x1ff0,
        .caller_fp = 0x3000,
        .caller_lr = 0x4000,
    };
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::VmAdapterEnterGeneratedToNative(adapter, &frame, root_lease));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(adapter));
    void* nested_observation = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterBeginLiveHeapObservation(adapter, frame.thread,
                                                                         &nested_observation));
    EXPECT_TRUE(
        dartplant::VmAdapterOwnsLiveHeapObservation(adapter, frame.thread, nested_observation));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(adapter));
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY,
              dartplant::VmAdapterLeaveNativeToGenerated(adapter, &frame, root_lease));
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::VmAdapterEndLiveHeapObservation(adapter, nested_observation));
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::VmAdapterLeaveNativeToGenerated(adapter, &frame, root_lease));
    uint64_t refreshed = 0;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::VmAdapterUnpinGeneratedRoots(adapter, root_lease, &refreshed, 1));
    EXPECT_EQ(0x101ULL, refreshed);
    EXPECT_EQ(3, state.live_heap_observation_begins);
    EXPECT_EQ(3, state.live_heap_observation_ends);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(LiveVmDeferredLoadStateProbeTracksPostLoadPublication) {
    const auto& profile = dartplant::RuntimeProfiles()[0];
    EXPECT_TRUE(profile.live_vm.object_store_loading_units_offset != 0);
    EXPECT_TRUE(profile.loading_unit.cid != 0);
    EXPECT_TRUE(profile.loading_unit.base_objects_offset != 0);

    alignas(16) std::array<uint8_t, 0x4000> arena{};
    const uint64_t heap_base = reinterpret_cast<uintptr_t>(arena.data());
    constexpr size_t kLoadingUnitsOffset = 0x200;
    constexpr size_t kLoadingUnitOffset = 0x500;
    constexpr size_t kNullOffset = 0x800;
    constexpr size_t kBaseObjectsOffset = 0xa00;
    constexpr size_t kObjectStoreOffset = 0x1800;
    const auto tagged = [&](size_t offset) {
        return heap_base + offset + profile.raw_object.heap_object_tag;
    };
    const auto write_word = [&](size_t offset, uint64_t value) {
        std::memcpy(arena.data() + offset, &value, sizeof(value));
    };
    const auto write_compressed = [&](size_t offset, uint64_t value) {
        const uint64_t delta = value - heap_base;
        EXPECT_TRUE(delta <= UINT32_MAX);
        const uint32_t compressed = static_cast<uint32_t>(delta);
        std::memcpy(arena.data() + offset, &compressed, sizeof(compressed));
    };
    const auto write_tags = [&](size_t offset, uint32_t cid) {
        const uint64_t tags = static_cast<uint64_t>(cid) << profile.raw_object.class_id_tag_shift;
        write_word(offset, tags);
    };
    const auto write_array = [&](size_t offset, uint32_t cid, uint32_t length) {
        write_tags(offset, cid);
        const uint32_t smi = length << profile.raw_object.smi_tag_shift;
        std::memcpy(arena.data() + offset + profile.live_vm.array_length_offset, &smi, sizeof(smi));
    };
    const auto write_array_pointer = [&](size_t array_offset, uint32_t index, uint64_t value) {
        write_compressed(
            array_offset + profile.live_vm.array_elements_offset + index * sizeof(uint32_t), value);
    };

    write_array(kLoadingUnitsOffset, profile.live_vm.cid_array, 3);
    write_tags(kLoadingUnitOffset, profile.loading_unit.cid);
    write_array(kBaseObjectsOffset, profile.live_vm.cid_array, 1);
    write_array_pointer(kLoadingUnitsOffset, 2, tagged(kLoadingUnitOffset));
    write_compressed(kLoadingUnitOffset + profile.loading_unit.base_objects_offset,
                     tagged(kNullOffset));
    write_word(kObjectStoreOffset + profile.live_vm.object_store_loading_units_offset,
               tagged(kLoadingUnitsOffset));

    FakeVmState state{};
    DartPlantVmAdapterCallbacks callbacks{};
    callbacks.struct_size = sizeof(callbacks);
    callbacks.adapter_version = 5;
    callbacks.enter_isolate = FakeEnter;
    callbacks.leave_isolate = FakeLeave;
    callbacks.enter_scope = FakeEnterScope;
    callbacks.leave_scope = FakeLeaveScope;
    callbacks.retain_object = FakeRetain;
    callbacks.release_object = FakeRelease;
    callbacks.object_kind = FakeKind;
    callbacks.object_to_raw = FakeRaw;
    callbacks.object_is_alive = FakeAlive;
    callbacks.prove_capability = FakeProveCapability;
    callbacks.pin_generated_roots = FakePinGeneratedRoots;
    callbacks.generated_root_get = FakeGeneratedRootGet;
    callbacks.generated_root_set = FakeGeneratedRootSet;
    callbacks.unpin_generated_roots = FakeUnpinGeneratedRoots;
    callbacks.enter_generated_to_native = FakeEnterGeneratedToNative;
    callbacks.leave_native_to_generated = FakeLeaveNativeToGenerated;
    callbacks.begin_live_heap_observation = FakeBeginLiveHeapObservation;
    callbacks.end_live_heap_observation = FakeEndLiveHeapObservation;

    DartPlantVmAdapter* adapter = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    const DartPlantIsolateIdentity isolate = {51, 52, 53};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));

    DartPlantLiveVmContext context{};
    context.struct_size = sizeof(context);
    context.profile_version = profile.live_vm.profile_version;
    context.thread = 0x1234;
    context.heap_base = heap_base;
    context.object_store = heap_base + kObjectStoreOffset;

    DartPlantFlutterSnapshotInfo snapshot{};
    snapshot.struct_size = sizeof(snapshot);
    snapshot.isolate_instructions_runtime = 0x100000;
    snapshot.isolate_instructions_size = 0x1000;
    const std::array<dartplant::LiveVmInstructionImage, 2> images = {{
        {
            .runtime_image_id = 1,
            .loading_unit_id = 1,
            .snapshot = snapshot,
        },
        {
            .runtime_image_id = 2,
            .loading_unit_id = 2,
            .snapshot = snapshot,
        },
    }};

    void* lease = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::VmAdapterBeginLiveHeapObservation(adapter, context.thread, &lease));

    std::vector<dartplant::LiveVmDeferredLoadingUnitState> states;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::ProbeLiveVmDeferredLoadingUnitStatesForImages(
                  context, images, profile, tagged(kNullOffset), adapter, lease, &states));
    EXPECT_EQ(1U, states.size());
    EXPECT_EQ(2ULL, states[0].runtime_image_id);
    EXPECT_EQ(2U, states[0].loading_unit_id);
    EXPECT_FALSE(states[0].loaded);

    // UnitDeserializationRoots::PostLoad publishes base_objects only after
    // deferred Function entry points have been updated.
    write_compressed(kLoadingUnitOffset + profile.loading_unit.base_objects_offset,
                     tagged(kBaseObjectsOffset));
    states.clear();
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::ProbeLiveVmDeferredLoadingUnitStatesForImages(
                  context, images, profile, tagged(kNullOffset), adapter, lease, &states));
    EXPECT_EQ(1U, states.size());
    EXPECT_TRUE(states[0].loaded);

    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterEndLiveHeapObservation(adapter, lease));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(LiveSemanticCollectorRequiresExactObservationReceipt) {
    const auto* profile = dartplant::FindRuntimeProfileByVersion(1);
    EXPECT_TRUE(profile != nullptr);

    DartPlantLiveVmContext context{};
    context.struct_size = sizeof(context);
    context.thread = 0x1234;

    dartplant::LiveVmInstructionImage image{};
    image.loading_unit_id = 1;
    const std::array<dartplant::LiveVmInstructionImage, 1> images = {image};

    std::vector<dartplant::LiveVmFunctionSnapshotRecord> records;
    DartPlantLiveVmFunctionIndexInfo info{};
    info.struct_size = sizeof(info);

    EXPECT_EQ(DARTPLANT_VM_BRIDGE_UNAVAILABLE,
              dartplant::CollectLiveVmFunctionSnapshotRecordsForImages(
                  context, images, *profile, *profile, nullptr, nullptr, nullptr, &records, &info));
}

namespace {

// Exercise the production graph collector with mapped, compressed-pointer VM
// objects. The instruction bytes are never executed and no artifact directory
// supplies the Function identity or the InstructionsTable relation.
struct RootInstructionsTableFixture {
    static constexpr size_t kClassTable = 0x100;
    static constexpr size_t kCachedClasses = 0x200;
    static constexpr size_t kObjectStore = 0x1000;
    static constexpr size_t kLibraries = 0x2000;
    static constexpr size_t kLibraryData = 0x2100;
    static constexpr size_t kLibrary = 0x2200;
    static constexpr size_t kTopLevelClass = 0x2300;
    static constexpr size_t kClass = 0x2400;
    static constexpr size_t kClassFunctions = 0x2500;
    static constexpr size_t kEmptyArray = 0x2600;
    static constexpr size_t kClassName = 0x2700;
    static constexpr size_t kLibraryUri = 0x2800;
    static constexpr size_t kFunction = 0x2a00;
    static constexpr size_t kFunctionName = 0x2b00;
    static constexpr size_t kOtherFunction = 0x2c00;
    static constexpr size_t kOtherFunctionName = 0x2d00;
    static constexpr size_t kCode = 0x2e00;
    static constexpr size_t kOtherCode = 0x2f00;
    static constexpr size_t kTables = 0x3000;
    static constexpr size_t kTableData = 0x3100;
    static constexpr size_t kTable = 0x3200;
    static constexpr size_t kOtherTable = 0x3300;
    static constexpr size_t kCodeObjects = 0x3400;
    static constexpr size_t kSignature = 0x3500;
    static constexpr size_t kResultType = 0x3600;
    static constexpr size_t kNull = 0x3700;
    static constexpr size_t kObjectPool = 0x3800;
    static constexpr size_t kStubCode = 0x3900;
    static constexpr size_t kInstructions = 0x4000;
    static constexpr uint32_t kCodeSize = 0x40;
    static constexpr uint32_t kTableOwnerId = (uint32_t{1} << 30) | 1;

    const dartplant::RuntimeProfileRecord& profile = dartplant::RuntimeProfiles()[0];
    alignas(16) std::array<uint8_t, 0x6000> arena{};
    FakeVmState state;
    DartPlantVmAdapter* adapter = nullptr;
    DartPlantIsolateIdentity isolate{61, 62, 63};
    void* observation = nullptr;
    DartPlantLiveVmContext context{};
    std::array<dartplant::LiveVmInstructionImage, 1> images{};

    uint64_t Address(size_t offset) const {
        return reinterpret_cast<uintptr_t>(arena.data()) + offset;
    }

    uint64_t Tagged(size_t offset) const {
        return Address(offset) + profile.raw_object.heap_object_tag;
    }

    template <typename T>
    void Write(size_t offset, T value) {
        EXPECT_TRUE(offset <= arena.size() && sizeof(value) <= arena.size() - offset);
        std::memcpy(arena.data() + offset, &value, sizeof(value));
    }

    void Tags(size_t offset, uint32_t cid) {
        Write(offset, static_cast<uint64_t>(cid) << profile.raw_object.class_id_tag_shift);
    }

    void Compressed(size_t offset, uint64_t value) {
        EXPECT_TRUE(value >= Address(0) && value - Address(0) <= UINT32_MAX);
        Write(offset, static_cast<uint32_t>(value - Address(0)));
    }

    void Array(size_t offset, uint32_t length) {
        Tags(offset, profile.live_vm.cid_array);
        Write(offset + profile.live_vm.array_length_offset,
              length << profile.raw_object.smi_tag_shift);
    }

    void Element(size_t array, uint32_t index, uint64_t value) {
        Compressed(array + profile.live_vm.array_elements_offset + index * sizeof(uint32_t), value);
    }

    void Growable(size_t offset, size_t data, uint32_t length) {
        Tags(offset, profile.live_vm.cid_growable_object_array);
        Write(offset + profile.live_vm.growable_object_array_length_offset,
              length << profile.raw_object.smi_tag_shift);
        Compressed(offset + profile.live_vm.growable_object_array_data_offset, Tagged(data));
    }

    void String(size_t offset, const char* value) {
        Tags(offset, profile.live_vm.cid_one_byte_string);
        const size_t length = std::strlen(value);
        Write(offset + profile.live_vm.string_length_offset,
              static_cast<uint32_t>(length) << profile.raw_object.smi_tag_shift);
        EXPECT_TRUE(offset + profile.live_vm.string_data_offset + length < arena.size());
        std::memcpy(arena.data() + offset + profile.live_vm.string_data_offset, value, length);
    }

    uint64_t NormalEntry(size_t payload) const {
        return Address(payload) + profile.instructions_polymorphic_entry_offset_aot;
    }

    void Code(size_t offset, size_t payload, uint64_t owner) {
        const auto& vm = profile.live_vm;
        const uint64_t normal = NormalEntry(payload);
        const uint64_t monomorphic =
            Address(payload) + profile.instructions_monomorphic_entry_offset_aot;
        Tags(offset, vm.cid_code);
        Write(offset + vm.code_entry_point_offset, normal);
        Write(offset + vm.code_unchecked_entry_point_offset, normal + 4);
        Write(offset + vm.code_monomorphic_entry_point_offset, monomorphic);
        Write(offset + vm.code_monomorphic_unchecked_entry_point_offset, monomorphic + 4);
        Write(offset + vm.code_owner_offset, owner);
        Write(offset + vm.code_object_pool_offset, Tagged(kObjectPool));
        Write(offset + vm.code_instructions_length_offset, kCodeSize);
    }

    void Function(size_t offset, size_t code, size_t name, size_t payload) {
        const auto& vm = profile.live_vm;
        Tags(offset, vm.cid_function);
        Write(offset + vm.function_entry_point_offset, NormalEntry(payload));
        Write(offset + vm.function_unchecked_entry_point_offset, NormalEntry(payload) + 4);
        Compressed(offset + vm.function_name_offset, Tagged(name));
        Compressed(offset + vm.function_owner_offset, Tagged(kClass));
        Compressed(offset + vm.function_code_offset, Tagged(code));
        Compressed(offset + profile.function_type.function_signature_offset, Tagged(kSignature));
        Write(offset + vm.function_kind_tag_offset,
              profile.function_kind.regular << profile.function_kind.tag_shift);
    }

    void Table(size_t offset, uint64_t code_count) {
        const auto& layout = profile.instructions_table;
        Tags(offset, layout.cid);
        Write(offset + layout.code_objects_offset, Tagged(kCodeObjects));
        Write(offset + layout.length_offset, code_count);
        Write(offset + layout.start_pc_offset, Address(kInstructions));
        Write(offset + layout.end_pc_offset, Address(kInstructions + 0x1000));
    }

    RootInstructionsTableFixture() {
        const auto& vm = profile.live_vm;
        EXPECT_TRUE(profile.instructions_table.object_store_offset != 0);
        Write(kClassTable + vm.class_table_num_cids_offset, uint64_t{2});
        Write(kCachedClasses + sizeof(uint64_t), Tagged(kClass));
        Tags(kClass, vm.cid_class);
        Compressed(kClass + vm.class_name_offset, Tagged(kClassName));
        Compressed(kClass + vm.class_library_offset, Tagged(kLibrary));
        Compressed(kClass + vm.class_functions_offset, Tagged(kClassFunctions));
        Array(kClassFunctions, 0);
        Array(kEmptyArray, 0);
        Tags(kTopLevelClass, vm.cid_class);
        Compressed(kTopLevelClass + vm.class_library_offset, Tagged(kLibrary));
        Compressed(kTopLevelClass + vm.class_functions_offset, Tagged(kEmptyArray));
        Tags(kLibrary, vm.cid_library);
        Compressed(kLibrary + vm.library_url_offset, Tagged(kLibraryUri));
        Compressed(kLibrary + vm.library_toplevel_class_offset, Tagged(kTopLevelClass));
        String(kClassName, "NavigatorState");
        String(kLibraryUri, "package:flutter/src/widgets/navigator.dart");
        String(kFunctionName, "pop");
        String(kOtherFunctionName, "otherPop");
        Array(kLibraryData, 1);
        Element(kLibraryData, 0, Tagged(kLibrary));
        Growable(kLibraries, kLibraryData, 1);
        Write(kObjectStore + vm.object_store_libraries_offset, Tagged(kLibraries));

        Tags(kNull, profile.function_type.cid_null);
        Tags(kObjectPool, vm.cid_object_pool);
        Tags(kSignature, profile.function_type.cid_function_type);
        Compressed(kSignature + profile.function_type.result_type_offset, Tagged(kResultType));
        Tags(kResultType, profile.function_type.cid_type);
        Write(kResultType + profile.function_type.abstract_type_flags_offset,
              (profile.function_type.cid_void << profile.function_type.type_class_id_shift) | 1u);
        Code(kCode, kInstructions, Tagged(kFunction));
        Function(kFunction, kCode, kFunctionName, kInstructions);
        Array(kCodeObjects, 1);
        Element(kCodeObjects, 0, Tagged(kCode));
        Table(kTable, 1);
        Array(kTableData, 1);
        Element(kTableData, 0, Tagged(kTable));
        Growable(kTables, kTableData, 1);
        Write(kObjectStore + profile.instructions_table.object_store_offset, Tagged(kTables));

        context.struct_size = sizeof(context);
        context.profile_version = vm.profile_version;
        context.thread = 0x1234;
        context.heap_base = Address(0);
        context.class_table = Address(kClassTable);
        context.cached_class_table_table = Address(kCachedClasses);
        context.object_store = Address(kObjectStore);
        auto& image = images[0];
        image.runtime_image_id = 17;
        image.runtime_image_incarnation_epoch = 19;
        image.engine_incarnation_epoch = 23;
        image.isolate_group_incarnation_epoch = 29;
        image.runtime_generation = 31;
        image.loading_unit_id = 1;
        image.snapshot.struct_size = sizeof(image.snapshot);
        image.snapshot.module_name = "libapp.so";
        image.snapshot.module_path = "/mapped-fixture/libapp.so";
        image.snapshot.snapshot_hash = vm.snapshot_hash;
        image.snapshot.snapshot_features = "arm64 product compressed-pointers dedup_instructions";
        image.snapshot.isolate_instructions_runtime = Address(kInstructions);
        image.snapshot.isolate_instructions_va = 0x8000;
        image.snapshot.isolate_instructions_size = 0x1000;

        DartPlantVmAdapterCallbacks callbacks{};
        callbacks.struct_size = sizeof(callbacks);
        callbacks.adapter_version = 5;
        callbacks.enter_isolate = FakeEnter;
        callbacks.leave_isolate = FakeLeave;
        callbacks.enter_scope = FakeEnterScope;
        callbacks.leave_scope = FakeLeaveScope;
        callbacks.retain_object = FakeRetain;
        callbacks.release_object = FakeRelease;
        callbacks.object_kind = FakeKind;
        callbacks.object_to_raw = FakeRaw;
        callbacks.object_is_alive = FakeAlive;
        callbacks.pin_generated_roots = FakePinGeneratedRoots;
        callbacks.generated_root_get = FakeGeneratedRootGet;
        callbacks.generated_root_set = FakeGeneratedRootSet;
        callbacks.unpin_generated_roots = FakeUnpinGeneratedRoots;
        callbacks.enter_generated_to_native = FakeEnterGeneratedToNative;
        callbacks.leave_native_to_generated = FakeLeaveNativeToGenerated;
        callbacks.prove_capability = FakeProveCapability;
        callbacks.begin_live_heap_observation = FakeBeginLiveHeapObservation;
        callbacks.end_live_heap_observation = FakeEndLiveHeapObservation;
        EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
        EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));
        EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterBeginLiveHeapObservation(
                                    adapter, context.thread, &observation));
    }

    ~RootInstructionsTableFixture() {
        (void) dartplant::VmAdapterEndLiveHeapObservation(adapter, observation);
        (void) dartplant_vm_adapter_detach_isolate(adapter, &isolate);
        (void) dartplant_vm_adapter_destroy(adapter);
    }

    DartPlantStatus Collect(std::vector<dartplant::LiveVmFunctionSnapshotRecord>* records,
                            DartPlantLiveVmFunctionIndexInfo* info) {
        return dartplant::CollectLiveVmFunctionSnapshotRecordsForImages(
            context, images, profile, profile, nullptr, adapter, observation, records, info);
    }

    std::optional<dartplant::SnapshotIndex> Build(DartPlantLiveVmFunctionIndexInfo* info,
                                                  std::string* error) {
        return dartplant::BuildLiveSnapshotIndexForImages(
            context, images, profile, profile, nullptr, adapter, observation, info, error);
    }

    void ExpectRejectedWithoutPublication() {
        std::vector<dartplant::LiveVmFunctionSnapshotRecord> records(1);
        records[0].function.function = 0xdecaf001;
        records[0].has_semantics = true;
        DartPlantLiveVmFunctionIndexInfo info{};
        info.struct_size = sizeof(info);
        info.function_count = 111;
        info.code_target_count = 112;
        info.shared_code_target_count = 113;
        info.skipped_function_count = 114;
        const auto original_info = info;
        EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, Collect(&records, &info));
        EXPECT_EQ(1U, records.size());
        EXPECT_EQ(0xdecaf001ULL, records[0].function.function);
        EXPECT_TRUE(records[0].has_semantics);
        EXPECT_EQ(0, std::memcmp(&original_info, &info, sizeof(info)));
        std::string error;
        EXPECT_FALSE(Build(&info, &error).has_value());
        EXPECT_FALSE(error.empty());
        EXPECT_EQ(0, std::memcmp(&original_info, &info, sizeof(info)));
    }
};

}  // namespace

TEST_CASE(RootInstructionsTableCollectsRetainedFunctionWithoutClassSlot) {
    RootInstructionsTableFixture fixture;
    std::vector<dartplant::LiveVmFunctionSnapshotRecord> records;
    DartPlantLiveVmFunctionIndexInfo info{};
    info.struct_size = sizeof(info);
    EXPECT_EQ(DARTPLANT_OK, fixture.Collect(&records, &info));
    EXPECT_EQ(1U, records.size());
    EXPECT_EQ(1U, info.function_count);
    EXPECT_EQ(1U, info.code_target_count);
    EXPECT_EQ(0U, info.shared_code_target_count);
    EXPECT_EQ(0U, info.skipped_function_count);
    const auto& function = records[0].function;
    EXPECT_EQ(fixture.Tagged(fixture.kFunction), function.function);
    EXPECT_EQ(fixture.Tagged(fixture.kCode), function.code);
    EXPECT_EQ(std::string("pop"), std::string(function.function_name));
    EXPECT_EQ(std::string("NavigatorState"), std::string(function.class_name));
    EXPECT_EQ(std::string("package:flutter/src/widgets/navigator.dart"),
              std::string(function.library_uri));
    EXPECT_EQ(fixture.kTableOwnerId, function.owner_class_id);
    EXPECT_EQ(0U, function.owner_function_index);
    EXPECT_EQ(0x0fU, function.entry_kind_mask);
    EXPECT_EQ(1U, function.code_owner_matches_function);
    EXPECT_TRUE(records[0].has_semantics);
    EXPECT_EQ(0U, records[0].signature.parameter_count);
    EXPECT_EQ(DARTPLANT_DART_TYPE_VOID, records[0].signature.result_type.kind);
}

TEST_CASE(RootInstructionsTableSnapshotPreservesCompleteOwnerAndStableSlot) {
    RootInstructionsTableFixture fixture;
    DartPlantLiveVmFunctionIndexInfo info{};
    info.struct_size = sizeof(info);
    std::string error;
    auto index = fixture.Build(&info, &error);
    EXPECT_TRUE(index.has_value());
    EXPECT_EQ(1U, index->live_function_infos.size());
    EXPECT_EQ(4U, index->functions.size());
    EXPECT_EQ(1U, index->live_function_semantics.size());
    const auto& image = fixture.images[0];
    for (const auto& function : index->functions) {
        EXPECT_EQ(image.runtime_image_id, function.runtime_image_id);
        EXPECT_EQ(image.runtime_image_incarnation_epoch, function.runtime_image_incarnation_epoch);
        EXPECT_EQ(image.engine_incarnation_epoch, function.engine_incarnation_epoch);
        EXPECT_EQ(image.isolate_group_incarnation_epoch, function.isolate_group_incarnation_epoch);
        EXPECT_EQ(image.runtime_generation, function.runtime_generation);
        EXPECT_EQ(1U, function.loading_unit_id);
        EXPECT_EQ(fixture.kTableOwnerId, function.owner_class_id);
        EXPECT_EQ(0U, function.owner_function_index);
    }
    const dartplant::DartRuntimeOwnerIdentity owner{
        .runtime_generation = image.runtime_generation,
        .engine_incarnation_epoch = image.engine_incarnation_epoch,
        .isolate_group_incarnation_epoch = image.isolate_group_incarnation_epoch,
        .image_id = image.runtime_image_id,
        .image_incarnation_epoch = image.runtime_image_incarnation_epoch,
    };
    const auto& semantic = index->live_function_semantics[0];
    EXPECT_TRUE(dartplant::LiveFunctionSemanticMatchesOwner(semantic, owner));
    for (uint64_t dartplant::DartRuntimeOwnerIdentity::* field :
         {&dartplant::DartRuntimeOwnerIdentity::runtime_generation,
          &dartplant::DartRuntimeOwnerIdentity::engine_incarnation_epoch,
          &dartplant::DartRuntimeOwnerIdentity::isolate_group_incarnation_epoch,
          &dartplant::DartRuntimeOwnerIdentity::image_id,
          &dartplant::DartRuntimeOwnerIdentity::image_incarnation_epoch}) {
        auto stale_owner = owner;
        ++(stale_owner.*field);
        EXPECT_FALSE(dartplant::LiveFunctionSemanticMatchesOwner(semantic, stale_owner));
    }
    dartplant::StabilizeLiveSnapshotIndexForPublication(&*index);
    EXPECT_TRUE(index->stable_live_directory);
    EXPECT_EQ(0ULL, index->live_function_infos[0].function);
    EXPECT_EQ(0ULL, index->live_function_infos[0].code);
    EXPECT_EQ(fixture.kTableOwnerId, index->live_function_infos[0].owner_class_id);
    EXPECT_EQ(0U, index->live_function_infos[0].owner_function_index);
    for (const auto& function : index->functions) {
        EXPECT_EQ(0ULL, function.function_object);
        EXPECT_EQ(0ULL, function.code_object);
        EXPECT_EQ(fixture.kTableOwnerId, function.owner_class_id);
        EXPECT_EQ(0U, function.owner_function_index);
    }
}

TEST_CASE(RootInstructionsTableSkipsDroppedSmiAndNonFunctionCodeOwners) {
    RootInstructionsTableFixture fixture;
    // PRODUCT replaces a dropped Function owner with its Class id Smi.
    fixture.Code(fixture.kOtherCode, fixture.kInstructions,
                 uint64_t{174} << fixture.profile.raw_object.smi_tag_shift);
    fixture.Code(fixture.kStubCode, fixture.kInstructions + 0x80, fixture.Tagged(fixture.kClass));
    fixture.Code(fixture.kCode, fixture.kInstructions + 0x100, fixture.Tagged(fixture.kFunction));
    fixture.Function(fixture.kFunction, fixture.kCode, fixture.kFunctionName,
                     fixture.kInstructions + 0x100);
    fixture.Array(fixture.kCodeObjects, 3);
    fixture.Element(fixture.kCodeObjects, 0, fixture.Tagged(fixture.kOtherCode));
    fixture.Element(fixture.kCodeObjects, 1, fixture.Tagged(fixture.kStubCode));
    fixture.Element(fixture.kCodeObjects, 2, fixture.Tagged(fixture.kCode));
    fixture.Table(fixture.kTable, 3);
    std::vector<dartplant::LiveVmFunctionSnapshotRecord> records;
    DartPlantLiveVmFunctionIndexInfo info{};
    info.struct_size = sizeof(info);
    EXPECT_EQ(DARTPLANT_OK, fixture.Collect(&records, &info));
    EXPECT_EQ(1U, records.size());
    EXPECT_EQ(1U, info.function_count);
    EXPECT_EQ(0U, info.skipped_function_count);
    EXPECT_EQ(fixture.kTableOwnerId, records[0].function.owner_class_id);
    EXPECT_EQ(2U, records[0].function.owner_function_index);
}

TEST_CASE(RootInstructionsTableDeduplicatesClassFunctionAndPreservesClassSlot) {
    RootInstructionsTableFixture fixture;
    fixture.Array(fixture.kClassFunctions, 3);
    fixture.Element(fixture.kClassFunctions, 2, fixture.Tagged(fixture.kFunction));
    std::vector<dartplant::LiveVmFunctionSnapshotRecord> records;
    DartPlantLiveVmFunctionIndexInfo info{};
    info.struct_size = sizeof(info);
    EXPECT_EQ(DARTPLANT_OK, fixture.Collect(&records, &info));
    EXPECT_EQ(1U, records.size());
    EXPECT_EQ(1U, info.function_count);
    EXPECT_EQ(1U, records[0].function.owner_class_id);
    EXPECT_EQ(2U, records[0].function.owner_function_index);
    EXPECT_EQ(1U, records[0].function.entry_alias_count);
    EXPECT_EQ(0U, records[0].function.entry_is_shared);
    for (const auto aliases : records[0].function.entry_alias_counts) EXPECT_EQ(1U, aliases);
}

TEST_CASE(RootInstructionsTableKeepsImplicitTearOffDistinctWithoutGuessingClosureNames) {
    for (const char* raw_name : {"pop", "_pop@fixture_key"}) {
        RootInstructionsTableFixture fixture;
        fixture.String(fixture.kFunctionName, raw_name);
        fixture.Code(fixture.kOtherCode, fixture.kInstructions + 0x100,
                     fixture.Tagged(fixture.kOtherFunction));
        fixture.Function(fixture.kOtherFunction, fixture.kOtherCode, fixture.kFunctionName,
                         fixture.kInstructions + 0x100);
        const size_t kind_offset =
            fixture.kOtherFunction + fixture.profile.live_vm.function_kind_tag_offset;
        fixture.Write(kind_offset, fixture.profile.function_kind.implicit_closure
                                       << fixture.profile.function_kind.tag_shift);
        fixture.Array(fixture.kCodeObjects, 2);
        fixture.Element(fixture.kCodeObjects, 1, fixture.Tagged(fixture.kOtherCode));
        fixture.Table(fixture.kTable, 2);

        DartPlantLiveVmFunctionIndexInfo info{};
        info.struct_size = sizeof(info);
        std::string error;
        auto index = fixture.Build(&info, &error);
        EXPECT_TRUE(index.has_value());
        EXPECT_EQ(2U, info.function_count);
        EXPECT_EQ(0U, info.skipped_function_count);
        EXPECT_EQ(2U, index->live_function_infos.size());
        EXPECT_EQ(5U, index->functions.size());
        EXPECT_EQ(2U, index->live_function_semantics.size());
        const std::string tear_off_name = std::string("[tear-off] ") + raw_name;
        bool ambiguous = true;
        const auto* regular = index->FindSnapshotFunction(
            "package:flutter/src/widgets/navigator.dart", "NavigatorState", raw_name, "",
            DARTPLANT_ENTRY_DEFAULT, &ambiguous);
        EXPECT_TRUE(regular != nullptr);
        EXPECT_FALSE(ambiguous);
        EXPECT_EQ(fixture.Tagged(fixture.kFunction), regular->function_object);
        EXPECT_EQ(fixture.profile.function_kind.regular, regular->function_kind);
        const auto* tear_off = index->FindSnapshotFunction(
            "package:flutter/src/widgets/navigator.dart", "NavigatorState", tear_off_name, "",
            DARTPLANT_ENTRY_DEFAULT, &ambiguous);
        EXPECT_TRUE(tear_off != nullptr);
        EXPECT_FALSE(ambiguous);
        EXPECT_EQ(fixture.Tagged(fixture.kOtherFunction), tear_off->function_object);
        EXPECT_EQ(fixture.profile.function_kind.implicit_closure, tear_off->function_kind);
        EXPECT_TRUE(tear_off->closure_call_entry_only);
        EXPECT_EQ(1U, tear_off->owner_function_index);
        EXPECT_TRUE(
            index->FindLiveFunctionSemanticSnapshot(fixture.images[0].runtime_image_id,
                                                    "package:flutter/src/widgets/navigator.dart",
                                                    "NavigatorState", raw_name) != nullptr);
        EXPECT_TRUE(
            index->FindLiveFunctionSemanticSnapshot(fixture.images[0].runtime_image_id,
                                                    "package:flutter/src/widgets/navigator.dart",
                                                    "NavigatorState", tear_off_name) != nullptr);

        // An ordinary closure with the same raw name has no source-proven
        // tear-off naming rule. Keep both Functions and the real ambiguity.
        fixture.Write(kind_offset, fixture.profile.function_kind.closure
                                       << fixture.profile.function_kind.tag_shift);
        index = fixture.Build(&info, &error);
        EXPECT_TRUE(index.has_value());
        EXPECT_EQ(2U, info.function_count);
        EXPECT_EQ(5U, index->functions.size());
        EXPECT_EQ(nullptr, index->FindSnapshotFunction("package:flutter/src/widgets/navigator.dart",
                                                       "NavigatorState", raw_name, "",
                                                       DARTPLANT_ENTRY_DEFAULT, &ambiguous));
        EXPECT_TRUE(ambiguous);
        EXPECT_EQ(nullptr,
                  index->FindLiveFunctionSemanticSnapshot(
                      fixture.images[0].runtime_image_id,
                      "package:flutter/src/widgets/navigator.dart", "NavigatorState", raw_name));
        EXPECT_EQ(nullptr, index->FindSnapshotFunction("package:flutter/src/widgets/navigator.dart",
                                                       "NavigatorState", tear_off_name, "",
                                                       DARTPLANT_ENTRY_DEFAULT, &ambiguous));
        EXPECT_FALSE(ambiguous);
    }
}

TEST_CASE(RootInstructionsTableRejectsOverflowingTearOffNameWithoutTruncatedAlias) {
    RootInstructionsTableFixture fixture;
    const std::string prefix = "[tear-off] ";
    std::string raw_name(DARTPLANT_LIVE_VM_FUNCTION_NAME_MAX - prefix.size() - 1, 'x');
    fixture.String(fixture.kOtherFunctionName, raw_name.c_str());
    fixture.Code(fixture.kOtherCode, fixture.kInstructions + 0x100,
                 fixture.Tagged(fixture.kOtherFunction));
    fixture.Function(fixture.kOtherFunction, fixture.kOtherCode, fixture.kOtherFunctionName,
                     fixture.kInstructions + 0x100);
    fixture.Write(
        fixture.kOtherFunction + fixture.profile.live_vm.function_kind_tag_offset,
        fixture.profile.function_kind.implicit_closure << fixture.profile.function_kind.tag_shift);
    fixture.Array(fixture.kCodeObjects, 2);
    fixture.Element(fixture.kCodeObjects, 1, fixture.Tagged(fixture.kOtherCode));
    fixture.Table(fixture.kTable, 2);

    DartPlantLiveVmFunctionIndexInfo info{};
    info.struct_size = sizeof(info);
    std::string error;
    auto index = fixture.Build(&info, &error);
    EXPECT_TRUE(index.has_value());
    EXPECT_EQ(2U, info.function_count);
    EXPECT_EQ(0U, info.skipped_function_count);
    const std::string longest_name = prefix + raw_name;
    EXPECT_EQ(DARTPLANT_LIVE_VM_FUNCTION_NAME_MAX - 1, longest_name.size());
    bool ambiguous = true;
    const auto* tear_off =
        index->FindSnapshotFunction("package:flutter/src/widgets/navigator.dart", "NavigatorState",
                                    longest_name, "", DARTPLANT_ENTRY_DEFAULT, &ambiguous);
    EXPECT_TRUE(tear_off != nullptr);
    EXPECT_FALSE(ambiguous);
    EXPECT_EQ(fixture.Tagged(fixture.kOtherFunction), tear_off->function_object);

    // The raw name still fits the public buffer, but its source-defined
    // decoration does not. Reject that Function instead of using the raw name
    // or a truncated spelling that aliases the preceding valid boundary.
    raw_name.push_back('x');
    fixture.String(fixture.kOtherFunctionName, raw_name.c_str());
    index = fixture.Build(&info, &error);
    EXPECT_TRUE(index.has_value());
    EXPECT_EQ(1U, info.function_count);
    EXPECT_EQ(1U, info.skipped_function_count);
    EXPECT_EQ(1U, index->live_function_infos.size());
    EXPECT_EQ(4U, index->functions.size());
    EXPECT_EQ(1U, index->live_function_semantics.size());
    for (const auto& name : {raw_name, longest_name, prefix + raw_name}) {
        EXPECT_EQ(nullptr, index->FindSnapshotFunction("package:flutter/src/widgets/navigator.dart",
                                                       "NavigatorState", name, "",
                                                       DARTPLANT_ENTRY_DEFAULT, &ambiguous));
        EXPECT_FALSE(ambiguous);
        EXPECT_EQ(nullptr,
                  index->FindLiveFunctionSemanticSnapshot(
                      fixture.images[0].runtime_image_id,
                      "package:flutter/src/widgets/navigator.dart", "NavigatorState", name));
    }
    EXPECT_TRUE(index->FindSnapshotFunction("package:flutter/src/widgets/navigator.dart",
                                            "NavigatorState", "pop", "", DARTPLANT_ENTRY_DEFAULT,
                                            &ambiguous) != nullptr);
    EXPECT_FALSE(ambiguous);
}

TEST_CASE(RootInstructionsTableRetainsSharedCodeAmbiguityFromClassAlias) {
    RootInstructionsTableFixture fixture;
    fixture.Function(fixture.kOtherFunction, fixture.kCode, fixture.kOtherFunctionName,
                     fixture.kInstructions);
    fixture.Array(fixture.kClassFunctions, 1);
    fixture.Element(fixture.kClassFunctions, 0, fixture.Tagged(fixture.kOtherFunction));
    DartPlantLiveVmFunctionIndexInfo info{};
    info.struct_size = sizeof(info);
    std::string error;
    const auto index = fixture.Build(&info, &error);
    EXPECT_TRUE(index.has_value());
    EXPECT_EQ(2U, info.function_count);
    EXPECT_EQ(1U, info.code_target_count);
    EXPECT_EQ(1U, info.shared_code_target_count);
    EXPECT_EQ(2U, index->live_function_infos.size());
    EXPECT_EQ(8U, index->functions.size());
    uint32_t matching_owners = 0;
    for (const auto& function : index->live_function_infos) {
        EXPECT_EQ(2U, function.entry_alias_count);
        EXPECT_EQ(1U, function.entry_is_shared);
        for (const auto aliases : function.entry_alias_counts) EXPECT_EQ(2U, aliases);
        matching_owners += function.code_owner_matches_function;
    }
    EXPECT_EQ(1U, matching_owners);
    for (const auto& function : index->functions) {
        EXPECT_EQ(2U, function.entry_alias_count);
        EXPECT_EQ(DARTPLANT_CODE_IDENTITY_UNKNOWN, function.code_identity_proof);
    }
}

TEST_CASE(RootInstructionsTableRejectsMalformedPresentTableWithoutClassPrefix) {
    for (unsigned fault = 0; fault < 5; ++fault) {
        RootInstructionsTableFixture fixture;
        fixture.Array(fixture.kClassFunctions, 1);
        fixture.Element(fixture.kClassFunctions, 0, fixture.Tagged(fixture.kFunction));
        const auto& layout = fixture.profile.instructions_table;
        switch (fault) {
        case 0:
            fixture.Write(fixture.kObjectStore + layout.object_store_offset,
                          fixture.Tagged(fixture.kEmptyArray));
            break;
        case 1:
            fixture.Tags(fixture.kTable, fixture.profile.live_vm.cid_array);
            break;
        case 2:
            fixture.Write(fixture.kTable + layout.length_offset, uint64_t{2});
            break;
        case 3:
            fixture.Write(fixture.kTable + layout.end_pc_offset,
                          fixture.Address(fixture.kInstructions));
            break;
        case 4:
            fixture.Write(fixture.kTable + layout.code_objects_offset,
                          fixture.Tagged(fixture.kNull));
            break;
        }
        fixture.ExpectRejectedWithoutPublication();
    }
}

TEST_CASE(RootInstructionsTableRejectsDuplicateMatchingTablesWithoutPublication) {
    RootInstructionsTableFixture fixture;
    fixture.Table(fixture.kOtherTable, 1);
    fixture.Array(fixture.kTableData, 2);
    fixture.Element(fixture.kTableData, 1, fixture.Tagged(fixture.kOtherTable));
    fixture.Growable(fixture.kTables, fixture.kTableData, 2);
    fixture.ExpectRejectedWithoutPublication();
}

TEST_CASE(RootInstructionsTableRejectsInvalidCodeAfterValidPrefixWithoutPublication) {
    for (unsigned fault = 0; fault < 5; ++fault) {
        RootInstructionsTableFixture fixture;
        fixture.Code(fixture.kOtherCode, fixture.kInstructions + 0x100,
                     fixture.Tagged(fixture.kOtherFunction));
        fixture.Function(fixture.kOtherFunction, fixture.kOtherCode, fixture.kOtherFunctionName,
                         fixture.kInstructions + 0x100);
        fixture.Array(fixture.kCodeObjects, 2);
        fixture.Element(fixture.kCodeObjects, 1, fixture.Tagged(fixture.kOtherCode));
        fixture.Table(fixture.kTable, 2);
        const auto& vm = fixture.profile.live_vm;
        switch (fault) {
        case 0:
            fixture.Tags(fixture.kOtherCode, vm.cid_array);
            break;
        case 1:
            fixture.Element(fixture.kCodeObjects, 1, fixture.Tagged(fixture.kCode));
            break;
        case 2:
            fixture.Compressed(fixture.kOtherFunction + vm.function_code_offset,
                               fixture.Tagged(fixture.kCode));
            break;
        case 3:
            fixture.Write(fixture.kOtherCode + vm.code_instructions_length_offset,
                          uint32_t{0x2000});
            break;
        case 4:
            fixture.Write(fixture.kOtherFunction + vm.function_entry_point_offset,
                          fixture.NormalEntry(fixture.kInstructions + 0x104));
            break;
        }
        fixture.ExpectRejectedWithoutPublication();
    }
}

TEST_CASE(VmAdapterRejectsWrongThreadAndIsolateGeneration) {
    FakeVmState state{};
    const DartPlantVmAdapterCallbacks callbacks = {
        .struct_size = sizeof(DartPlantVmAdapterCallbacks),
        .adapter_version = 1,
        .enter_isolate = FakeEnter,
        .leave_isolate = FakeLeave,
        .enter_scope = FakeEnterScope,
        .leave_scope = FakeLeaveScope,
        .retain_object = FakeRetain,
        .release_object = FakeRelease,
        .object_kind = FakeKind,
        .object_to_raw = FakeRaw,
        .object_is_alive = FakeAlive,
        .pin_generated_roots = FakePinGeneratedRoots,
        .generated_root_get = FakeGeneratedRootGet,
        .generated_root_set = FakeGeneratedRootSet,
        .unpin_generated_roots = FakeUnpinGeneratedRoots,
        .enter_generated_to_native = FakeEnterGeneratedToNative,
        .leave_native_to_generated = FakeLeaveNativeToGenerated,
        .read_active_exception = nullptr,
        .read_active_stacktrace = nullptr,
        .read_type_arguments_element = nullptr,
        .prove_capability = nullptr,
        .begin_live_heap_observation = nullptr,
        .end_live_heap_observation = nullptr,
        .prove_receiver_type = nullptr,
        .prove_receiver_subtype = nullptr,
    };
    DartPlantVmAdapter* adapter = nullptr;
    DartPlantObjectHandle* handle = nullptr;
    const DartPlantIsolateIdentity isolate = {11, 12, 13};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(adapter));
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_object_retain(adapter, 0x201, DARTPLANT_OBJECT_WEAK, &handle));
    DartPlantStatus thread_status = DARTPLANT_OK;
    uint8_t alive = 0;
    std::thread other([&] { thread_status = dartplant_object_is_alive(handle, &alive); });
    other.join();
    EXPECT_EQ(DARTPLANT_VM_THREAD_MISMATCH, thread_status);
    const DartPlantIsolateIdentity wrong_isolate = {11, 12, 14};
    EXPECT_EQ(DARTPLANT_VM_ISOLATE_MISMATCH,
              dartplant_vm_adapter_detach_isolate(adapter, &wrong_isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(handle));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(InvocationObjectBridgeUsesActiveVmScope) {
    FakeVmState state{};
    const DartPlantVmAdapterCallbacks callbacks = {
        .struct_size = sizeof(DartPlantVmAdapterCallbacks),
        .adapter_version = 1,
        .enter_isolate = FakeEnter,
        .leave_isolate = FakeLeave,
        .enter_scope = FakeEnterScope,
        .leave_scope = FakeLeaveScope,
        .retain_object = FakeRetain,
        .release_object = FakeRelease,
        .object_kind = FakeKind,
        .object_to_raw = FakeRaw,
        .object_is_alive = FakeAlive,
        .pin_generated_roots = FakePinGeneratedRoots,
        .generated_root_get = FakeGeneratedRootGet,
        .generated_root_set = FakeGeneratedRootSet,
        .unpin_generated_roots = FakeUnpinGeneratedRoots,
        .enter_generated_to_native = FakeEnterGeneratedToNative,
        .leave_native_to_generated = FakeLeaveNativeToGenerated,
        .read_active_exception = nullptr,
        .read_active_stacktrace = nullptr,
        .read_type_arguments_element = nullptr,
        .prove_capability = nullptr,
        .begin_live_heap_observation = nullptr,
        .end_live_heap_observation = nullptr,
        .prove_receiver_type = nullptr,
        .prove_receiver_subtype = nullptr,
    };
    DartPlantVmAdapter* adapter = nullptr;
    const DartPlantIsolateIdentity isolate = {21, 22, 23};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT |
                    DARTPLANT_PROFILE_TAGGED_GP_ARGUMENTS | DARTPLANT_PROFILE_TAGGED_GP_RESULT;
    profile.argument_count = 1;
    profile.argument_locations[0] = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};
    DartPlantMethod method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->id = reinterpret_cast<uintptr_t>(Replacement);
    hook.code_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    hook.method_storage = std::make_unique<DartPlantMethod>(method);
    hook.profile = profile;
    hook.vm_adapter = adapter;
    hook.backup = reinterpret_cast<void*>(Replacement);
    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = RetainObjectAndSkip,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = adapter,
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &method, options, 0, &listener));

    g_object_argument_handle = nullptr;
    DartPlantArm64Context context{};
    context.x[0] = 1;
    const auto result = dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_EQ(nullptr, result.original);
    EXPECT_TRUE(g_object_argument_handle != nullptr);
    DartPlantObjectKind kind = DARTPLANT_OBJECT_UNKNOWN;
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_kind(g_object_argument_handle, &kind));
    EXPECT_EQ(DARTPLANT_OBJECT_OTHER, kind);
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(g_object_argument_handle));
    g_object_argument_handle = nullptr;
    EXPECT_EQ(0, state.enters);
    EXPECT_EQ(0, state.leaves);
    EXPECT_EQ(1, state.scope_enters);
    EXPECT_EQ(1, state.scope_leaves);
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(ExceptionObserverReadsActiveObjectsAndReleasesInvocationState) {
    FakeVmState state{};
    DartPlantVmAdapterCallbacks callbacks{};
    callbacks.struct_size = sizeof(callbacks);
    callbacks.adapter_version = 3;
    callbacks.enter_isolate = FakeEnter;
    callbacks.leave_isolate = FakeLeave;
    callbacks.enter_scope = FakeEnterScope;
    callbacks.leave_scope = FakeLeaveScope;
    callbacks.retain_object = FakeRetain;
    callbacks.release_object = FakeRelease;
    callbacks.object_kind = FakeKind;
    callbacks.object_to_raw = FakeRaw;
    callbacks.object_is_alive = FakeAlive;
    callbacks.read_active_exception = FakeReadActiveException;
    callbacks.read_active_stacktrace = FakeReadActiveStacktrace;

    DartPlantVmAdapter* adapter = nullptr;
    const DartPlantIsolateIdentity isolate = {51, 52, 53};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));

    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = reinterpret_cast<uintptr_t>(Replacement);
    target->entry = reinterpret_cast<uintptr_t>(Replacement);
    auto function = std::make_shared<dartplant::DartFunctionHandle>();
    function->source = dartplant::DartFunctionSource::kSynthetic;
    function->code_target = target;
    DartPlantMethod method{};
    method.function = function;

    DartPlantHook hook{};
    hook.active.store(true, std::memory_order_release);
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = target;
    hook.method_storage = std::make_unique<DartPlantMethod>(method);
    hook.backup.store(reinterpret_cast<void*>(Replacement), std::memory_order_release);
    hook.vm_adapter = adapter;

    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = ExceptionProbeEnter,
        .on_leave = ExceptionProbeLeave,
        .user_data = nullptr,
        .vm_adapter = adapter,
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &method, options, 0, &listener));
    auto* handle = new DartPlantHookHandle;
    handle->listeners.push_back(listener);
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_hook_handle_set_exception_callback(handle, ObserveException, nullptr));

    g_exception_observer_calls = 0;
    g_exception_object_status = DARTPLANT_NOT_INITIALIZED;
    g_exception_stacktrace_status = DARTPLANT_NOT_INITIALIZED;
    g_exception_object_raw = 0;
    g_exception_stacktrace_raw = 0;
    g_exception_probe_enter_calls = 0;
    g_exception_probe_leave_calls = 0;

    DartPlantArm64Context context{};
    context.x[15] = 0x1000;
    context.x[29] = 0x2000;
    const auto enter = dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_TRUE(enter.original == reinterpret_cast<void*>(Replacement));
    EXPECT_EQ(1, g_exception_probe_enter_calls);
    EXPECT_EQ(1U, hook.in_flight);
    EXPECT_EQ(1, state.scope_enters);

    dartplant_arm64_dispatch_exception_unwind(0x1100, 0x2000);
    EXPECT_EQ(1, g_exception_observer_calls);
    EXPECT_EQ(DARTPLANT_OK, g_exception_object_status);
    EXPECT_EQ(DARTPLANT_OK, g_exception_stacktrace_status);
    EXPECT_EQ(state.active_exception, g_exception_object_raw);
    EXPECT_EQ(state.active_stacktrace, g_exception_stacktrace_raw);
    EXPECT_EQ(1, state.exception_reads);
    EXPECT_EQ(1, state.stacktrace_reads);
    EXPECT_EQ(0, g_exception_probe_leave_calls);
    EXPECT_EQ(0U, hook.in_flight);
    EXPECT_EQ(1, state.scope_leaves);
    EXPECT_TRUE(dartplant_listener_is_idle(listener) != 0);

    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    EXPECT_TRUE(handle->removed);
    dartplant_release_hook_handle(handle);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(DartCallbackHookRejectsVmAdapterWithoutGcSafeNativeTransition) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);

    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = reinterpret_cast<uintptr_t>(Replacement);
    target->entry = reinterpret_cast<uintptr_t>(Replacement);
    target->identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    auto function = std::make_shared<dartplant::DartFunctionHandle>();
    function->source = dartplant::DartFunctionSource::kLiveVm;
    function->code_target = std::move(target);
    DartPlantMethod method{};
    method.function = std::move(function);

    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OnEnter,
        .on_leave = nullptr,
        .user_data = nullptr,
        // The guard is checked before the adapter can be retained or called.
        .vm_adapter = reinterpret_cast<DartPlantVmAdapter*>(uintptr_t{1}),
    };
    DartPlantHook* hook = nullptr;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant::InstallCallbackHook(&method, profile, options, 0, &hook, nullptr));
    EXPECT_EQ(nullptr, hook);
}

TEST_CASE(DartCallbackListenerRejectsVmAdapterWithoutGcSafeNativeTransition) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);

    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = reinterpret_cast<uintptr_t>(Replacement);
    target->entry = reinterpret_cast<uintptr_t>(Replacement);
    target->identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;

    DartPlantMethod physical_method{};
    physical_method.function = std::make_shared<dartplant::DartFunctionHandle>();
    physical_method.function->source = dartplant::DartFunctionSource::kSynthetic;
    physical_method.function->code_target = target;

    DartPlantMethod listener_method{};
    listener_method.function = std::make_shared<dartplant::DartFunctionHandle>();
    listener_method.function->source = dartplant::DartFunctionSource::kLiveVm;
    listener_method.function->code_target = target;

    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = target;
    hook.method_storage = std::make_unique<DartPlantMethod>(physical_method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);

    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OnEnter,
        .on_leave = nullptr,
        .user_data = nullptr,
        // call_layout is intentionally null, so admission must reject before
        // this sentinel adapter can ever be dereferenced.
        .vm_adapter = reinterpret_cast<DartPlantVmAdapter*>(uintptr_t{1}),
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant::AddCallbackListener(&hook, &listener_method, options, 0, &listener));
    EXPECT_TRUE(listener == nullptr);
    EXPECT_TRUE(hook.listeners.empty());
}

TEST_CASE(RealDartCallbackHookRejectsLegacyHostPublication) {
    InstallTestHost(FakeHook, FakeUnhook);
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);

    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = reinterpret_cast<uintptr_t>(Replacement);
    target->entry = reinterpret_cast<uintptr_t>(Replacement);
    target->identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    auto function = std::make_shared<dartplant::DartFunctionHandle>();
    function->source = dartplant::DartFunctionSource::kLiveVm;
    function->thread_jump_to_frame_entry_point_offset = 1;
    function->code_target = std::move(target);
    DartPlantMethod method{};
    method.function = std::move(function);

    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OnEnter,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantHook* hook = nullptr;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant::InstallCallbackHook(&method, profile, options, 0, &hook, nullptr));
    EXPECT_EQ(nullptr, hook);
}

TEST_CASE(LocalPublicationGateBlocksLegacyEarlyPublicationUntilCoreIsReady) {
    BlockingPublicationHostState host;
    dartplant::HostApiBinding binding{};
    binding.user_data = &host;
    binding.hook = BlockingPublicationHook;
    binding.unhook = BlockingPublicationUnhook;
    binding.publication_policy = dartplant::HostPublicationPolicy::kLocalGate;

    dartplant::PublishedHostHook published;
    void* const target = reinterpret_cast<void*>(Replacement);
    void* const callback = reinterpret_cast<void*>(RetiredReplacement);
    EXPECT_EQ(DARTPLANT_OK, dartplant::PreparePublishedHostHook(
                                &published, &binding, reinterpret_cast<uintptr_t>(target), callback,
                                true, reinterpret_cast<void*>(uintptr_t{0x1234})));

    DartPlantStatus install_status = DARTPLANT_NOT_INITIALIZED;
    void* backup = nullptr;
    std::thread installer(
        [&] { install_status = dartplant::InstallPublishedHostHook(&published, &backup); });
    while (!host.replacement_published.load(std::memory_order_acquire)) std::this_thread::yield();

    std::atomic_bool route_finished{false};
    void* early_route = nullptr;
    bool early_callback_pin = false;
    std::thread contender([&] {
        early_route =
            dartplant::AcquirePublishedHostHookRouteForTesting(&published, &early_callback_pin);
        route_finished.store(true, std::memory_order_release);
    });
    for (int attempt = 0; attempt < 10000; ++attempt) {
        if (route_finished.load(std::memory_order_acquire)) break;
        std::this_thread::yield();
    }
    EXPECT_TRUE(!route_finished.load(std::memory_order_acquire));
    EXPECT_TRUE(!host.hook_returned.load(std::memory_order_acquire));

    host.allow_hook_return.store(true, std::memory_order_release);
    installer.join();
    EXPECT_EQ(DARTPLANT_OK, install_status);
    EXPECT_TRUE(backup == target);

    // Before DartPlant has initialized/armed its HookRecord, an early CPU may
    // only remain blocked or be deliberately routed to the now-known original.
    dartplant::BypassPublishedHostHookToBackup(&published);
    contender.join();
    EXPECT_TRUE(route_finished.load(std::memory_order_acquire));
    EXPECT_TRUE(early_route == target);
    EXPECT_TRUE(!early_callback_pin);

    dartplant::ArmPublishedHostHook(&published);
    bool callback_pin = false;
    EXPECT_TRUE(dartplant::AcquirePublishedHostHookRouteForTesting(&published, &callback_pin) ==
                callback);
    EXPECT_TRUE(callback_pin);
    EXPECT_EQ(1U, dartplant::PublishedHostHookEntrantCount(&published));
    dartplant::ReleasePublishedHostHookEntrant(&published);
    EXPECT_EQ(0U, dartplant::PublishedHostHookEntrantCount(&published));
}

TEST_CASE(StrictPublishedFailureRetainsGateCookieForStaleFetches) {
    dartplant::HostApiBinding binding{};
    binding.hook = BlockingPublicationHook;
    binding.unhook = BlockingPublicationUnhook;
    binding.hook_with_publication = StrictFailureAfterPublicationHook;
    binding.publication_policy = dartplant::HostPublicationPolicy::kStrict;

    auto published = std::make_unique<dartplant::PublishedHostHook>();
    void* const target = reinterpret_cast<void*>(Replacement);
    void* const callback = reinterpret_cast<void*>(RetiredReplacement);
    EXPECT_EQ(DARTPLANT_OK, dartplant::PreparePublishedHostHook(
                                published.get(), &binding, reinterpret_cast<uintptr_t>(target),
                                callback, false, reinterpret_cast<void*>(uintptr_t{0x4321})));
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_HOOK_FAILED, dartplant::InstallPublishedHostHook(published.get(), &backup));
    EXPECT_TRUE(backup == nullptr);
    EXPECT_TRUE(published->ever_published);
    EXPECT_TRUE(!published->backend_installed);

    bool callback_pin = false;
    EXPECT_TRUE(dartplant::AcquirePublishedHostHookRouteForTesting(published.get(),
                                                                   &callback_pin) == target);
    EXPECT_TRUE(!callback_pin);

    // FAILED_AFTER_PUBLISHED may leave another CPU with a fetched gate branch.
    // Retaining only the executable page is insufficient because that page
    // embeds HostPublicationGate*. Keep the owner/cookie process-lifetime too.
    dartplant::PublishedHostHook* const retained = published.get();
    dartplant::RetainPublishedHostHookForProcessLifetime(std::move(published));
    EXPECT_TRUE(published == nullptr);
    EXPECT_TRUE(dartplant::AcquirePublishedHostHookRouteForTesting(retained, &callback_pin) ==
                target);
    EXPECT_TRUE(!callback_pin);
}

TEST_CASE(StrictNeverPublishedFailureLeavesNoBackendOwnership) {
    StrictPublicationHostState host;
    dartplant::HostApiBinding binding{};
    binding.user_data = &host;
    binding.unhook = StrictPublicationUnhook;
    binding.hook_with_publication = StrictNeverPublishedHook;
    binding.publication_policy = dartplant::HostPublicationPolicy::kStrict;

    dartplant::PublishedHostHook published;
    void* const target = reinterpret_cast<void*>(Replacement);
    EXPECT_EQ(DARTPLANT_OK, dartplant::PreparePublishedHostHook(
                                &published, &binding, reinterpret_cast<uintptr_t>(target),
                                reinterpret_cast<void*>(RetiredReplacement), false,
                                reinterpret_cast<void*>(uintptr_t{0x2468})));
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_HOOK_FAILED, dartplant::InstallPublishedHostHook(&published, &backup));
    EXPECT_TRUE(backup == nullptr);
    EXPECT_TRUE(published.gate.backup == nullptr);
    EXPECT_TRUE(!published.ever_published);
    EXPECT_TRUE(!published.backend_installed);
    EXPECT_EQ(DARTPLANT_OK, dartplant::UninstallPublishedHostHook(&published));
    EXPECT_EQ(0, host.unhook_calls.load(std::memory_order_acquire));
}

TEST_CASE(StrictRecoveryRequiredKeepsPhysicalBackendAndBypassesDartCallback) {
    StrictPublicationHostState host;
    dartplant::HostApiBinding binding{};
    binding.user_data = &host;
    binding.unhook = StrictPublicationUnhook;
    binding.hook_with_publication = StrictRecoveryRequiredHook;
    binding.publication_policy = dartplant::HostPublicationPolicy::kStrict;

    dartplant::PublishedHostHook published;
    void* const target = reinterpret_cast<void*>(Replacement);
    void* const callback = reinterpret_cast<void*>(RetiredReplacement);
    EXPECT_EQ(DARTPLANT_OK, dartplant::PreparePublishedHostHook(
                                &published, &binding, reinterpret_cast<uintptr_t>(target), callback,
                                false, reinterpret_cast<void*>(uintptr_t{0x5679})));
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_HOOK_FAILED, dartplant::InstallPublishedHostHook(&published, &backup));
    EXPECT_TRUE(backup == nullptr);
    EXPECT_TRUE(published.ever_published);
    EXPECT_TRUE(published.backend_installed);
    EXPECT_TRUE(published.gate.backup == target);

    bool callback_pin = false;
    EXPECT_TRUE(dartplant::AcquirePublishedHostHookRouteForTesting(&published, &callback_pin) ==
                target);
    EXPECT_TRUE(!callback_pin);
    EXPECT_EQ(0U, dartplant::PublishedHostHookEntrantCount(&published));
    // A failed installation can be explicitly closed and recovered by its
    // ORIGINAL immutable binding. The gate stays allocated for stale fetches.
    EXPECT_EQ(DARTPLANT_OK, dartplant::UninstallPublishedHostHook(&published));
    EXPECT_EQ(1, host.unhook_calls.load(std::memory_order_acquire));
    EXPECT_TRUE(!published.backend_installed);
    EXPECT_TRUE(published.ever_published);
    EXPECT_TRUE(dartplant::AcquirePublishedHostHookRouteForTesting(&published, &callback_pin) ==
                target);
    EXPECT_TRUE(!callback_pin);
}

TEST_CASE(StrictMissingBackupRetainsPhysicalOwnershipInsteadOfTrapping) {
    StrictPublicationHostState host;
    dartplant::HostApiBinding binding{};
    binding.user_data = &host;
    binding.unhook = StrictPublicationUnhook;
    binding.hook_with_publication = StrictBrokenSuccessWithoutBackupHook;
    binding.publication_policy = dartplant::HostPublicationPolicy::kStrict;

    dartplant::PublishedHostHook published;
    void* const target = reinterpret_cast<void*>(Replacement);
    EXPECT_EQ(DARTPLANT_OK, dartplant::PreparePublishedHostHook(
                                &published, &binding, reinterpret_cast<uintptr_t>(target),
                                reinterpret_cast<void*>(RetiredReplacement), false,
                                reinterpret_cast<void*>(uintptr_t{0x5680})));
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_HOOK_FAILED, dartplant::InstallPublishedHostHook(&published, &backup));
    EXPECT_TRUE(backup == nullptr);
    EXPECT_TRUE(published.ever_published);
    EXPECT_TRUE(published.backend_installed);
    EXPECT_TRUE(published.gate.backup == nullptr);
    // No replacement call can cross INSTALLING while there is no backup.
    EXPECT_EQ(DARTPLANT_OK, dartplant::UninstallPublishedHostHook(&published));
    EXPECT_TRUE(!published.backend_installed);
    EXPECT_EQ(1, host.unhook_calls.load(std::memory_order_acquire));
}

TEST_CASE(StrictSuccessfulPublicationPublishesBackupBeforeReplacement) {
    StrictPublicationHostState host;
    dartplant::HostApiBinding binding{};
    binding.user_data = &host;
    binding.unhook = StrictPublicationUnhook;
    binding.hook_with_publication = StrictSuccessfulPublicationHook;
    binding.publication_policy = dartplant::HostPublicationPolicy::kStrict;

    dartplant::PublishedHostHook published;
    void* const target = reinterpret_cast<void*>(Replacement);
    void* const callback = reinterpret_cast<void*>(RetiredReplacement);
    EXPECT_EQ(DARTPLANT_OK, dartplant::PreparePublishedHostHook(
                                &published, &binding, reinterpret_cast<uintptr_t>(target), callback,
                                false, reinterpret_cast<void*>(uintptr_t{0x1357})));
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::InstallPublishedHostHook(&published, &backup));
    EXPECT_TRUE(host.backup_ready.load(std::memory_order_acquire));
    EXPECT_TRUE(host.replacement_published.load(std::memory_order_acquire));
    EXPECT_TRUE(backup == target);
    EXPECT_TRUE(published.gate.backup == target);
    EXPECT_TRUE(published.ever_published);
    EXPECT_TRUE(published.backend_installed);

    dartplant::ArmPublishedHostHook(&published);
    bool callback_pin = false;
    EXPECT_TRUE(dartplant::AcquirePublishedHostHookRouteForTesting(&published, &callback_pin) ==
                callback);
    EXPECT_TRUE(!callback_pin);
    dartplant::BeginDrainPublishedHostHook(&published);
    EXPECT_EQ(DARTPLANT_OK, dartplant::UninstallPublishedHostHook(&published));
    EXPECT_EQ(1, host.unhook_calls.load(std::memory_order_acquire));
}

TEST_CASE(PublishedHookDrainTransfersGateEntrantAndNeverUsesReclaimedBackup) {
    BlockingPublicationHostState host;
    host.allow_hook_return.store(true, std::memory_order_release);
    dartplant::HostApiBinding binding{};
    binding.user_data = &host;
    binding.hook = BlockingPublicationHook;
    binding.unhook = BlockingPublicationUnhook;
    binding.publication_policy = dartplant::HostPublicationPolicy::kLocalGate;

    auto published = std::make_unique<dartplant::PublishedHostHook>();
    void* const target = reinterpret_cast<void*>(Replacement);
    void* const callback = reinterpret_cast<void*>(RetiredReplacement);
    EXPECT_EQ(DARTPLANT_OK, dartplant::PreparePublishedHostHook(
                                published.get(), &binding, reinterpret_cast<uintptr_t>(target),
                                callback, true, reinterpret_cast<void*>(uintptr_t{0x5678})));
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::InstallPublishedHostHook(published.get(), &backup));
    dartplant::ArmPublishedHostHook(published.get());

    DartPlantHook hook{};
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.active.store(true, std::memory_order_release);
    hook.host_binding = &binding;
    hook.backend_installed.store(true, std::memory_order_release);
    hook.backup.store(backup, std::memory_order_release);
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->id = reinterpret_cast<uintptr_t>(target);
    hook.code_target->entry = reinterpret_cast<uintptr_t>(target);
    hook.published_entry_hook = std::move(published);

    bool callback_pin = false;
    EXPECT_TRUE(dartplant::AcquirePublishedHostHookRouteForTesting(hook.published_entry_hook.get(),
                                                                   &callback_pin) == callback);
    EXPECT_TRUE(callback_pin);
    EXPECT_EQ(1U, dartplant::PublishedHostHookEntrantCount(hook.published_entry_hook.get()));

    // Logical unhook closes the gate, notices the CPU that already crossed it,
    // and defers physical unhook instead of reclaiming backup underneath it.
    EXPECT_EQ(DARTPLANT_OK, dartplant::RemoveHook(&hook));
    EXPECT_EQ(0, host.unhook_calls.load(std::memory_order_acquire));
    EXPECT_TRUE(host.backup_alive.load(std::memory_order_acquire));
    EXPECT_TRUE(hook.state == dartplant::HookRecordState::kUnhooking);

    std::vector<std::shared_ptr<dartplant::DartPlantListenerRecord>> listeners;
    EXPECT_TRUE(dartplant::BeginInvocation(&hook, &listeners));
    EXPECT_TRUE(listeners.empty());
    dartplant::ReleasePublishedHostHookEntrant(&hook);
    EXPECT_EQ(0U, dartplant::PublishedHostHookEntrantCount(hook.published_entry_hook.get()));
    EXPECT_TRUE(host.backup_alive.load(std::memory_order_acquire));

    dartplant::InvocationExited(&hook);
    EXPECT_EQ(1, host.unhook_calls.load(std::memory_order_acquire));
    EXPECT_TRUE(!host.backup_alive.load(std::memory_order_acquire));
    EXPECT_TRUE(hook.state == dartplant::HookRecordState::kUnhooked);

    bool stale_callback_pin = false;
    EXPECT_TRUE(dartplant::AcquirePublishedHostHookRouteForTesting(hook.published_entry_hook.get(),
                                                                   &stale_callback_pin) == target);
    EXPECT_TRUE(!stale_callback_pin);
}

TEST_CASE(PublishedHookDrainAndEntrantRaceOnOneAtomicControlWord) {
    // Repeatedly race a DRAINING entrant against DRAINING->CLOSED. The packed
    // control word guarantees exactly two legal outcomes:
    //   1. entrant CAS wins: close observes entrants>0 and must defer unhook;
    //   2. close CAS wins: entrant cannot pin and eventually routes to target.
    // A split state/count implementation can admit the forbidden third case
    // where close observes zero after an entrant has already committed to the
    // callback path.
    constexpr int kRounds = 2000;
    for (int round = 0; round < kRounds; ++round) {
        BlockingPublicationHostState host;
        host.allow_hook_return.store(true, std::memory_order_release);
        dartplant::HostApiBinding binding{};
        binding.user_data = &host;
        binding.hook = BlockingPublicationHook;
        binding.unhook = BlockingPublicationUnhook;
        binding.publication_policy = dartplant::HostPublicationPolicy::kLocalGate;

        dartplant::PublishedHostHook published;
        void* const target = reinterpret_cast<void*>(Replacement);
        void* const callback = reinterpret_cast<void*>(RetiredReplacement);
        EXPECT_EQ(DARTPLANT_OK, dartplant::PreparePublishedHostHook(
                                    &published, &binding, reinterpret_cast<uintptr_t>(target),
                                    callback, true, reinterpret_cast<void*>(uintptr_t{0x9abc})));
        void* backup = nullptr;
        EXPECT_EQ(DARTPLANT_OK, dartplant::InstallPublishedHostHook(&published, &backup));
        dartplant::ArmPublishedHostHook(&published);
        dartplant::BeginDrainPublishedHostHook(&published);

        std::atomic_bool start{false};
        std::atomic_bool route_done{false};
        std::atomic_bool release_callback{false};
        void* route = nullptr;
        bool callback_pin = false;
        std::thread contender([&] {
            while (!start.load(std::memory_order_acquire)) std::this_thread::yield();
            route = dartplant::AcquirePublishedHostHookRouteForTesting(&published, &callback_pin);
            route_done.store(true, std::memory_order_release);
            if (callback_pin) {
                while (!release_callback.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                dartplant::ReleasePublishedHostHookEntrant(&published);
            }
        });

        start.store(true, std::memory_order_release);
        const bool closed = dartplant::ClosePublishedHostHook(&published);
        if (!closed) {
            while (!route_done.load(std::memory_order_acquire)) std::this_thread::yield();
            EXPECT_TRUE(callback_pin);
            EXPECT_TRUE(route == callback);
            EXPECT_EQ(1U, dartplant::PublishedHostHookEntrantCount(&published));
            EXPECT_EQ(0, host.unhook_calls.load(std::memory_order_acquire));
            release_callback.store(true, std::memory_order_release);
            contender.join();
            EXPECT_TRUE(dartplant::PublishedHostHookEntrantsIdle(&published));
            EXPECT_TRUE(dartplant::ClosePublishedHostHook(&published));
            EXPECT_EQ(DARTPLANT_OK, dartplant::UninstallPublishedHostHook(&published));
        } else {
            // Once close has won the same control-word race, a later entrant
            // CAS cannot still commit to callback. Complete physical unhook so
            // the waiting route can observe BYPASS_TARGET.
            EXPECT_EQ(DARTPLANT_OK, dartplant::UninstallPublishedHostHook(&published));
            contender.join();
            EXPECT_TRUE(!callback_pin);
            EXPECT_TRUE(route == target);
        }
        EXPECT_EQ(1, host.unhook_calls.load(std::memory_order_acquire));
    }
}

TEST_CASE(PublishedHookDrainingEntrantBecomesTrackedPassthrough) {
    BlockingPublicationHostState host;
    host.allow_hook_return.store(true, std::memory_order_release);
    dartplant::HostApiBinding binding{};
    binding.user_data = &host;
    binding.hook = BlockingPublicationHook;
    binding.unhook = BlockingPublicationUnhook;
    binding.publication_policy = dartplant::HostPublicationPolicy::kLocalGate;

    auto published = std::make_unique<dartplant::PublishedHostHook>();
    void* const target = reinterpret_cast<void*>(Replacement);
    void* const callback = reinterpret_cast<void*>(RetiredReplacement);
    EXPECT_EQ(DARTPLANT_OK, dartplant::PreparePublishedHostHook(
                                published.get(), &binding, reinterpret_cast<uintptr_t>(target),
                                callback, true, reinterpret_cast<void*>(uintptr_t{0xabcd})));
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::InstallPublishedHostHook(published.get(), &backup));
    dartplant::ArmPublishedHostHook(published.get());

    DartPlantHook hook{};
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.active.store(true, std::memory_order_release);
    hook.host_binding = &binding;
    hook.backend_installed.store(true, std::memory_order_release);
    hook.backup.store(backup, std::memory_order_release);
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->id = reinterpret_cast<uintptr_t>(target);
    hook.code_target->entry = reinterpret_cast<uintptr_t>(target);
    hook.published_entry_hook = std::move(published);

    // Model an already-running Dart body. Logical unhook must enter DRAINING
    // immediately, but cannot close the gate yet because this body may recurse.
    hook.in_flight = 1;
    EXPECT_EQ(DARTPLANT_OK, dartplant::RemoveHook(&hook));
    EXPECT_TRUE(hook.state == dartplant::HookRecordState::kUnhooking);
    EXPECT_EQ(0, host.unhook_calls.load(std::memory_order_acquire));

    bool callback_pin = false;
    EXPECT_TRUE(dartplant::AcquirePublishedHostHookRouteForTesting(hook.published_entry_hook.get(),
                                                                   &callback_pin) == callback);
    EXPECT_TRUE(callback_pin);

    // The draining entrant still reaches the dispatcher, where logical
    // callbacks are suppressed but the original Dart body is accounted for by
    // HookRecord::in_flight. It never bypasses directly through backend backup.
    std::vector<std::shared_ptr<dartplant::DartPlantListenerRecord>> listeners;
    EXPECT_TRUE(dartplant::BeginInvocation(&hook, &listeners));
    EXPECT_TRUE(listeners.empty());
    EXPECT_EQ(2U, hook.in_flight);
    dartplant::ReleasePublishedHostHookEntrant(&hook);

    // Retire the draining call and then the pre-existing body. Only the final
    // transition to zero may close the gate and reclaim backend backup.
    dartplant::InvocationExited(&hook);
    EXPECT_EQ(0, host.unhook_calls.load(std::memory_order_acquire));
    EXPECT_TRUE(host.backup_alive.load(std::memory_order_acquire));
    dartplant::InvocationExited(&hook);
    EXPECT_EQ(1, host.unhook_calls.load(std::memory_order_acquire));
    EXPECT_TRUE(!host.backup_alive.load(std::memory_order_acquire));
    EXPECT_TRUE(hook.state == dartplant::HookRecordState::kUnhooked);
}

TEST_CASE(LocalGateStaleGenerationTracksOriginalUntilPhysicalUnhook) {
    BlockingPublicationHostState host;
    host.allow_hook_return.store(true, std::memory_order_release);
    dartplant::HostApiBinding binding{};
    binding.user_data = &host;
    binding.hook = BlockingPublicationHook;
    binding.unhook = BlockingPublicationUnhook;
    binding.publication_policy = dartplant::HostPublicationPolicy::kLocalGate;

    auto published = std::make_unique<dartplant::PublishedHostHook>();
    void* const target = reinterpret_cast<void*>(Replacement);
    void* const callback = reinterpret_cast<void*>(RetiredReplacement);
    EXPECT_EQ(DARTPLANT_OK, dartplant::PreparePublishedHostHook(
                                published.get(), &binding, reinterpret_cast<uintptr_t>(target),
                                callback, true, reinterpret_cast<void*>(uintptr_t{0xdef0})));
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::InstallPublishedHostHook(published.get(), &backup));
    dartplant::ArmPublishedHostHook(published.get());

    DartPlantMethod method{};
    DartPlantHook hook{};
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.active.store(true, std::memory_order_release);
    hook.host_binding = &binding;
    hook.backend_installed.store(true, std::memory_order_release);
    hook.backup.store(backup, std::memory_order_release);
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->id = reinterpret_cast<uintptr_t>(target);
    hook.code_target->entry = reinterpret_cast<uintptr_t>(target);
    hook.method_storage = std::make_unique<DartPlantMethod>(method);
    hook.runtime_generation = std::make_shared<std::atomic_uint64_t>(7);
    hook.expected_runtime_generation = 7;
    hook.published_entry_hook = std::move(published);

    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OnEnter,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &method, options, 0, &listener,
                                                           hook.runtime_generation, 7));

    // The method identity becomes stale after the physical entry has already
    // been published. A CPU that crossed ARMED must still transfer the short
    // gate entrant into HookRecord::in_flight, but no stale logical callback is
    // allowed to run.
    hook.runtime_generation->store(8, std::memory_order_release);
    bool callback_pin = false;
    EXPECT_TRUE(dartplant::AcquirePublishedHostHookRouteForTesting(hook.published_entry_hook.get(),
                                                                   &callback_pin) == callback);
    EXPECT_TRUE(callback_pin);

    std::vector<std::shared_ptr<dartplant::DartPlantListenerRecord>> listeners;
    EXPECT_TRUE(dartplant::BeginInvocation(&hook, &listeners));
    EXPECT_TRUE(listeners.empty());
    EXPECT_EQ(1U, hook.in_flight);
    dartplant::ReleasePublishedHostHookEntrant(&hook);

    EXPECT_EQ(DARTPLANT_OK, dartplant::RemoveHook(&hook));
    EXPECT_TRUE(hook.state == dartplant::HookRecordState::kUnhooking);
    EXPECT_EQ(0, host.unhook_calls.load(std::memory_order_acquire));
    EXPECT_TRUE(host.backup_alive.load(std::memory_order_acquire));

    dartplant::InvocationExited(&hook);
    EXPECT_EQ(1, host.unhook_calls.load(std::memory_order_acquire));
    EXPECT_TRUE(!host.backup_alive.load(std::memory_order_acquire));
    EXPECT_TRUE(hook.state == dartplant::HookRecordState::kUnhooked);

    hook.runtime_generation->store(7, std::memory_order_release);
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

TEST_CASE(RuntimeRequiresMatchingAotModules) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";

    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    EXPECT_TRUE(runtime != nullptr);
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant_runtime_on_module_loaded(runtime, "", nullptr));
    dartplant_runtime_destroy(runtime);
}

TEST_CASE(LegacyMovingGcUnsafeRuntimeApisFailClosed) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    EXPECT_TRUE(runtime != nullptr);

    DartPlantLiveVmBootstrapOptions options{};
    options.struct_size = sizeof(options);
    DartPlantLiveVmBootstrapInfo info{};
    info.struct_size = sizeof(info);
    DartPlantLiveVmArm64Registers registers{};
    registers.struct_size = sizeof(registers);
    DartPlantObjectPoolEntryInfo pool_entry{};
    pool_entry.struct_size = sizeof(pool_entry);

#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    EXPECT_EQ(DARTPLANT_VM_BRIDGE_UNAVAILABLE,
              dartplant_runtime_bootstrap_live_vm(runtime, &options, &info));
    EXPECT_EQ(DARTPLANT_VM_BRIDGE_UNAVAILABLE,
              dartplant_runtime_bootstrap_live_vm_from_arm64_registers(runtime, &registers, &info));
    EXPECT_EQ(DARTPLANT_VM_BRIDGE_UNAVAILABLE,
              dartplant_runtime_read_global_object_pool_entry(runtime, 0, &pool_entry));
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

    dartplant_runtime_destroy(runtime);
}

TEST_CASE(RuntimeEngineAnchorDisambiguatesSameNameFlutterMappings) {
    auto make_module = [](const char* name, const char* path, uintptr_t start) {
        dartplant::ModuleImage module;
        module.name = name;
        module.path = path;
        module.build_id = "same-build";
        module.load_bias = start - 0x1000;
        module.executable_ranges.push_back({
            .start = start,
            .end = start + 0x1000,
            .file_offset = 0x1000,
            .virtual_address = 0x1000,
            .file_size = 0x1000,
        });
        return module;
    };

    const auto app = make_module("libapp.so", "/app/libapp.so", 0x100000);
    const auto engine_a = make_module("libflutter.so", "/engine/a/libflutter.so", 0x200000);
    const auto engine_b = make_module("libflutter.so", "/engine/b/libflutter.so", 0x300000);
    const std::vector<dartplant::ModuleImage> modules = {app, engine_a, engine_b};

    auto seed_runtime = [&](DartPlantRuntime* runtime) {
        DartPlantRuntimeProfile profile{};
        dartplant_runtime_profile_init_arm64_aot(&profile);
        profile.app_module_name = "libapp.so";
        profile.runtime_module_name = "libflutter.so";
        runtime->profile.Assign(profile);
        dartplant::RuntimeIsolateGroup(runtime).app_module = app;
        dartplant::FlutterSnapshotSource snapshot;
        snapshot.module_name = app.name;
        snapshot.module_path = app.path;
        snapshot.module_build_id = app.build_id;
        snapshot.snapshot_hash = "synthetic-engine-anchor";
        snapshot.snapshot_features = "arm64 android product compressed-pointers";
        snapshot.profile_name = "flutter-arm64-product-compressed";
        snapshot.isolate_instructions_va = 0x1000;
        snapshot.isolate_instructions_size = 0x1000;
        snapshot.isolate_instructions_runtime = 0x100000;
        snapshot.compressed_pointers = true;
        dartplant::RuntimeIsolateGroup(runtime).snapshot = snapshot;
        std::string error;
        EXPECT_TRUE(
            dartplant::RuntimeIsolateGroup(runtime).image_set.SetRoot(app, snapshot, 1, &error));
    };

    DartPlantRuntime ambiguous;
    seed_runtime(&ambiguous);
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, dartplant::RefreshRuntimeModules(&ambiguous, modules));
    EXPECT_TRUE(!dartplant::RuntimeEngine(&ambiguous).module.has_value());

    DartPlantRuntime anchored;
    seed_runtime(&anchored);
    dartplant::RuntimeEngine(&anchored).anchor = 0x300100;
    EXPECT_EQ(DARTPLANT_OK, dartplant::RefreshRuntimeModules(&anchored, modules));
    EXPECT_TRUE(dartplant::RuntimeEngine(&anchored).module.has_value());
    EXPECT_EQ(engine_b.path, dartplant::RuntimeEngine(&anchored).module->path);
    EXPECT_EQ(DARTPLANT_RUNTIME_IMAGES_READY, anchored.state);

    const uint64_t engine_b_generation = anchored.generation->load(std::memory_order_acquire);
    dartplant::RuntimeIsolateGroup(&anchored).live_snapshot_index.emplace();
    dartplant::RuntimeEngine(&anchored).anchor = 0x200100;
    EXPECT_EQ(DARTPLANT_OK, dartplant::RefreshRuntimeModules(&anchored, modules));
    EXPECT_TRUE(dartplant::RuntimeEngine(&anchored).module.has_value());
    EXPECT_EQ(engine_a.path, dartplant::RuntimeEngine(&anchored).module->path);
    EXPECT_EQ(engine_b_generation + 1, anchored.generation->load(std::memory_order_acquire));
    EXPECT_TRUE(!dartplant::RuntimeIsolateGroup(&anchored).live_snapshot_index.has_value());
    EXPECT_EQ(DARTPLANT_RUNTIME_IMAGES_READY, anchored.state);
}

TEST_CASE(RuntimeSemanticContextIgnoresMovingGcHeapAddresses) {
    DartPlantLiveVmContext before{};
    before.struct_size = sizeof(before);
    before.profile_version = 31201;
    before.isolate = 0x1000;
    before.isolate_group = 0x2000;
    before.class_table = 0x3000;
    before.cached_class_table_table = 0x4000;
    before.object_store = 0x5000;
    before.heap_base = 0x6000;
    before.pp = 0x7000;
    before.global_object_pool = 0x7001;
    before.object_pool_length = 128;

    DartPlantLiveVmContext after = before;
    after.isolate = 0x1100;
    after.cached_class_table_table = 0x4100;
    after.pp = 0x8000;
    after.global_object_pool = 0x8001;
    after.object_pool_length = 160;
    EXPECT_TRUE(dartplant::SameRuntimeIsolateGroupSemanticContext(before, after));

    after = before;
    after.object_store = 0x5100;
    EXPECT_FALSE(dartplant::SameRuntimeIsolateGroupSemanticContext(before, after));

    after = before;
    after.class_table = 0x3100;
    EXPECT_FALSE(dartplant::SameRuntimeIsolateGroupSemanticContext(before, after));

    after = before;
    after.isolate_group = 0x2100;
    EXPECT_FALSE(dartplant::SameRuntimeIsolateGroupSemanticContext(before, after));
}

TEST_CASE(RuntimeOwnerTreePreservesEngineChildrenAcrossAnchorSwitches) {
    auto make_module = [](const char* name, const char* path, uintptr_t start) {
        dartplant::ModuleImage module;
        module.name = name;
        module.path = path;
        module.build_id = "same-build";
        module.load_bias = start - 0x1000;
        module.executable_ranges.push_back({
            .start = start,
            .end = start + 0x1000,
            .file_offset = 0x1000,
            .virtual_address = 0x1000,
            .file_size = 0x1000,
        });
        return module;
    };
    const auto app = make_module("libapp.so", "/app/libapp.so", 0x100000);
    const auto engine_a = make_module("libflutter.so", "/engine/a/libflutter.so", 0x200000);
    const auto engine_b = make_module("libflutter.so", "/engine/b/libflutter.so", 0x300000);
    const std::vector<dartplant::ModuleImage> modules = {app, engine_a, engine_b};

    DartPlantRuntime runtime;
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libapp.so";
    profile.runtime_module_name = "libflutter.so";
    runtime.profile.Assign(profile);

    dartplant::FlutterSnapshotSource snapshot;
    snapshot.module_name = app.name;
    snapshot.module_path = app.path;
    snapshot.module_build_id = app.build_id;
    snapshot.snapshot_hash = "synthetic-owner-tree";
    snapshot.snapshot_features = "arm64 android product compressed-pointers";
    snapshot.profile_name = "flutter-arm64-product-compressed";
    snapshot.isolate_instructions_va = 0x1000;
    snapshot.isolate_instructions_size = 0x1000;
    snapshot.isolate_instructions_runtime = 0x100000;
    snapshot.compressed_pointers = true;

    auto seed_active_group = [&] {
        auto& group = dartplant::RuntimeIsolateGroup(&runtime);
        group.app_module = app;
        group.snapshot = snapshot;
        if (group.image_set.empty()) {
            std::string error;
            EXPECT_TRUE(group.image_set.SetRoot(
                app, snapshot, group.generation->load(std::memory_order_acquire), &error));
        }
    };

    dartplant::ActivateRuntimeEngineOwnerForAnchorLocked(&runtime, modules, 0x300100);
    seed_active_group();
    EXPECT_EQ(DARTPLANT_OK, dartplant::RefreshRuntimeModules(&runtime, modules));
    const size_t engine_b_index = runtime.process.active_engine_index;
    const auto engine_b_generation = dartplant::RuntimeIsolateGroup(&runtime).generation;
    const uint64_t engine_b_epoch = dartplant::RuntimeEngine(&runtime).incarnation_epoch;
    const uint64_t group_b_epoch = dartplant::RuntimeIsolateGroup(&runtime).incarnation_epoch;
    dartplant::RuntimeIsolateGroup(&runtime).live_snapshot_index.emplace();
    dartplant::SetRuntimeDiagnostics(&runtime, DARTPLANT_RESOLVE_COMPLETE,
                                     DARTPLANT_RESOLVE_RESOLVED, DARTPLANT_OK);
    dartplant::RuntimeDiagnostics(&runtime).function_candidate_count = 7;
    dartplant::ProjectActiveDiagnostics(&runtime);

    dartplant::ActivateRuntimeEngineOwnerForAnchorLocked(&runtime, modules, 0x200100);
    EXPECT_TRUE(runtime.process.active_engine_index != engine_b_index);
    seed_active_group();
    EXPECT_EQ(DARTPLANT_OK, dartplant::RefreshRuntimeModules(&runtime, modules));
    const size_t engine_a_index = runtime.process.active_engine_index;
    const auto engine_a_generation = dartplant::RuntimeIsolateGroup(&runtime).generation;
    EXPECT_TRUE(engine_a_generation != engine_b_generation);
    EXPECT_TRUE(runtime.process.engines.size() >= 2);
    EXPECT_EQ(engine_a.path, dartplant::RuntimeEngine(&runtime).module->path);
    dartplant::SetRuntimeDiagnostics(&runtime, DARTPLANT_RESOLVE_FUNCTION_IDENTITY,
                                     DARTPLANT_RESOLVE_REJECTED, DARTPLANT_METHOD_NOT_FOUND,
                                     DARTPLANT_REJECT_FUNCTION_NOT_FOUND);
    dartplant::RuntimeDiagnostics(&runtime).function_candidate_count = 3;
    dartplant::ProjectActiveDiagnostics(&runtime);

    dartplant::ActivateRuntimeEngineOwnerForAnchorLocked(&runtime, modules, 0x300100);
    EXPECT_EQ(engine_b_index, runtime.process.active_engine_index);
    EXPECT_TRUE(runtime.generation == engine_b_generation);
    EXPECT_EQ(engine_b.path, dartplant::RuntimeEngine(&runtime).module->path);
    EXPECT_EQ(engine_b_epoch, dartplant::RuntimeEngine(&runtime).incarnation_epoch);
    EXPECT_EQ(group_b_epoch, dartplant::RuntimeIsolateGroup(&runtime).incarnation_epoch);
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(&runtime).live_snapshot_index.has_value());
    EXPECT_EQ(7U, runtime.diagnostics.function_candidate_count);
    EXPECT_EQ(static_cast<uint8_t>(DARTPLANT_RESOLVE_COMPLETE),
              static_cast<uint8_t>(runtime.diagnostics.stage));

    dartplant::ActivateRuntimeEngineOwnerForAnchorLocked(&runtime, modules, 0x200100);
    EXPECT_EQ(engine_a_index, runtime.process.active_engine_index);
    EXPECT_TRUE(runtime.generation == engine_a_generation);
    EXPECT_EQ(engine_a.path, dartplant::RuntimeEngine(&runtime).module->path);
    EXPECT_EQ(3U, runtime.diagnostics.function_candidate_count);
    EXPECT_EQ(static_cast<uint8_t>(DARTPLANT_RESOLVE_FUNCTION_IDENTITY),
              static_cast<uint8_t>(runtime.diagnostics.stage));

    // A process refresh must maintain every live owner, not only the active
    // projection. Force both subtrees back to CREATED and verify the owner-tree
    // dispatcher republishes them while restoring the caller's active engine.
    runtime.process.active_engine_index = engine_b_index;
    for (const auto& engine : runtime.process.engines) {
        if (engine == nullptr || engine->retired) continue;
        for (const auto& group : engine->isolate_groups) {
            if (group == nullptr || group->retired) continue;
            group->runtime_state = DARTPLANT_RUNTIME_CREATED;
            group->profile_matched = false;
        }
    }
    dartplant::ProjectActiveGeneration(&runtime);
    dartplant::ProjectActiveRuntimeState(&runtime);
    EXPECT_EQ(DARTPLANT_OK, dartplant::RefreshRuntimeOwnerTree(&runtime, modules));
    EXPECT_EQ(engine_b_index, runtime.process.active_engine_index);
    EXPECT_TRUE(runtime.generation == engine_b_generation);
    for (const auto& engine : runtime.process.engines) {
        if (engine == nullptr || engine->retired) continue;
        for (const auto& group : engine->isolate_groups) {
            if (group == nullptr || group->retired) continue;
            EXPECT_TRUE(group->profile_matched);
            EXPECT_EQ(DARTPLANT_RUNTIME_IMAGES_READY, group->runtime_state);
        }
    }
}

TEST_CASE(RuntimeOwnerTreePreservesIsolateGroupImagesAndCapabilityBindings) {
    DartPlantRuntime runtime;
    auto& process = dartplant::RuntimeProcess(&runtime);
    auto& engine = dartplant::RuntimeEngine(&runtime);
    engine.incarnation_epoch = 7;
    process.next_isolate_group_incarnation_epoch = 12;

    dartplant::ModuleImage app;
    app.name = "libapp.so";
    app.path = "/app/libapp.so";
    app.build_id = "app-build";
    app.load_bias = 0x100000;
    app.executable_ranges.push_back({
        .start = 0x110000,
        .end = 0x112000,
        .file_offset = 0x10000,
        .virtual_address = 0x10000,
        .file_size = 0x2000,
    });
    dartplant::FlutterSnapshotSource snapshot;
    snapshot.module_name = app.name;
    snapshot.module_path = app.path;
    snapshot.module_build_id = app.build_id;
    snapshot.snapshot_hash = "group-owner-tree";
    snapshot.snapshot_features = "arm64 android product compressed-pointers";
    snapshot.profile_name = "flutter-arm64-product-compressed";
    snapshot.isolate_instructions_va = 0x10000;
    snapshot.isolate_instructions_size = 0x2000;
    snapshot.isolate_instructions_runtime = 0x110000;
    snapshot.compressed_pointers = true;

    auto& group_a = dartplant::RuntimeIsolateGroup(&runtime);
    group_a.incarnation_epoch = 11;
    group_a.isolate_group_identity = 0xaaaa;
    group_a.isolate_generation = 1;
    group_a.profile_matched = true;
    group_a.app_module = app;
    group_a.snapshot = snapshot;
    std::string error;
    EXPECT_TRUE(group_a.image_set.SetRoot(app, snapshot, 1, &error));
    dartplant::ModuleImage deferred_module = app;
    deferred_module.name = "libapp.so-2.part.so";
    deferred_module.path = "/app/libapp.so-2.part.so";
    deferred_module.build_id = "deferred-build";
    deferred_module.load_bias = 0x200000;
    deferred_module.executable_ranges[0].start = 0x210000;
    deferred_module.executable_ranges[0].end = 0x212000;
    dartplant::FlutterSnapshotSource deferred_snapshot = snapshot;
    deferred_snapshot.module_name = deferred_module.name;
    deferred_snapshot.module_path = deferred_module.path;
    deferred_snapshot.module_build_id = deferred_module.build_id;
    deferred_snapshot.isolate_instructions_runtime = 0x210000;
    deferred_snapshot.deferred_program_hash = 0x12345678;
    EXPECT_TRUE(group_a.image_set.AddDeferred(deferred_module, deferred_snapshot, 2, 1, &error));
    group_a.image_set.BindOwnerEpochs(engine.incarnation_epoch, group_a.incarnation_epoch);
    group_a.image_set.ActivateAll();
    const auto group_a_generation = group_a.generation;

    DartPlantMethod group_a_method{};
    group_a_method.module = app;
    group_a_method.runtime_generation = group_a_generation;
    group_a_method.expected_runtime_generation =
        group_a_generation->load(std::memory_order_acquire);
    group_a_method.function = std::make_shared<dartplant::DartFunctionHandle>();
    const auto* group_a_root = group_a.image_set.Root();
    EXPECT_TRUE(group_a_root != nullptr);
    group_a_method.function->image_id = group_a_root->id;
    group_a_method.function->owner = group_a_root->OwnerIdentity();
    EXPECT_TRUE(dartplant::IsCurrentRuntimeMethod(&runtime, &group_a_method));
    EXPECT_TRUE(dartplant::IsRuntimeMethodOwnerAlive(&runtime, &group_a_method));

    dartplant::vm_abi::AbiCandidateSet candidates{};
    candidates.profiles = {&dartplant::RuntimeProfiles()[0]};
    candidates.representative = candidates.profiles[0];
    const auto live_selection = dartplant::vm_abi::SelectCapabilityAbiSet(
        candidates, dartplant::vm_abi::kCapabilityLiveFunctionIndexLayout, {true});
    EXPECT_TRUE(group_a.capability_bindings.Bind(
        dartplant::vm_abi::kCapabilityLiveFunctionIndexLayout, live_selection));
    group_a.capability_bindings.StampOwner({
        .runtime_generation = 1,
        .engine_incarnation_epoch = 7,
        .isolate_group_incarnation_epoch = 11,
    });
    group_a.live_snapshot_index.emplace();

    DartPlantLiveVmContext context_b{};
    context_b.struct_size = sizeof(context_b);
    context_b.isolate_group = 0xbbbb;
    EXPECT_EQ(DARTPLANT_OK, dartplant::ActivateRuntimeIsolateGroupOwnerForContextLocked(
                                &runtime, context_b, snapshot));
    EXPECT_EQ(2U, engine.isolate_groups.size());
    EXPECT_TRUE(runtime.generation != group_a_generation);
    auto& group_b = dartplant::RuntimeIsolateGroup(&runtime);
    EXPECT_EQ(0xbbbbU, group_b.isolate_group_identity);
    EXPECT_EQ(12U, group_b.incarnation_epoch);
    EXPECT_FALSE(dartplant::IsCurrentRuntimeMethod(&runtime, &group_a_method));
    EXPECT_TRUE(dartplant::IsRuntimeMethodOwnerAlive(&runtime, &group_a_method));
    EXPECT_TRUE(group_b.profile_matched);
    EXPECT_TRUE(runtime.profile_matched);
    EXPECT_EQ(0U, group_b.capability_bindings.bindings.size());
    EXPECT_TRUE(!group_b.live_snapshot_index.has_value());
    EXPECT_EQ(2U, group_b.image_set.size());
    EXPECT_EQ(7U, group_b.image_set.Root()->engine_incarnation_epoch);
    EXPECT_EQ(12U, group_b.image_set.Root()->isolate_group_incarnation_epoch);
    EXPECT_EQ(0U, group_b.image_set.Root()->live_entry_count);
    const auto* group_b_deferred = group_b.image_set.FindByLoadingUnitId(2);
    EXPECT_TRUE(group_b_deferred != nullptr);
    EXPECT_EQ(0U, group_b_deferred->live_entry_count);
    EXPECT_FALSE(group_b_deferred->deferred_program_hash_vm_bound);

    DartPlantLiveVmContext context_a{};
    context_a.struct_size = sizeof(context_a);
    context_a.isolate_group = 0xaaaa;
    EXPECT_EQ(DARTPLANT_OK, dartplant::ActivateRuntimeIsolateGroupOwnerForContextLocked(
                                &runtime, context_a, snapshot));
    EXPECT_TRUE(runtime.generation == group_a_generation);
    EXPECT_EQ(11U, dartplant::RuntimeIsolateGroup(&runtime).incarnation_epoch);
    EXPECT_TRUE(runtime.profile_matched);
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(&runtime).live_snapshot_index.has_value());
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(&runtime).capability_bindings.FindForOwner(
                    dartplant::vm_abi::kCapabilityLiveFunctionIndexLayout,
                    {.runtime_generation = 1,
                     .engine_incarnation_epoch = 7,
                     .isolate_group_incarnation_epoch = 11}) != nullptr);
}

TEST_CASE(RuntimeOwnerTreeTreatsReusedIsolateGroupAddressAsNewIncarnation) {
    DartPlantRuntime runtime;
    auto& process = dartplant::RuntimeProcess(&runtime);
    auto& engine = dartplant::RuntimeEngine(&runtime);
    engine.incarnation_epoch = 7;
    process.next_isolate_group_incarnation_epoch = 12;

    dartplant::ModuleImage app;
    app.name = "libapp.so";
    app.path = "/app/libapp.so";
    app.build_id = "app-build";
    app.load_bias = 0x100000;
    app.executable_ranges.push_back({
        .start = 0x110000,
        .end = 0x112000,
        .file_offset = 0x10000,
        .virtual_address = 0x10000,
        .file_size = 0x2000,
    });
    process.modules = {app};

    dartplant::FlutterSnapshotSource snapshot;
    snapshot.module_name = app.name;
    snapshot.module_path = app.path;
    snapshot.module_build_id = app.build_id;
    snapshot.snapshot_hash = "reused-group-address";
    snapshot.snapshot_features = "arm64 android product compressed-pointers";
    snapshot.profile_name = "flutter-arm64-product-compressed";
    snapshot.isolate_instructions_va = 0x10000;
    snapshot.isolate_instructions_size = 0x2000;
    snapshot.isolate_instructions_runtime = 0x110000;
    snapshot.compressed_pointers = true;

    auto& old_group = dartplant::RuntimeIsolateGroup(&runtime);
    old_group.incarnation_epoch = 11;
    old_group.isolate_group_identity = 0xaaaa;
    old_group.isolate_generation = 1;
    old_group.app_module = app;
    old_group.snapshot = snapshot;
    DartPlantLiveVmContext old_context{};
    old_context.struct_size = sizeof(old_context);
    old_context.profile_version = 31201;
    old_context.isolate_group = 0xaaaa;
    old_context.class_table = 0x3000;
    old_context.object_store = 0x4000;
    old_context.heap_base = 0x5000;
    old_group.live_vm_context = old_context;
    std::string error;
    EXPECT_TRUE(old_group.image_set.SetRoot(app, snapshot, 1, &error));
    old_group.image_set.BindOwnerEpochs(engine.incarnation_epoch, old_group.incarnation_epoch);
    old_group.image_set.ActivateAll();
    auto* old_group_address = &old_group;

    DartPlantLiveVmContext recreated = old_context;
    // Simulate allocator address reuse after FlutterEngine/root-isolate
    // destruction: the IsolateGroup pointer is identical, while the native
    // root containers belong to the newly created physical group.
    recreated.class_table = 0x3100;
    recreated.object_store = 0x4100;
    EXPECT_EQ(DARTPLANT_OK, dartplant::ActivateRuntimeIsolateGroupOwnerForContextLocked(
                                &runtime, recreated, snapshot));

    EXPECT_TRUE(old_group_address->retired);
    EXPECT_EQ(2U, engine.isolate_groups.size());
    auto& replacement = dartplant::RuntimeIsolateGroup(&runtime);
    EXPECT_TRUE(&replacement != old_group_address);
    EXPECT_EQ(0xaaaaU, replacement.isolate_group_identity);
    EXPECT_EQ(12U, replacement.incarnation_epoch);
    EXPECT_TRUE(replacement.app_module.has_value());
    EXPECT_TRUE(replacement.snapshot.has_value());
    EXPECT_TRUE(replacement.image_set.Root() != nullptr);
    EXPECT_EQ(7U, replacement.image_set.Root()->engine_incarnation_epoch);
    EXPECT_EQ(12U, replacement.image_set.Root()->isolate_group_incarnation_epoch);
}

TEST_CASE(RuntimeOwnerTreeRecreatesRetiredEngineAsANewPhysicalIncarnation) {
    auto make_module = [](const char* name, const char* path, uintptr_t start) {
        dartplant::ModuleImage module;
        module.name = name;
        module.path = path;
        module.build_id = "stable-build";
        module.load_bias = start - 0x1000;
        module.executable_ranges.push_back({
            .start = start,
            .end = start + 0x1000,
            .file_offset = 0x1000,
            .virtual_address = 0x1000,
            .file_size = 0x1000,
        });
        return module;
    };

    const auto app = make_module("libapp.so", "/app/libapp.so", 0x100000);
    const auto engine_module = make_module("libflutter.so", "/engine/libflutter.so", 0x200000);
    const std::vector<dartplant::ModuleImage> full_modules = {app, engine_module};
    const std::vector<dartplant::ModuleImage> app_only_modules = {app};

    DartPlantRuntime runtime;
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libapp.so";
    profile.runtime_module_name = "libflutter.so";
    runtime.profile.Assign(profile);

    dartplant::FlutterSnapshotSource snapshot;
    snapshot.module_name = app.name;
    snapshot.module_path = app.path;
    snapshot.module_build_id = app.build_id;
    snapshot.snapshot_hash = "retired-engine-remap";
    snapshot.snapshot_features = "arm64 android product compressed-pointers";
    snapshot.profile_name = "flutter-arm64-product-compressed";
    snapshot.isolate_instructions_va = 0x1000;
    snapshot.isolate_instructions_size = 0x1000;
    snapshot.isolate_instructions_runtime = 0x100000;
    snapshot.compressed_pointers = true;

    auto seed_group_snapshot = [&] {
        auto& group = dartplant::RuntimeIsolateGroup(&runtime);
        group.app_module = app;
        group.snapshot = snapshot;
        group.retired = false;
        if (group.image_set.empty()) {
            std::string error;
            EXPECT_TRUE(group.image_set.SetRoot(
                app, snapshot, group.generation->load(std::memory_order_acquire), &error));
        }
    };

    dartplant::ActivateRuntimeEngineOwnerForAnchorLocked(&runtime, full_modules, 0x200100);
    seed_group_snapshot();
    EXPECT_EQ(DARTPLANT_OK, dartplant::RefreshRuntimeModules(&runtime, full_modules));
    auto* first_engine = &dartplant::RuntimeEngine(&runtime);
    auto* first_group = &dartplant::RuntimeIsolateGroup(&runtime);
    const uint64_t first_engine_epoch = first_engine->incarnation_epoch;
    const uint64_t first_group_epoch = first_group->incarnation_epoch;
    const auto first_generation = first_group->generation;
    EXPECT_TRUE(first_engine_epoch != 0);
    EXPECT_TRUE(first_group_epoch != 0);

    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant::RefreshRuntimeModules(&runtime, app_only_modules));
    EXPECT_TRUE(first_engine->retired);
    EXPECT_TRUE(first_group->retired);
    EXPECT_EQ(first_engine_epoch, first_engine->incarnation_epoch);
    EXPECT_EQ(first_group_epoch, first_group->incarnation_epoch);
    EXPECT_TRUE(runtime.generation == first_generation);

    dartplant::ActivateRuntimeEngineOwnerForAnchorLocked(&runtime, full_modules, 0x200100);
    EXPECT_TRUE(&dartplant::RuntimeEngine(&runtime) != first_engine);
    EXPECT_TRUE(runtime.generation != first_generation);
    seed_group_snapshot();
    EXPECT_EQ(DARTPLANT_OK, dartplant::RefreshRuntimeModules(&runtime, full_modules));
    const auto& second_engine = dartplant::RuntimeEngine(&runtime);
    const auto& second_group = dartplant::RuntimeIsolateGroup(&runtime);
    EXPECT_TRUE(!second_engine.retired);
    EXPECT_TRUE(!second_group.retired);
    EXPECT_TRUE(second_engine.incarnation_epoch != first_engine_epoch);
    EXPECT_TRUE(second_group.incarnation_epoch != first_group_epoch);
    EXPECT_TRUE(runtime.process.engines.size() >= 2);
    EXPECT_TRUE(first_engine->retired);
    EXPECT_EQ(first_engine_epoch, first_engine->incarnation_epoch);
}

TEST_CASE(RuntimeOwnerTreeDetectsEngineRemapWithoutPreUnload) {
    auto make_module = [](const char* name, const char* path, const char* build_id,
                          uintptr_t start) {
        dartplant::ModuleImage module;
        module.name = name;
        module.path = path;
        module.build_id = build_id;
        module.load_bias = start - 0x1000;
        module.executable_ranges.push_back({
            .start = start,
            .end = start + 0x1000,
            .file_offset = 0x1000,
            .virtual_address = 0x1000,
            .file_size = 0x1000,
        });
        return module;
    };

    const auto app = make_module("libapp.so", "/app/libapp.so", "app", 0x100000);
    const auto engine_v1 =
        make_module("libflutter.so", "/engine/libflutter.so", "engine-v1", 0x200000);
    const auto engine_v2 =
        make_module("libflutter.so", "/engine/libflutter.so", "engine-v2", 0x200000);

    DartPlantRuntime runtime;
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libapp.so";
    profile.runtime_module_name = "libflutter.so";
    runtime.profile.Assign(profile);

    dartplant::FlutterSnapshotSource snapshot;
    snapshot.module_name = app.name;
    snapshot.module_path = app.path;
    snapshot.module_build_id = app.build_id;
    snapshot.snapshot_hash = "engine-remap-without-pre-unload";
    snapshot.snapshot_features = "arm64 android product compressed-pointers";
    snapshot.profile_name = "flutter-arm64-product-compressed";
    snapshot.isolate_instructions_va = 0x1000;
    snapshot.isolate_instructions_size = 0x1000;
    snapshot.isolate_instructions_runtime = 0x100000;
    snapshot.compressed_pointers = true;

    const std::vector<dartplant::ModuleImage> first_modules = {app, engine_v1};
    dartplant::ActivateRuntimeEngineOwnerForAnchorLocked(&runtime, first_modules, 0x200100);
    auto& first_group_seed = dartplant::RuntimeIsolateGroup(&runtime);
    first_group_seed.app_module = app;
    first_group_seed.snapshot = snapshot;
    std::string error;
    EXPECT_TRUE(first_group_seed.image_set.SetRoot(
        app, snapshot, first_group_seed.generation->load(std::memory_order_acquire), &error));
    EXPECT_EQ(DARTPLANT_OK, dartplant::RefreshRuntimeModules(&runtime, first_modules));

    auto* first_engine = &dartplant::RuntimeEngine(&runtime);
    auto* first_group = &dartplant::RuntimeIsolateGroup(&runtime);
    const uint64_t first_engine_epoch = first_engine->incarnation_epoch;
    const uint64_t first_group_epoch = first_group->incarnation_epoch;
    const auto first_generation = first_group->generation;
    EXPECT_TRUE(first_engine_epoch != 0);
    EXPECT_TRUE(first_group_epoch != 0);

    const std::vector<dartplant::ModuleImage> remapped_modules = {app, engine_v2};
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant::RefreshRuntimeOwnerTree(&runtime, remapped_modules));
    EXPECT_TRUE(first_engine->retired);
    EXPECT_TRUE(first_group->retired);
    EXPECT_EQ(first_engine_epoch, first_engine->incarnation_epoch);
    EXPECT_EQ(first_group_epoch, first_group->incarnation_epoch);
    EXPECT_TRUE(first_engine->module.has_value());
    EXPECT_EQ("engine-v1", first_engine->module->build_id);

    auto& second_engine = dartplant::RuntimeEngine(&runtime);
    auto& second_group = dartplant::RuntimeIsolateGroup(&runtime);
    EXPECT_TRUE(&second_engine != first_engine);
    EXPECT_TRUE(second_engine.module.has_value());
    EXPECT_EQ("engine-v2", second_engine.module->build_id);
    EXPECT_TRUE(second_engine.incarnation_epoch != 0);
    EXPECT_TRUE(second_engine.incarnation_epoch != first_engine_epoch);
    EXPECT_TRUE(second_group.generation != first_generation);
    EXPECT_TRUE(!second_engine.retired);
}

TEST_CASE(RuntimeOwnerTreeDetectsAppRemapWithoutPreUnload) {
    auto make_module = [](const char* name, const char* path, const char* build_id,
                          uintptr_t start) {
        dartplant::ModuleImage module;
        module.name = name;
        module.path = path;
        module.build_id = build_id;
        module.load_bias = start - 0x1000;
        module.executable_ranges.push_back({
            .start = start,
            .end = start + 0x1000,
            .file_offset = 0x1000,
            .virtual_address = 0x1000,
            .file_size = 0x1000,
        });
        return module;
    };

    const auto app_v1 = make_module("libapp.so", "/app/libapp.so", "app-v1", 0x100000);
    const auto app_v2 = make_module("libapp.so", "/app/libapp.so", "app-v2", 0x100000);
    const auto engine = make_module("libflutter.so", "/engine/libflutter.so", "engine", 0x200000);

    DartPlantRuntime runtime;
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libapp.so";
    profile.runtime_module_name = "libflutter.so";
    runtime.profile.Assign(profile);

    dartplant::FlutterSnapshotSource snapshot;
    snapshot.module_name = app_v1.name;
    snapshot.module_path = app_v1.path;
    snapshot.module_build_id = app_v1.build_id;
    snapshot.snapshot_hash = "app-remap-without-pre-unload";
    snapshot.snapshot_features = "arm64 android product compressed-pointers";
    snapshot.profile_name = "flutter-arm64-product-compressed";
    snapshot.isolate_instructions_va = 0x1000;
    snapshot.isolate_instructions_size = 0x1000;
    snapshot.isolate_instructions_runtime = 0x100000;
    snapshot.compressed_pointers = true;

    const std::vector<dartplant::ModuleImage> first_modules = {app_v1, engine};
    dartplant::ActivateRuntimeEngineOwnerForAnchorLocked(&runtime, first_modules, 0x200100);
    auto& first_group_seed = dartplant::RuntimeIsolateGroup(&runtime);
    first_group_seed.app_module = app_v1;
    first_group_seed.snapshot = snapshot;
    std::string error;
    EXPECT_TRUE(first_group_seed.image_set.SetRoot(
        app_v1, snapshot, first_group_seed.generation->load(std::memory_order_acquire), &error));
    EXPECT_EQ(DARTPLANT_OK, dartplant::RefreshRuntimeModules(&runtime, first_modules));

    auto* first_engine = &dartplant::RuntimeEngine(&runtime);
    auto* first_group = &dartplant::RuntimeIsolateGroup(&runtime);
    const uint64_t first_engine_epoch = first_engine->incarnation_epoch;
    const uint64_t first_group_epoch = first_group->incarnation_epoch;
    const auto first_generation = first_group->generation;

    const std::vector<dartplant::ModuleImage> remapped_modules = {app_v2, engine};
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant::RefreshRuntimeOwnerTree(&runtime, remapped_modules));
    EXPECT_TRUE(!first_engine->retired);
    EXPECT_EQ(first_engine_epoch, first_engine->incarnation_epoch);
    EXPECT_TRUE(first_group->retired);
    EXPECT_EQ(first_group_epoch, first_group->incarnation_epoch);
    EXPECT_TRUE(first_group->app_module.has_value());
    EXPECT_EQ("app-v1", first_group->app_module->build_id);

    auto& second_group = dartplant::RuntimeIsolateGroup(&runtime);
    EXPECT_TRUE(&second_group != first_group);
    EXPECT_TRUE(second_group.generation != first_generation);
    EXPECT_TRUE(!second_group.retired);
    EXPECT_TRUE(second_group.app_module.has_value());
    EXPECT_EQ("app-v2", second_group.app_module->build_id);
    EXPECT_EQ(0U, second_group.incarnation_epoch);
}

TEST_CASE(RuntimeDestroyDrainsHooksOwnedByInactiveEngineGroups) {
    InstallTestHost(FakeHook, FakeUnhook);
    g_fake_unhook_calls = 0;

    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant-owner-tree-missing-app.so";
    profile.runtime_module_name = "libdartplant-owner-tree-missing-engine.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));

    auto& first_group = dartplant::RuntimeIsolateGroup(runtime);
    first_group.app_module = *module;
    const auto first_generation = first_group.generation;

    auto second_engine = std::make_unique<dartplant::RuntimeEngineState>();
    auto& second_group = *second_engine->isolate_groups[0];
    second_group.app_module = *module;
    const auto second_generation = second_group.generation;
    runtime->process.engines.push_back(std::move(second_engine));
    EXPECT_TRUE(first_generation != second_generation);

    DartPlantHook* first_hook = nullptr;
    DartPlantHook* second_hook = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(reinterpret_cast<uintptr_t>(ImageScopedRootTarget),
                                     reinterpret_cast<void*>(Replacement), &backup, &first_hook));
    backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(reinterpret_cast<uintptr_t>(ImageScopedDeferredTarget),
                                     reinterpret_cast<void*>(Replacement), &backup, &second_hook));
    first_hook->runtime_generation = first_generation;
    first_hook->expected_runtime_generation = first_generation->load(std::memory_order_acquire);
    second_hook->runtime_generation = second_generation;
    second_hook->expected_runtime_generation = second_generation->load(std::memory_order_acquire);

    dartplant_runtime_destroy(runtime);
    EXPECT_TRUE(!first_hook->active.load(std::memory_order_acquire));
    EXPECT_TRUE(!second_hook->active.load(std::memory_order_acquire));
    EXPECT_EQ(2, g_fake_unhook_calls);

    dartplant_release_hook(first_hook);
    dartplant_release_hook(second_hook);
    dartplant_reset();
    dlclose(fixture);
}

TEST_CASE(RuntimeEnginePreUnloadRetiresOnlyTheMatchingOwnerSubtree) {
    auto make_module = [](const char* name, const char* path, uintptr_t start) {
        dartplant::ModuleImage module;
        module.name = name;
        module.path = path;
        module.build_id = path;
        module.load_bias = start - 0x1000;
        module.executable_ranges.push_back({
            .start = start,
            .end = start + 0x1000,
            .file_offset = 0x1000,
            .virtual_address = 0x1000,
            .file_size = 0x1000,
        });
        return module;
    };
    auto make_snapshot = [](const dartplant::ModuleImage& app, uintptr_t instructions) {
        dartplant::FlutterSnapshotSource snapshot;
        snapshot.module_name = app.name;
        snapshot.module_path = app.path;
        snapshot.module_build_id = app.build_id;
        snapshot.snapshot_hash = app.path;
        snapshot.snapshot_features = "arm64 android product compressed-pointers";
        snapshot.profile_name = "flutter-arm64-product-compressed";
        snapshot.isolate_instructions_va = 0x1000;
        snapshot.isolate_instructions_size = 0x1000;
        snapshot.isolate_instructions_runtime = instructions;
        snapshot.compressed_pointers = true;
        return snapshot;
    };

    const auto app_a = make_module("libapp.so", "/app/a/libapp.so", 0x100000);
    const auto app_b = make_module("libapp.so", "/app/b/libapp.so", 0x180000);
    const auto engine_a = make_module("libflutter.so", "/engine/a/libflutter.so", 0x200000);
    const auto engine_b = make_module("libflutter.so", "/engine/b/libflutter.so", 0x300000);

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant-owner-tree-missing-app.so";
    profile.runtime_module_name = "libdartplant-owner-tree-missing-engine.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));

    {
        std::lock_guard lock(runtime->mutex);
        runtime->process.engines.clear();
        runtime->process.modules = {app_a, app_b, engine_a, engine_b};

        auto owner_a = std::make_unique<dartplant::RuntimeEngineState>();
        owner_a->module = engine_a;
        owner_a->anchor = 0x200100;
        owner_a->incarnation_epoch = 11;
        auto& group_a = *owner_a->isolate_groups[0];
        group_a.app_module = app_a;
        group_a.snapshot = make_snapshot(app_a, 0x100000);
        group_a.incarnation_epoch = 21;
        group_a.runtime_state = DARTPLANT_RUNTIME_READY;
        group_a.profile_matched = true;
        std::string error;
        EXPECT_TRUE(group_a.image_set.SetRoot(
            app_a, *group_a.snapshot, group_a.generation->load(std::memory_order_acquire), &error));
        group_a.image_set.BindOwnerEpochs(owner_a->incarnation_epoch, group_a.incarnation_epoch);
        group_a.image_set.ActivateAll();

        auto owner_b = std::make_unique<dartplant::RuntimeEngineState>();
        owner_b->module = engine_b;
        owner_b->anchor = 0x300100;
        owner_b->incarnation_epoch = 12;
        auto& group_b = *owner_b->isolate_groups[0];
        group_b.app_module = app_b;
        group_b.snapshot = make_snapshot(app_b, 0x180000);
        group_b.incarnation_epoch = 22;
        group_b.runtime_state = DARTPLANT_RUNTIME_READY;
        group_b.profile_matched = true;
        EXPECT_TRUE(group_b.image_set.SetRoot(
            app_b, *group_b.snapshot, group_b.generation->load(std::memory_order_acquire), &error));
        group_b.image_set.BindOwnerEpochs(owner_b->incarnation_epoch, group_b.incarnation_epoch);
        group_b.image_set.ActivateAll();

        runtime->process.engines.push_back(std::move(owner_a));
        runtime->process.engines.push_back(std::move(owner_b));
        runtime->process.active_engine_index = 1;
        dartplant::ProjectActiveGeneration(runtime);
        dartplant::ProjectActiveRuntimeState(runtime);
    }

    const auto sibling_generation = dartplant::RuntimeIsolateGroup(runtime).generation;
    const uint64_t sibling_engine_epoch = dartplant::RuntimeEngine(runtime).incarnation_epoch;
    const uint64_t sibling_group_epoch = dartplant::RuntimeIsolateGroup(runtime).incarnation_epoch;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_on_module_unloading(runtime, "/engine/a/libflutter.so", nullptr));

    EXPECT_EQ(1U, runtime->process.active_engine_index);
    EXPECT_TRUE(runtime->generation == sibling_generation);
    EXPECT_EQ(sibling_engine_epoch, dartplant::RuntimeEngine(runtime).incarnation_epoch);
    EXPECT_EQ(sibling_group_epoch, dartplant::RuntimeIsolateGroup(runtime).incarnation_epoch);
    EXPECT_TRUE(!dartplant::RuntimeEngine(runtime).retired);
    EXPECT_TRUE(!dartplant::RuntimeIsolateGroup(runtime).retired);
    EXPECT_TRUE(!dartplant::RuntimeIsolateGroup(runtime).image_set.empty());
    EXPECT_TRUE(runtime->process.engines[0]->retired);
    EXPECT_TRUE(runtime->process.engines[0]->isolate_groups[0]->retired);

    dartplant_runtime_destroy(runtime);
}

TEST_CASE(RuntimeDiagnosticsReportStructuredModuleRejection) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant-definitely-missing-app.so";
    profile.runtime_module_name = "libdartplant-definitely-missing-runtime.so";

    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    DartPlantResolutionDiagnostics diagnostics{};
    diagnostics.struct_size = sizeof(diagnostics);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_resolution_diagnostics(runtime, &diagnostics));
    EXPECT_EQ(static_cast<uint8_t>(DARTPLANT_RESOLVE_MODULE_SELECTION),
              static_cast<uint8_t>(diagnostics.stage));
    EXPECT_EQ(static_cast<uint8_t>(DARTPLANT_RESOLVE_REJECTED),
              static_cast<uint8_t>(diagnostics.outcome));
    EXPECT_EQ(static_cast<uint8_t>(DARTPLANT_REJECT_MODULE_NOT_FOUND),
              static_cast<uint8_t>(diagnostics.reject_reason));
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, diagnostics.status);
    EXPECT_EQ(0U, diagnostics.module_candidate_count);
    EXPECT_TRUE(diagnostics.runtime_generation != 0);
    dartplant_runtime_destroy(runtime);
}

TEST_CASE(RuntimeDestroyWaitsForPinnedOperations) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));

    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    EXPECT_TRUE(static_cast<bool>(operation));
    std::atomic_bool destroyed{false};
    std::thread destroyer([&] {
        dartplant_runtime_destroy(runtime);
        destroyed.store(true, std::memory_order_release);
    });

    bool closing = false;
    for (int attempt = 0; attempt < 100000; ++attempt) {
        auto probe = dartplant::AcquireRuntimeOperation(runtime);
        if (!probe) {
            closing = true;
            break;
        }
        std::this_thread::yield();
    }
    EXPECT_TRUE(closing);
    EXPECT_TRUE(!destroyed.load(std::memory_order_acquire));
    operation = {};
    destroyer.join();
    EXPECT_TRUE(destroyed.load(std::memory_order_acquire));
}

TEST_CASE(FailedHostHookDoesNotUnhookAnUnownedTarget) {
    InstallTestHost(FakeFailHook, FakeUnhook);
    g_fake_unhook_calls = 0;

    DartPlantHook* hook = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_HOOK_FAILED,
              dartplant::InstallHook(reinterpret_cast<uintptr_t>(RetiredReplacementLater),
                                     reinterpret_cast<void*>(Replacement), &backup, &hook));
    EXPECT_TRUE(hook == nullptr);
    EXPECT_TRUE(backup == nullptr);
    EXPECT_EQ(0, g_fake_unhook_calls);
}

TEST_CASE(RuntimeHookMethodHandleKeepsOuterOperationPinnedAcrossHelpers) {
    InstallTestHost(FakeHook, FakeUnhook);

    DartPlantCompilerAbiEvidence unrelated_evidence{};
    unrelated_evidence.struct_size = sizeof(unrelated_evidence);
    unrelated_evidence.snapshot_hash = "outer-pin-unrelated";
    unrelated_evidence.app_build_id = "outer-pin-unrelated";
    unrelated_evidence.code_fingerprint = "0000000000000000";
    unrelated_evidence.result_representation = DARTPLANT_ABI_REPRESENTATION_TAGGED;
    unrelated_evidence.library_uri = "package:unrelated/main.dart";
    unrelated_evidence.class_name = "Global";
    unrelated_evidence.function_name = "unrelated";
    unrelated_evidence.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    unrelated_evidence.entry_va = 0x1000;
    unrelated_evidence.code_size = 4;
    DartPlantArtifactBundle unrelated_bundle{};
    unrelated_bundle.struct_size = sizeof(unrelated_bundle);
    unrelated_bundle.version = DARTPLANT_ARTIFACT_BUNDLE_VERSION;
    unrelated_bundle.compiler_abi_evidence = &unrelated_evidence;
    unrelated_bundle.compiler_abi_evidence_count = 1;
    EXPECT_EQ(DARTPLANT_OK, dartplant_register_embedded_artifact_bundle(&unrelated_bundle));

    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto modules = dartplant::EnumerateModules();
    const auto module = dartplant::FindModule(modules, "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    SeedSyntheticLiveFunctionIndex(runtime, *module, target);

    uint32_t image_count = 0;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_image_count(runtime, &image_count));
    EXPECT_EQ(1U, image_count);
    DartPlantRuntimeImageInfo image_info{};
    image_info.struct_size = sizeof(image_info);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_image_info(runtime, 0, &image_info));
    EXPECT_EQ(1U, image_info.live_entry_count);
    EXPECT_EQ(1U, static_cast<uint32_t>(image_info.live_semantic_bound));

    alignas(DartPlantRuntimeImageInfo)
        std::array<std::byte, offsetof(DartPlantRuntimeImageInfo, incarnation_epoch)>
            legacy_image_storage{};
    auto* legacy_image = reinterpret_cast<DartPlantRuntimeImageInfo*>(legacy_image_storage.data());
    legacy_image->struct_size = static_cast<uint32_t>(legacy_image_storage.size());
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_image_info(runtime, 0, legacy_image));
    EXPECT_EQ(legacy_image_storage.size(), legacy_image->struct_size);
    EXPECT_EQ(image_info.image_id, legacy_image->image_id);
    EXPECT_EQ(image_info.live_entry_count, legacy_image->live_entry_count);

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "add",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &method));
    EXPECT_TRUE(method != nullptr);

    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OnEnter,
        .on_leave = OnLeave,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantStatus hook_status = DARTPLANT_OK;
    DartPlantHookHandle* handle = nullptr;

    // Hold runtime->mutex so hook_method_handle stops inside the first nested
    // helper after acquiring both its API-wide operation lease and the helper
    // lease. Seeing two active operations makes the outer pin an explicit,
    // deterministic part of this regression rather than relying on timing.
    std::unique_lock runtime_lock(runtime->mutex);
    std::thread hooker([&] {
        hook_status = dartplant_runtime_hook_method_handle(runtime, method, &options, &handle);
    });
    bool saw_outer_and_nested = false;
    for (int attempt = 0; attempt < 100000; ++attempt) {
        if (dartplant::RuntimeActiveOperationCountForTesting(runtime) >= 2) {
            saw_outer_and_nested = true;
            break;
        }
        std::this_thread::yield();
    }
    EXPECT_TRUE(saw_outer_and_nested);

    std::atomic_bool destroyed{false};
    std::thread destroyer([&] {
        dartplant_runtime_destroy(runtime);
        destroyed.store(true, std::memory_order_release);
    });
    bool closing = false;
    for (int attempt = 0; attempt < 100000; ++attempt) {
        auto probe = dartplant::AcquireRuntimeOperation(runtime);
        if (!probe) {
            closing = true;
            break;
        }
        std::this_thread::yield();
    }
    EXPECT_TRUE(closing);
    EXPECT_TRUE(!destroyed.load(std::memory_order_acquire));

    runtime_lock.unlock();
    hooker.join();
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, hook_status);
    EXPECT_TRUE(handle == nullptr);
    destroyer.join();
    EXPECT_TRUE(destroyed.load(std::memory_order_acquire));

    dartplant_release_method(method);
    dlclose(fixture);
}

TEST_CASE(FailedRuntimeHookInvalidationRetainsTargetOwnership) {
    InstallTestHost(FakeHook, FakeFailUnhook);
    g_fake_unhook_calls = 0;
    g_fake_fail_unhook_enabled = true;

    auto generation = std::make_shared<std::atomic_uint64_t>(1);
    DartPlantHook* hook = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(reinterpret_cast<uintptr_t>(Replacement),
                                     reinterpret_cast<void*>(Replacement), &backup, &hook));
    hook->runtime_generation = generation;
    hook->expected_runtime_generation = 1;
    EXPECT_EQ(DARTPLANT_UNHOOK_FAILED, dartplant::InvalidateRuntimeHooks(generation));
    EXPECT_EQ(1, g_fake_unhook_calls);

    DartPlantHook* duplicate = nullptr;
    backup = nullptr;
    EXPECT_EQ(DARTPLANT_ALREADY_HOOKED,
              dartplant::InstallHook(reinterpret_cast<uintptr_t>(Replacement),
                                     reinterpret_cast<void*>(Replacement), &backup, &duplicate));
    EXPECT_TRUE(duplicate == nullptr);

    InstallTestHost(FakeHook, FakeUnhook);
    EXPECT_EQ(DARTPLANT_UNHOOK_FAILED, dartplant_unhook(hook));
    EXPECT_EQ(2, g_fake_unhook_calls);
    g_fake_fail_unhook_enabled = false;
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook(hook));
    dartplant_release_hook(hook);
}

TEST_CASE(HostGroupRetirementPreventsCompleteOwnerAddressReuse) {
    InstallTestHost(FakeHook, FakeUnhook);
    g_fake_unhook_calls = 0;
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    SeedSyntheticLiveFunctionIndex(runtime, *module, target);
    auto& engine = dartplant::RuntimeEngine(runtime);
    auto& a = dartplant::RuntimeIsolateGroup(runtime);
    a.isolate_group_identity = 0xaaaa;
    a.live_vm_context->isolate_group = 0xaaaa;
    const auto context_a = *a.live_vm_context;
    const auto snapshot = *a.snapshot;
    const auto generation_a = a.generation;
    runtime->process.next_isolate_group_incarnation_epoch = 2;
    auto context_b = context_a;
    context_b.isolate_group = 0xbbbb;
    context_b.class_table = 0x3000;
    context_b.object_store = 0x4000;
    context_b.heap_base = 0x5000;
    EXPECT_EQ(DARTPLANT_OK, dartplant::ActivateRuntimeIsolateGroupOwnerForContextLocked(
                                runtime, context_b, snapshot));
    auto& b = dartplant::RuntimeIsolateGroup(runtime);
    b.live_vm_context = context_b;
    const auto old_epoch = b.incarnation_epoch;
    DartPlantMethod old_method;
    old_method.runtime_generation = b.generation;
    old_method.expected_runtime_generation = b.generation->load();
    old_method.module = *module;
    old_method.function = std::make_shared<dartplant::DartFunctionHandle>();
    old_method.function->image_id = b.image_set.Root()->id;
    old_method.function->owner = b.image_set.Root()->OwnerIdentity();

    DartPlantHook* hook_a = nullptr;
    DartPlantHook* hook_b = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(reinterpret_cast<uintptr_t>(ImageScopedRootTarget),
                                     reinterpret_cast<void*>(Replacement), &backup, &hook_a));
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(reinterpret_cast<uintptr_t>(ImageScopedDeferredTarget),
                                     reinterpret_cast<void*>(Replacement), &backup, &hook_b));
    hook_a->runtime_generation = generation_a;
    hook_a->expected_runtime_generation = generation_a->load();
    hook_b->runtime_generation = b.generation;
    hook_b->expected_runtime_generation = b.generation->load();
    EXPECT_EQ(DARTPLANT_OK, dartplant::ActivateRuntimeIsolateGroupOwnerForContextLocked(
                                runtime, context_a, snapshot));
    EXPECT_TRUE(dartplant::IsRuntimeMethodOwnerAlive(runtime, &old_method));
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant_runtime_retire_isolate_group(runtime, 999, old_epoch));
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, dartplant_runtime_retire_isolate_group(runtime, 1, 999));
    EXPECT_EQ(0, g_fake_unhook_calls);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_retire_isolate_group(runtime, 1, old_epoch));
    EXPECT_TRUE(runtime->generation == generation_a);
    EXPECT_TRUE(hook_a->active.load());
    EXPECT_FALSE(hook_b->active.load());
    EXPECT_EQ(1, g_fake_unhook_calls);
    EXPECT_TRUE(b.retired);
    EXPECT_FALSE(dartplant::IsRuntimeMethodOwnerAlive(runtime, &old_method));

    // Recycle every native address, not just IsolateGroup*. The explicit
    // retirement, rather than a different pointer tuple, must provide freshness.
    EXPECT_EQ(DARTPLANT_OK, dartplant::ActivateRuntimeIsolateGroupOwnerForContextLocked(
                                runtime, context_b, snapshot));
    const auto replacement_epoch = dartplant::RuntimeIsolateGroup(runtime).incarnation_epoch;
    EXPECT_TRUE(replacement_epoch > old_epoch);
    EXPECT_FALSE(dartplant::IsCurrentRuntimeMethod(runtime, &old_method));
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_retire_isolate_group(runtime, 1, old_epoch));
    EXPECT_EQ(replacement_epoch, dartplant::RuntimeIsolateGroup(runtime).incarnation_epoch);
    EXPECT_FALSE(dartplant::RuntimeIsolateGroup(runtime).retired);
    EXPECT_EQ(1, g_fake_unhook_calls);
    EXPECT_EQ(3U, engine.isolate_groups.size());
    dartplant_runtime_destroy(runtime);
    dartplant_release_hook(hook_a);
    dartplant_release_hook(hook_b);
    dlclose(fixture);
}

TEST_CASE(HostGroupRetirementRetainsDrainingOwnerUntilRetrySucceeds) {
    InstallTestHost(FakeHook, FakeFailUnhook);
    g_fake_fail_unhook_enabled = true;
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    SeedSyntheticLiveFunctionIndex(runtime, *module, target);
    auto& group = dartplant::RuntimeIsolateGroup(runtime);
    group.isolate_group_identity = 0xaaaa;
    group.live_vm_context->isolate_group = 0xaaaa;
    auto replacement = *group.live_vm_context;
    replacement.class_table = 0x1234;
    const auto snapshot = *group.snapshot;
    DartPlantHook* hook = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(reinterpret_cast<uintptr_t>(ImageScopedRootTarget),
                                     reinterpret_cast<void*>(Replacement), &backup, &hook));
    hook->runtime_generation = group.generation;
    hook->expected_runtime_generation = group.generation->load();
    EXPECT_EQ(DARTPLANT_UNHOOK_FAILED, dartplant_runtime_retire_isolate_group(runtime, 1, 1));
    EXPECT_FALSE(group.retired);
    EXPECT_TRUE(hook->backend_installed.load());
    EXPECT_FALSE(hook->active.load());
    EXPECT_EQ(static_cast<unsigned>(dartplant::RuntimeImageLifecycleState::kDraining),
              static_cast<unsigned>(group.image_set.Root()->lifecycle));
    EXPECT_EQ(DARTPLANT_UNHOOK_FAILED, dartplant::ActivateRuntimeIsolateGroupOwnerForContextLocked(
                                           runtime, replacement, snapshot));
    EXPECT_EQ(1U, dartplant::RuntimeEngine(runtime).isolate_groups.size());
    g_fake_fail_unhook_enabled = false;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_retire_isolate_group(runtime, 1, 1));
    EXPECT_TRUE(group.retired);
    EXPECT_TRUE(group.image_set.empty());
    EXPECT_FALSE(hook->backend_installed.load());
    dartplant_runtime_destroy(runtime);
    dartplant_release_hook(hook);
    dlclose(fixture);
}

TEST_CASE(RuntimeImageTransitionDoesNotPublishReplacementWhenDrainFails) {
    InstallTestHost(FakeHook, FakeFailUnhook);
    g_fake_unhook_calls = 0;
    g_fake_fail_unhook_enabled = true;

    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    SeedSyntheticLiveFunctionIndex(runtime, *module, target);

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "add",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &method));
    DartPlantHook* hook = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_hook_method_raw(
                  runtime, method, reinterpret_cast<void*>(Replacement), &backup, &hook));

    const auto* old_root = dartplant::RuntimeIsolateGroup(runtime).image_set.Root();
    EXPECT_TRUE(old_root != nullptr);
    const auto old_id = old_root->id;
    const auto old_epoch = old_root->incarnation_epoch;

    auto replacement_module = *module;
    replacement_module.build_id = module->build_id + "-replacement";
    auto replacement_snapshot = *dartplant::RuntimeIsolateGroup(runtime).snapshot;
    replacement_snapshot.module_build_id = replacement_module.build_id;
    dartplant::RuntimeImageSet staged;
    std::string error;
    EXPECT_TRUE(staged.SetRoot(replacement_module, replacement_snapshot,
                               runtime->generation->load(std::memory_order_acquire), &error));
    EXPECT_TRUE(staged.ReconcileOwnershipFrom(dartplant::RuntimeIsolateGroup(runtime).image_set));
    staged.BindOwnerEpochs(dartplant::RuntimeEngine(runtime).incarnation_epoch,
                           dartplant::RuntimeIsolateGroup(runtime).incarnation_epoch);
    const auto* staged_root = staged.Root();
    EXPECT_TRUE(staged_root != nullptr);
    EXPECT_EQ(old_id, staged_root->id);
    EXPECT_TRUE(old_epoch != staged_root->incarnation_epoch);

    const DartPlantStatus status = dartplant::TransitionRuntimeImages(
        runtime, std::move(staged), dartplant::RuntimeProcess(runtime).modules, false);
    EXPECT_EQ(DARTPLANT_UNHOOK_FAILED, status);
    EXPECT_EQ(1, g_fake_unhook_calls);
    const auto* retained_root = dartplant::RuntimeIsolateGroup(runtime).image_set.Root();
    EXPECT_TRUE(retained_root != nullptr);
    EXPECT_EQ(old_id, retained_root->id);
    EXPECT_EQ(old_epoch, retained_root->incarnation_epoch);
    EXPECT_EQ(static_cast<uint8_t>(dartplant::RuntimeImageLifecycleState::kDraining),
              static_cast<uint8_t>(retained_root->lifecycle));
    // Admission closes before backend drain. A failed physical unhook therefore
    // leaves the hook logically inactive but still backend-owned, while the
    // old RuntimeImage remains published only in DRAINING state.
    EXPECT_TRUE(!hook->active.load(std::memory_order_acquire));
    EXPECT_TRUE(hook->backend_installed.load(std::memory_order_acquire));
    EXPECT_TRUE(!dartplant::IsCurrentRuntimeMethod(runtime, method));

    g_fake_fail_unhook_enabled = false;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InvalidateRuntimeImageHooks(runtime->generation, old_id, old_epoch));
    dartplant_release_hook(hook);
    dartplant_release_method(method);
    dartplant_runtime_destroy(runtime);
    dlclose(fixture);
}

TEST_CASE(RuntimeImageTransitionPreservesStableDirectoryAcrossAdditiveDeferredImage) {
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    SeedSyntheticLiveFunctionIndex(runtime, *module, target);
    EXPECT_TRUE(dartplant::RuntimeProfileCount() != 0);
    const auto& vm_profile = dartplant::RuntimeProfiles()[0];

    auto& group = dartplant::RuntimeIsolateGroup(runtime);
    group.live_snapshot_index->vm_profile_version = vm_profile.live_vm.profile_version;
    group.live_snapshot_index->live_index_abi_key = dartplant::vm_abi::BuildCapabilityAbiKey(
        vm_profile, dartplant::vm_abi::kCapabilityLiveFunctionIndexLayout);
    group.live_snapshot_index->function_type_abi_key = dartplant::vm_abi::BuildCapabilityAbiKey(
        vm_profile, dartplant::vm_abi::kCapabilityFunctionTypeLayout);
    dartplant::StabilizeLiveSnapshotIndexForPublication(&*group.live_snapshot_index);
    const auto* old_root = group.image_set.Root();
    EXPECT_TRUE(old_root != nullptr);
    EXPECT_EQ(1U, old_root->live_entry_count);
    const auto old_root_id = old_root->id;
    const auto old_root_epoch = old_root->incarnation_epoch;

    const DartPlantMethodQuery root_query = {
        .struct_size = sizeof(root_query),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "add",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* retained_root_method = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_find_method(runtime, &root_query, &retained_root_method));
    EXPECT_TRUE(retained_root_method != nullptr);
    EXPECT_TRUE(dartplant::IsCurrentRuntimeMethod(runtime, retained_root_method));

    dartplant::ModuleImage deferred_module;
    deferred_module.name = "libdartplant_fixture.so-2.part.so";
    deferred_module.path = "/synthetic/libdartplant_fixture.so-2.part.so";
    deferred_module.build_id = "synthetic-deferred";
    deferred_module.load_bias = 0x500000;
    deferred_module.executable_ranges.push_back({
        .start = 0x501000,
        .end = 0x501100,
        .file_offset = 0x1000,
        .virtual_address = 0x1000,
        .file_size = 0x100,
    });
    dartplant::FlutterSnapshotSource deferred_snapshot = *group.snapshot;
    deferred_snapshot.module_name = deferred_module.name;
    deferred_snapshot.module_path = deferred_module.path;
    deferred_snapshot.module_build_id = deferred_module.build_id;
    deferred_snapshot.isolate_instructions_va = 0x1000;
    deferred_snapshot.isolate_instructions_runtime = 0x501000;
    deferred_snapshot.isolate_instructions_size = 0x100;
    deferred_snapshot.deferred_program_hash = 0x12345678;

    dartplant::RuntimeImageSet staged;
    std::string error;
    EXPECT_TRUE(staged.SetRoot(*module, *group.snapshot,
                               runtime->generation->load(std::memory_order_acquire), &error));
    EXPECT_TRUE(staged.AddDeferred(deferred_module, deferred_snapshot, 2,
                                   runtime->generation->load(std::memory_order_acquire), &error));
    EXPECT_TRUE(staged.ReconcileOwnershipFrom(group.image_set));
    staged.BindOwnerEpochs(dartplant::RuntimeEngine(runtime).incarnation_epoch,
                           group.incarnation_epoch);
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::TransitionRuntimeImages(
                  runtime, std::move(staged), dartplant::RuntimeProcess(runtime).modules, false));

    const auto* root = group.image_set.Root();
    EXPECT_TRUE(root != nullptr);
    EXPECT_EQ(old_root_id, root->id);
    EXPECT_EQ(old_root_epoch, root->incarnation_epoch);
    EXPECT_EQ(1U, root->live_entry_count);
    const auto* deferred = group.image_set.FindByLoadingUnitId(2);
    EXPECT_TRUE(deferred != nullptr);
    EXPECT_EQ(0U, deferred->live_entry_count);
    EXPECT_FALSE(deferred->deferred_program_hash_vm_bound);
    EXPECT_EQ(static_cast<int>(dartplant::RuntimeDeferredLoadState::kUnbound),
              static_cast<int>(deferred->deferred_load_state));
    EXPECT_TRUE(group.live_snapshot_index.has_value());
    EXPECT_TRUE(group.live_snapshot_index->stable_live_directory);
    EXPECT_EQ(1U, group.live_function_index_info.function_count);
    EXPECT_TRUE(dartplant::IsCurrentRuntimeMethod(runtime, retained_root_method));

    // A mapped deferred image can disappear before it ever contributes a
    // retained Function. Its exact live_entry_count==0 receipt is enough to
    // prove that pruning zero records is intentional; the surviving root
    // directory must not be thrown away and force a complete heap scan.
    const auto first_deferred_id = deferred->id;
    const auto first_deferred_epoch = deferred->incarnation_epoch;
    {
        auto inconsistent_index = *group.live_snapshot_index;
        auto inconsistent_info = group.live_function_index_info;
        dartplant::RuntimeImage inconsistent_owner = *deferred;
        inconsistent_owner.live_entry_count = 1;
        const std::array<dartplant::RuntimeImage, 1> inconsistent_retired = {inconsistent_owner};
        std::string prune_error;
        EXPECT_FALSE(dartplant::PruneStableLiveSnapshotIndexForImages(
            &inconsistent_index, inconsistent_retired, &inconsistent_info, &prune_error));
        EXPECT_EQ(1U, inconsistent_index.live_function_infos.size());
        EXPECT_EQ(1U, inconsistent_info.function_count);
    }
    dartplant::RuntimeImageSet without_pristine_deferred = group.image_set;
    EXPECT_TRUE(without_pristine_deferred.RemoveById(first_deferred_id));
    EXPECT_EQ(DARTPLANT_OK, dartplant::TransitionRuntimeImages(
                                runtime, std::move(without_pristine_deferred),
                                dartplant::RuntimeProcess(runtime).modules, false));
    EXPECT_TRUE(group.live_snapshot_index.has_value());
    EXPECT_TRUE(group.live_snapshot_index->stable_live_directory);
    EXPECT_EQ(1U, group.live_function_index_info.function_count);

    dartplant::RuntimeImageSet reloaded_images = group.image_set;
    EXPECT_TRUE(reloaded_images.AddDeferred(deferred_module, deferred_snapshot, 2,
                                            runtime->generation->load(std::memory_order_acquire),
                                            &error));
    reloaded_images.BindOwnerEpochs(dartplant::RuntimeEngine(runtime).incarnation_epoch,
                                    group.incarnation_epoch);
    EXPECT_EQ(DARTPLANT_OK, dartplant::TransitionRuntimeImages(
                                runtime, std::move(reloaded_images),
                                dartplant::RuntimeProcess(runtime).modules, false));
    deferred = group.image_set.FindByLoadingUnitId(2);
    EXPECT_TRUE(deferred != nullptr);
    EXPECT_TRUE(deferred->id != first_deferred_id ||
                deferred->incarnation_epoch != first_deferred_epoch);
    EXPECT_TRUE(deferred->incarnation_epoch != first_deferred_epoch);
    EXPECT_EQ(0U, deferred->live_entry_count);
    EXPECT_EQ(static_cast<int>(dartplant::RuntimeDeferredLoadState::kUnbound),
              static_cast<int>(deferred->deferred_load_state));
    EXPECT_TRUE(dartplant::CanExtendLiveSnapshotIndex(*group.live_snapshot_index, group.image_set,
                                                      vm_profile, vm_profile,
                                                      group.live_function_index_info));
    EXPECT_TRUE(dartplant::IsCurrentRuntimeMethod(runtime, retained_root_method));

    // Simulate the stable directory after this deferred unit has been loaded:
    // one root Function survives while one Function belongs exclusively to
    // the secondary image. A pre-unload transition must prune only the latter
    // instead of discarding the root directory and forcing a full VM scan on
    // the subsequent re-add.
    auto& stable_index = *group.live_snapshot_index;
    auto deferred_function = stable_index.functions.front();
    deferred_function.runtime_image_id = deferred->id;
    deferred_function.runtime_image_incarnation_epoch = deferred->incarnation_epoch;
    deferred_function.loading_unit_id = 2;
    deferred_function.owner_class_id = 43;
    deferred_function.owner_function_index = 0;
    deferred_function.library_uri = "package:fixture/deferred.dart";
    deferred_function.function_name = "deferredAdd";
    deferred_function.runtime_entry = 0x501000;
    deferred_function.code_entry = 0x501000;
    deferred_function.code_payload_start = 0x501000;
    deferred_function.code_instructions_length = 4;
    deferred_function.code_size = 4;
    stable_index.functions.push_back(deferred_function);

    auto deferred_info = stable_index.live_function_infos.front();
    deferred_info.runtime_image_id = deferred->id;
    deferred_info.runtime_image_incarnation_epoch = deferred->incarnation_epoch;
    deferred_info.loading_unit_id = 2;
    deferred_info.owner_class_id = 43;
    deferred_info.owner_function_index = 0;
    deferred_info.code_entry_point = 0x501000;
    deferred_info.function_entry_point = 0x501000;
    deferred_info.code_size = 4;
    deferred_info.entry_va = 0x1000;
    deferred_info.code_section_va = 0x1000;
    std::snprintf(deferred_info.library_uri, sizeof(deferred_info.library_uri), "%s",
                  "package:fixture/deferred.dart");
    std::snprintf(deferred_info.function_name, sizeof(deferred_info.function_name), "%s",
                  "deferredAdd");
    stable_index.live_function_infos.push_back(deferred_info);
    group.live_function_index_info.function_count = 2;
    group.live_function_index_info.code_target_count = 2;
    const std::array<dartplant::RuntimeImageId, 2> loaded_bindings = {old_root_id, deferred->id};
    EXPECT_TRUE(group.image_set.BindLiveEntries(loaded_bindings));
    const auto loaded_deferred_id = deferred->id;
    const auto loaded_deferred_epoch = deferred->incarnation_epoch;

    dartplant::RuntimeImageSet without_deferred = group.image_set;
    EXPECT_TRUE(without_deferred.RemoveById(loaded_deferred_id));
    EXPECT_EQ(DARTPLANT_OK, dartplant::TransitionRuntimeImages(
                                runtime, std::move(without_deferred),
                                dartplant::RuntimeProcess(runtime).modules, false));

    EXPECT_TRUE(group.live_snapshot_index.has_value());
    EXPECT_TRUE(group.live_snapshot_index->stable_live_directory);
    EXPECT_EQ(1U, group.live_function_index_info.function_count);
    EXPECT_EQ(1U, group.live_snapshot_index->live_function_infos.size());
    EXPECT_EQ(old_root_id, group.live_snapshot_index->live_function_infos.front().runtime_image_id);
    EXPECT_EQ(1U, group.image_set.Root()->live_entry_count);
    EXPECT_TRUE(group.image_set.FindByLoadingUnitId(2) == nullptr);
    EXPECT_TRUE(dartplant::IsCurrentRuntimeMethod(runtime, retained_root_method));

    // Reload after pruning a previously loaded deferred image. The stable
    // root directory must remain a valid delta base, while the retired
    // deferred owner is absent and the new image starts unbound.
    dartplant::RuntimeImageSet second_reload = group.image_set;
    EXPECT_TRUE(second_reload.AddDeferred(deferred_module, deferred_snapshot, 2,
                                          runtime->generation->load(std::memory_order_acquire),
                                          &error));
    second_reload.BindOwnerEpochs(dartplant::RuntimeEngine(runtime).incarnation_epoch,
                                  group.incarnation_epoch);
    EXPECT_EQ(DARTPLANT_OK, dartplant::TransitionRuntimeImages(
                                runtime, std::move(second_reload),
                                dartplant::RuntimeProcess(runtime).modules, false));
    const auto* second_deferred = group.image_set.FindByLoadingUnitId(2);
    EXPECT_TRUE(second_deferred != nullptr);
    EXPECT_TRUE(second_deferred->incarnation_epoch != loaded_deferred_epoch);
    EXPECT_EQ(0U, second_deferred->live_entry_count);
    EXPECT_TRUE(dartplant::CanExtendLiveSnapshotIndex(*group.live_snapshot_index, group.image_set,
                                                      vm_profile, vm_profile,
                                                      group.live_function_index_info));

    EXPECT_TRUE(dartplant::IsCurrentRuntimeMethod(runtime, retained_root_method));

    dartplant_release_method(retained_root_method);
    dartplant_runtime_destroy(runtime);
    dlclose(fixture);
}

TEST_CASE(RuntimePreUnloadDoesNotRetireOwnerWhenHookDrainFails) {
    InstallTestHost(FakeHook, FakeFailUnhook);
    g_fake_unhook_calls = 0;
    g_fake_fail_unhook_enabled = true;

    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    SeedSyntheticLiveFunctionIndex(runtime, *module, target);

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "add",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &method));
    DartPlantHook* hook = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_hook_method_raw(
                  runtime, method, reinterpret_cast<void*>(Replacement), &backup, &hook));

    const uint64_t engine_epoch = dartplant::RuntimeEngine(runtime).incarnation_epoch;
    const uint64_t group_epoch = dartplant::RuntimeIsolateGroup(runtime).incarnation_epoch;
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(runtime).live_snapshot_index.has_value());

    EXPECT_EQ(DARTPLANT_UNHOOK_FAILED,
              dartplant_runtime_on_module_unloading(runtime, module->path.c_str(), nullptr));
    EXPECT_EQ(1, g_fake_unhook_calls);
    EXPECT_TRUE(!dartplant::RuntimeEngine(runtime).retired);
    EXPECT_TRUE(!dartplant::RuntimeIsolateGroup(runtime).retired);
    EXPECT_EQ(engine_epoch, dartplant::RuntimeEngine(runtime).incarnation_epoch);
    EXPECT_EQ(group_epoch, dartplant::RuntimeIsolateGroup(runtime).incarnation_epoch);
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(runtime).live_snapshot_index.has_value());
    const auto* retained_root = dartplant::RuntimeIsolateGroup(runtime).image_set.Root();
    EXPECT_TRUE(retained_root != nullptr);
    EXPECT_EQ(static_cast<uint8_t>(dartplant::RuntimeImageLifecycleState::kDraining),
              static_cast<uint8_t>(retained_root->lifecycle));
    EXPECT_TRUE(!hook->active.load(std::memory_order_acquire));
    EXPECT_TRUE(hook->backend_installed.load(std::memory_order_acquire));

    g_fake_fail_unhook_enabled = false;
    EXPECT_EQ(DARTPLANT_OK, dartplant::InvalidateRuntimeHooks(runtime->generation));
    dartplant_release_hook(hook);
    dartplant_release_method(method);
    dartplant_runtime_destroy(runtime);
    dlclose(fixture);
}

TEST_CASE(HookUnhooksWithItsInstallingBackend) {
    InstallTestHost(FakeHook, BackendAUnhook);
    g_backend_a_unhook_calls = 0;
    g_backend_b_unhook_calls = 0;

    DartPlantHook* hook = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(reinterpret_cast<uintptr_t>(Replacement),
                                     reinterpret_cast<void*>(Replacement), &backup, &hook));
    InstallTestHost(FakeHook, BackendBUnhook);
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook(hook));
    EXPECT_EQ(1, g_backend_a_unhook_calls);
    EXPECT_EQ(0, g_backend_b_unhook_calls);
    dartplant_release_hook(hook);
}

TEST_CASE(ReturnOnlyFailedHookCleanupDoesNotCallBackendUnhook) {
    InstallTestHost(FakeHook, FakeUnhook);
    g_fake_unhook_calls = 0;

    DartPlantHook hook{};
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->id = reinterpret_cast<uintptr_t>(Replacement);
    hook.code_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    hook.state = dartplant::HookRecordState::kFailed;
    hook.backend_installed = false;

    EXPECT_EQ(DARTPLANT_OK, dartplant::RemoveHook(&hook));
    EXPECT_EQ(0, g_fake_unhook_calls);
    EXPECT_TRUE(hook.state == dartplant::HookRecordState::kUnhooked);
}

TEST_CASE(RetiredRuntimeHookRetainsBackendOwnership) {
    InstallTestHost(FakeHook, FakeUnhook);
    g_fake_unhook_calls = 0;

    auto generation = std::make_shared<std::atomic_uint64_t>(1);
    DartPlantHook* hook = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(reinterpret_cast<uintptr_t>(RetiredReplacement),
                                     reinterpret_cast<void*>(Replacement), &backup, &hook));
    hook->runtime_generation = generation;
    hook->expected_runtime_generation = 1;

    dartplant::RetireRuntimeHooks(generation);
    EXPECT_TRUE(!hook->active.load(std::memory_order_acquire));
    EXPECT_EQ(0, g_fake_unhook_calls);
    EXPECT_EQ(DARTPLANT_UNHOOK_FAILED, dartplant_unhook(hook));
    EXPECT_EQ(0, g_fake_unhook_calls);

    DartPlantHook* duplicate = nullptr;
    backup = nullptr;
    EXPECT_EQ(DARTPLANT_ALREADY_HOOKED,
              dartplant::InstallHook(reinterpret_cast<uintptr_t>(RetiredReplacement),
                                     reinterpret_cast<void*>(Replacement), &backup, &duplicate));
    EXPECT_TRUE(duplicate == nullptr);
    dartplant_release_hook(hook);
    dartplant_reset();
    EXPECT_EQ(0, g_fake_unhook_calls);
}

TEST_CASE(RetiredRuntimeHookDoesNotBlockLaterGenerationInvalidation) {
    InstallTestHost(FakeHook, FakeUnhook);
    g_fake_unhook_calls = 0;

    auto generation = std::make_shared<std::atomic_uint64_t>(1);
    DartPlantHook* retired = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(reinterpret_cast<uintptr_t>(RetiredReplacementLater),
                                     reinterpret_cast<void*>(Replacement), &backup, &retired));
    retired->runtime_generation = generation;
    retired->expected_runtime_generation = 1;
    dartplant::RetireRuntimeHooks(generation);

    generation->store(2, std::memory_order_release);
    EXPECT_EQ(DARTPLANT_OK, dartplant::InvalidateRuntimeHooks(generation));
    EXPECT_EQ(0, g_fake_unhook_calls);
    dartplant_release_hook(retired);
    dartplant_reset();
}

TEST_CASE(RuntimeImageHookInvalidationDoesNotTouchSiblingImages) {
    InstallTestHost(FakeHook, FakeUnhook);
    g_fake_unhook_calls = 0;

    auto generation = std::make_shared<std::atomic_uint64_t>(1);
    DartPlantHook* root_hook = nullptr;
    DartPlantHook* deferred_hook = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(reinterpret_cast<uintptr_t>(ImageScopedRootTarget),
                                     reinterpret_cast<void*>(Replacement), &backup, &root_hook));
    backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::InstallHook(
                                reinterpret_cast<uintptr_t>(ImageScopedDeferredTarget),
                                reinterpret_cast<void*>(Replacement), &backup, &deferred_hook));
    root_hook->runtime_generation = generation;
    root_hook->expected_runtime_generation = 1;
    root_hook->code_target->image_id = 1;
    deferred_hook->runtime_generation = generation;
    deferred_hook->expected_runtime_generation = 1;
    deferred_hook->code_target->image_id = 2;

    EXPECT_EQ(DARTPLANT_OK, dartplant::InvalidateRuntimeImageHooks(generation, 2));
    EXPECT_TRUE(root_hook->active.load(std::memory_order_acquire));
    EXPECT_TRUE(!deferred_hook->active.load(std::memory_order_acquire));
    EXPECT_EQ(1, g_fake_unhook_calls);
    EXPECT_EQ(1U, generation->load(std::memory_order_acquire));

    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook(root_hook));
    EXPECT_EQ(2, g_fake_unhook_calls);
    dartplant_release_hook(root_hook);
    dartplant_release_hook(deferred_hook);
    dartplant_reset();
}

TEST_CASE(RuntimePreUnloadInvalidatesHooksAndRejectsStaleMethods) {
    InstallTestHost(FakeHook, FakeUnhook);
    g_fake_unhook_calls = 0;

    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto modules = dartplant::EnumerateModules();
    const auto module = dartplant::FindModule(modules, "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    SeedSyntheticLiveFunctionIndex(runtime, *module, target);
    uint32_t image_count = 0;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_image_count(runtime, &image_count));
    EXPECT_EQ(1U, image_count);

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "add",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &method));
    DartPlantHook* hook = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_hook_method_raw(
                  runtime, method, reinterpret_cast<void*>(Replacement), &backup, &hook));
    EXPECT_TRUE(hook != nullptr && hook->active.load(std::memory_order_acquire));
    const uint64_t generation = runtime->generation->load(std::memory_order_acquire);

    dartplant::ModuleImage deferred_module;
    deferred_module.name = "libapp.so-2.part.so";
    deferred_module.path = "/feature/libapp.so-2.part.so";
    deferred_module.build_id = "deferred-build";
    const uintptr_t deferred_entry = reinterpret_cast<uintptr_t>(DeferredLifecycleTarget);
    deferred_module.load_bias = deferred_entry - 0x1000;
    deferred_module.executable_ranges.push_back({
        .start = deferred_entry,
        .end = deferred_entry + 0x100,
        .file_offset = 0x1000,
        .virtual_address = 0x1000,
        .file_size = 0x100,
    });
    dartplant::FlutterSnapshotSource deferred_snapshot;
    deferred_snapshot.module_name = deferred_module.name;
    deferred_snapshot.module_path = deferred_module.path;
    deferred_snapshot.module_build_id = deferred_module.build_id;
    deferred_snapshot.snapshot_hash =
        dartplant::RuntimeIsolateGroup(runtime).snapshot->snapshot_hash;
    deferred_snapshot.snapshot_features =
        dartplant::RuntimeIsolateGroup(runtime).snapshot->snapshot_features;
    deferred_snapshot.profile_name = dartplant::RuntimeIsolateGroup(runtime).snapshot->profile_name;
    deferred_snapshot.isolate_instructions_va = 0x1000;
    deferred_snapshot.isolate_instructions_size = 0x100;
    deferred_snapshot.isolate_instructions_runtime = deferred_entry;
    deferred_snapshot.compressed_pointers =
        dartplant::RuntimeIsolateGroup(runtime).snapshot->compressed_pointers;
    deferred_snapshot.deferred_program_hash = 0x12345678;
    // This is a pre-unload event: the mapping must still be visible to the
    // image transaction so it physically unhooks rather than merely retiring
    // an already-unmapped owner.
    dartplant::RuntimeProcess(runtime).modules.push_back(deferred_module);
    std::string image_error;
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(runtime).image_set.AddDeferred(
        deferred_module, deferred_snapshot, 2, generation, &image_error));
    dartplant::RuntimeIsolateGroup(runtime).image_set.BindOwnerEpochs(
        dartplant::RuntimeEngine(runtime).incarnation_epoch,
        dartplant::RuntimeIsolateGroup(runtime).incarnation_epoch);
    dartplant::RuntimeIsolateGroup(runtime).image_set.ActivateAll();
    const auto* deferred_image =
        dartplant::RuntimeIsolateGroup(runtime).image_set.FindByLoadingUnitId(2);
    EXPECT_TRUE(deferred_image != nullptr);
    const uint64_t deferred_image_id = deferred_image->id;
    const auto deferred_owner = deferred_image->OwnerIdentity();
    auto deferred_target = dartplant::RuntimeIsolateGroup(runtime).entry_targets.GetOrCreate(
        deferred_entry, 1, 0, 1, DARTPLANT_CODE_IDENTITY_UNIQUE, deferred_entry, 1,
        deferred_image_id, deferred_owner);
    EXPECT_TRUE(deferred_target != nullptr);

    DartPlantHook* deferred_hook = nullptr;
    backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(deferred_target, reinterpret_cast<void*>(Replacement), &backup,
                                     &deferred_hook));
    deferred_hook->runtime_generation = runtime->generation;
    deferred_hook->expected_runtime_generation = generation;

    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_on_module_unloading(
                                runtime, deferred_module.name.c_str(), nullptr));
    EXPECT_EQ(generation, runtime->generation->load(std::memory_order_acquire));
    EXPECT_TRUE(hook->active.load(std::memory_order_acquire));
    EXPECT_TRUE(!deferred_hook->active.load(std::memory_order_acquire));
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(runtime).image_set.FindByLoadingUnitId(2) ==
                nullptr);
    EXPECT_EQ(DARTPLANT_RUNTIME_IMAGES_READY, runtime->state);
    EXPECT_EQ(1, g_fake_unhook_calls);

    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_on_module_unloading(runtime, "libunrelated.so", nullptr));
    EXPECT_EQ(generation, runtime->generation->load(std::memory_order_acquire));
    EXPECT_TRUE(hook->active.load(std::memory_order_acquire));

    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_on_module_unloading(runtime, module->name.c_str(), fixture));
    EXPECT_EQ(generation + 1, runtime->generation->load(std::memory_order_acquire));
    EXPECT_EQ(DARTPLANT_RUNTIME_CREATED, runtime->state);
    EXPECT_TRUE(!dartplant::RuntimeIsolateGroup(runtime).live_vm_context.has_value());
    EXPECT_TRUE(!dartplant::RuntimeIsolateGroup(runtime).live_snapshot_index.has_value());
    EXPECT_TRUE(!dartplant::RuntimeIsolateGroup(runtime).artifact_snapshot_index.has_value());
    image_count = 123;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_image_count(runtime, &image_count));
    EXPECT_EQ(0U, image_count);
    EXPECT_TRUE(!hook->active.load(std::memory_order_acquire));
    EXPECT_TRUE(method->function->code_target->HookRecord() == nullptr);
    EXPECT_EQ(2, g_fake_unhook_calls);

    DartPlantHook* stale_hook = nullptr;
    backup = nullptr;
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant_runtime_hook_method_raw(
                  runtime, method, reinterpret_cast<void*>(Replacement), &backup, &stale_hook));
    EXPECT_TRUE(stale_hook == nullptr);
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook(hook));
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook(deferred_hook));
    dartplant_release_hook(hook);
    dartplant_release_hook(deferred_hook);
    dartplant_release_method(method);
    dartplant_runtime_destroy(runtime);
    EXPECT_EQ(2, g_fake_unhook_calls);
    dlclose(fixture);
}

TEST_CASE(RuntimeResolvesMethodFromLiveFunctionIndexAndUsesHostHook) {
    InstallTestHost(FakeHook, FakeUnhook);
    g_fake_unhook_calls = 0;

    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto modules = dartplant::EnumerateModules();
    const auto module = dartplant::FindModule(modules, "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());
    EXPECT_TRUE(!module->executable_ranges.empty());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    SeedSyntheticLiveFunctionIndex(runtime, *module, target);

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "add",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &method));
    EXPECT_EQ(reinterpret_cast<uintptr_t>(target), dartplant_method_runtime_address(method));

    DartPlantResolutionDiagnostics diagnostics{};
    diagnostics.struct_size = sizeof(diagnostics);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_resolution_diagnostics(runtime, &diagnostics));
    EXPECT_EQ(static_cast<uint8_t>(DARTPLANT_RESOLVE_COMPLETE),
              static_cast<uint8_t>(diagnostics.stage));
    EXPECT_EQ(static_cast<uint8_t>(DARTPLANT_RESOLVE_RESOLVED),
              static_cast<uint8_t>(diagnostics.outcome));
    EXPECT_EQ(1U, diagnostics.function_candidate_count);
    EXPECT_EQ(1U, diagnostics.code_alias_count);
    EXPECT_EQ(reinterpret_cast<uintptr_t>(target), diagnostics.selected_entry);

    DartPlantRuntimeInfo runtime_info{};
    runtime_info.struct_size = sizeof(runtime_info);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_info(runtime, &runtime_info));
    EXPECT_EQ(1U, static_cast<uint32_t>(runtime_info.live_function_index_ready));

    DartPlantHook* hook = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_hook_method_raw(
                  runtime, method, reinterpret_cast<void*>(Replacement), &backup, &hook));
    EXPECT_EQ(target, backup);
    EXPECT_TRUE(method->function != nullptr);
    EXPECT_TRUE(method->function->code_target != nullptr);
    EXPECT_TRUE(method->function->code_target->HookRecord() == hook);
    EXPECT_TRUE(hook->code_target == method->function->code_target);
    diagnostics = {};
    diagnostics.struct_size = sizeof(diagnostics);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_resolution_diagnostics(runtime, &diagnostics));
    EXPECT_EQ(static_cast<uint8_t>(DARTPLANT_RESOLVE_COMPLETE),
              static_cast<uint8_t>(diagnostics.stage));
    EXPECT_EQ(static_cast<uint8_t>(DARTPLANT_RESOLVE_RESOLVED),
              static_cast<uint8_t>(diagnostics.outcome));
    const uint64_t generation = runtime->generation->load(std::memory_order_acquire);

    auto resolver_duplicate = *module;
    resolver_duplicate.path += ".resolver-copy";
    dartplant::RuntimeProcess(runtime).modules.push_back(std::move(resolver_duplicate));
    DartPlantMethod* duplicate_safe_method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &duplicate_safe_method));
    EXPECT_EQ(reinterpret_cast<uintptr_t>(target),
              dartplant_method_runtime_address(duplicate_safe_method));
    dartplant_release_method(duplicate_safe_method);

    dartplant::StartRuntimeModuleRefreshWorker(nullptr);
    uint64_t refresh_epoch = 0;
    uint64_t first_refresh_epoch = 0;
    {
        std::lock_guard lock(runtime->mutex);
        for (int event = 0; event < 32; ++event) {
            (void) event;
            refresh_epoch = dartplant::ScheduleRuntimeModuleRefresh();
            if (first_refresh_epoch == 0) first_refresh_epoch = refresh_epoch;
        }
    }
    EXPECT_TRUE(first_refresh_epoch != 0);
    EXPECT_TRUE(refresh_epoch != 0);
    EXPECT_EQ(DARTPLANT_OK, dartplant::WaitForRuntimeModuleRefresh(refresh_epoch));
    EXPECT_EQ(DARTPLANT_OK, dartplant::WaitForRuntimeModuleRefresh(first_refresh_epoch));
    EXPECT_EQ(generation, runtime->generation->load(std::memory_order_acquire));
    EXPECT_EQ(DARTPLANT_RUNTIME_READY, runtime->state);
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(runtime).live_snapshot_index.has_value());
    EXPECT_TRUE(hook->active.load(std::memory_order_acquire));
    EXPECT_EQ(0, g_fake_unhook_calls);

    auto ambiguous_modules = modules;
    auto duplicate_module = *module;
    duplicate_module.path += ".namespace-copy";
    ambiguous_modules.push_back(std::move(duplicate_module));
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant::RefreshRuntimeModules(runtime, ambiguous_modules));
    EXPECT_EQ(generation + 1, runtime->generation->load(std::memory_order_acquire));
    EXPECT_EQ(DARTPLANT_RUNTIME_FAILED, runtime->state);
    EXPECT_TRUE(!hook->active.load(std::memory_order_acquire));
    EXPECT_TRUE(method->function->code_target->HookRecord() == nullptr);
    EXPECT_EQ(1, g_fake_unhook_calls);
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(runtime).retired);
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(runtime).app_module.has_value());
    EXPECT_TRUE(dartplant::RuntimeEngine(runtime).retired);
    EXPECT_TRUE(dartplant::RuntimeEngine(runtime).module.has_value());
    DartPlantHook* duplicate_hook = nullptr;
    backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::InstallHook(reinterpret_cast<uintptr_t>(target),
                                                   reinterpret_cast<void*>(Replacement), &backup,
                                                   &duplicate_hook));
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook(duplicate_hook));
    dartplant_release_hook(duplicate_hook);

    SeedSyntheticLiveFunctionIndex(runtime, *module, target);
    std::vector<dartplant::ModuleImage> missing_modules;
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant::RefreshRuntimeModules(runtime, missing_modules));
    EXPECT_EQ(generation + 2, runtime->generation->load(std::memory_order_acquire));
    EXPECT_TRUE(!dartplant::RuntimeIsolateGroup(runtime).live_snapshot_index.has_value());
    EXPECT_TRUE(!hook->active.load(std::memory_order_acquire));
    EXPECT_EQ(2, g_fake_unhook_calls);
    EXPECT_TRUE(method->function->code_target->HookRecord() == nullptr);
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook(hook));
    dartplant_release_hook(hook);

    SeedSyntheticLiveFunctionIndex(runtime, *module, target);
    DartPlantHook* stale_hook = nullptr;
    backup = nullptr;
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant_runtime_hook_method_raw(
                  runtime, method, reinterpret_cast<void*>(Replacement), &backup, &stale_hook));
    EXPECT_TRUE(stale_hook == nullptr);
    dartplant_release_method(method);

    DartPlantMethod* destroy_method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &destroy_method));
    DartPlantHook* destroy_hook = nullptr;
    backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_hook_method_raw(runtime, destroy_method,
                                                              reinterpret_cast<void*>(Replacement),
                                                              &backup, &destroy_hook));
    EXPECT_TRUE(destroy_hook->active.load(std::memory_order_acquire));
    dartplant_runtime_destroy(runtime);
    EXPECT_TRUE(!destroy_hook->active.load(std::memory_order_acquire));
    EXPECT_EQ(3, g_fake_unhook_calls);
    EXPECT_TRUE(destroy_method->function->code_target->HookRecord() == nullptr);
    dartplant_release_hook(destroy_hook);
    dartplant_release_method(destroy_method);
    const uint64_t after_destroy_epoch = dartplant::ScheduleRuntimeModuleRefresh();
    EXPECT_TRUE(after_destroy_epoch != 0);
    EXPECT_EQ(DARTPLANT_OK, dartplant::WaitForRuntimeModuleRefresh(after_destroy_epoch));
    dartplant_reset();
    dlclose(fixture);
}

TEST_CASE(RuntimeLiveIndexResolvesExactEntryKindsWithoutSplittingLogicalFunction) {
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());
    const uintptr_t base = reinterpret_cast<uintptr_t>(target);
    EXPECT_TRUE(module->ContainsExecutable(base, 16));

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    SeedSyntheticLiveFunctionIndex(runtime, *module, target);

    auto& index = *dartplant::RuntimeIsolateGroup(runtime).live_snapshot_index;
    index.functions[0].entry_va = 0x1000;
    index.functions[0].code_size = 16;
    index.functions[0].code_payload_start = base;
    index.functions[0].code_instructions_length = 16;
    index.functions[0].entry_alias_count = 1;
    const auto append_entry = [&](DartPlantEntryKind kind, uintptr_t entry) {
        auto function = index.functions[0];
        function.entry_kind = kind;
        function.runtime_entry = entry;
        function.code_entry = entry;
        function.entry_va = 0x1000 + (entry - base);
        function.code_size = 16 - (entry - base);
        function.entry_alias_count = 1;
        index.functions.push_back(std::move(function));
    };
    // Dart permits entry caches to alias. Exercise that explicitly: normal and
    // unchecked resolve to the same physical target but remain one Function.
    append_entry(DARTPLANT_ENTRY_UNCHECKED, base);
    append_entry(DARTPLANT_ENTRY_MONOMORPHIC, base + 4);
    append_entry(DARTPLANT_ENTRY_MONOMORPHIC_UNCHECKED, base + 8);
    auto& cached_info = index.live_function_infos[0];
    cached_info.code_size = 16;
    cached_info.function_entry_point = base;
    cached_info.code_entry_point = base;
    cached_info.function_unchecked_entry_point = base;
    cached_info.code_unchecked_entry_point = base;
    cached_info.code_monomorphic_entry_point = base + 4;
    cached_info.code_monomorphic_unchecked_entry_point = base + 8;
    cached_info.entry_va = 0x1000;
    cached_info.unchecked_entry_va = 0x1000;
    cached_info.monomorphic_entry_va = 0x1004;
    cached_info.monomorphic_unchecked_entry_va = 0x1008;
    cached_info.entry_kind_mask = 0x0f;
    for (auto& aliases : cached_info.entry_alias_counts) aliases = 1;

    const auto resolve = [&](DartPlantEntryKind kind, uintptr_t expected) {
        const DartPlantMethodQuery query = {
            .struct_size = sizeof(DartPlantMethodQuery),
            .library_uri = "package:fixture/main.dart",
            .class_name = "Fixture",
            .function_name = "add",
            .signature = "",
            .entry_kind = kind,
        };
        DartPlantMethod* method = nullptr;
        EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &method));
        EXPECT_TRUE(method != nullptr);
        EXPECT_EQ(expected, dartplant_method_runtime_address(method));
        return method;
    };

    DartPlantMethod* normal = resolve(DARTPLANT_ENTRY_DEFAULT, base);
    DartPlantMethod* unchecked = resolve(DARTPLANT_ENTRY_UNCHECKED, base);
    DartPlantMethod* monomorphic = resolve(DARTPLANT_ENTRY_MONOMORPHIC, base + 4);
    DartPlantMethod* monomorphic_unchecked =
        resolve(DARTPLANT_ENTRY_MONOMORPHIC_UNCHECKED, base + 8);
    EXPECT_TRUE(normal->function->code_target == unchecked->function->code_target);
    EXPECT_EQ(2U, normal->function->code_target->KnownAliasCount());
    EXPECT_FALSE(normal->function->code_target->IsShared());

    DartPlantLiveVmFunctionInfo info{};
    info.struct_size = sizeof(info);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_info(runtime, 0, &info));
    EXPECT_EQ(0x0fU, static_cast<uint32_t>(info.entry_kind_mask));
    EXPECT_EQ(base, info.code_entry_point);
    EXPECT_EQ(base, info.code_unchecked_entry_point);
    EXPECT_EQ(base + 4, info.code_monomorphic_entry_point);
    EXPECT_EQ(base + 8, info.code_monomorphic_unchecked_entry_point);
    EXPECT_EQ(1U, info.entry_alias_counts[DARTPLANT_ENTRY_DEFAULT]);
    EXPECT_EQ(1U, info.entry_alias_counts[DARTPLANT_ENTRY_UNCHECKED]);
    EXPECT_EQ(1U, dartplant::RuntimeIsolateGroup(runtime).live_function_index_info.function_count);

    DartPlantLiveVmFunctionInfo legacy_info{};
    legacy_info.struct_size = offsetof(DartPlantLiveVmFunctionInfo, entry_alias_counts);
    legacy_info.entry_alias_counts[0] = 0xfeedbeefU;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_info(runtime, 0, &legacy_info));
    EXPECT_EQ(offsetof(DartPlantLiveVmFunctionInfo, entry_alias_counts), legacy_info.struct_size);
    EXPECT_EQ(base, legacy_info.code_entry_point);
    EXPECT_EQ(16U, legacy_info.code_size);
    EXPECT_EQ(0xfeedbeefU, legacy_info.entry_alias_counts[0]);

    index.live_function_infos.clear();
    DartPlantLiveVmFunctionInfo inconsistent_info{};
    inconsistent_info.struct_size = sizeof(inconsistent_info);
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant_runtime_get_function_info(runtime, 0, &inconsistent_info));
    EXPECT_TRUE(std::string(dartplant_last_error()).find("cached live Function index") !=
                std::string::npos);

    dartplant_release_method(normal);
    dartplant_release_method(unchecked);
    dartplant_release_method(monomorphic);
    dartplant_release_method(monomorphic_unchecked);
    dartplant_runtime_destroy(runtime);
    dlclose(fixture);
}

TEST_CASE(LiveSnapshotPublicationDropsMovableHeapReceipts) {
    dartplant::SnapshotIndex index;
    dartplant::SnapshotFunction flattened;
    flattened.function_object = 0x1001;
    flattened.code_object = 0x2001;
    flattened.code_object_pool = 0x3001;
    flattened.owner_class = 0x4001;
    flattened.library = 0x5001;
    flattened.runtime_entry = 0x70000000;
    flattened.code_payload_start = 0x70000000;
    flattened.code_instructions_length = 32;
    index.functions.push_back(flattened);

    DartPlantLiveVmFunctionInfo info{};
    info.struct_size = sizeof(info);
    info.function = 0x1001;
    info.code = 0x2001;
    info.code_object_pool = 0x3001;
    info.owner_class = 0x4001;
    info.library = 0x5001;
    info.code_entry_point = 0x70000000;
    info.code_size = 32;
    info.entry_kind_mask = 0x01;
    index.live_function_infos.push_back(info);

    dartplant::StabilizeLiveSnapshotIndexForPublication(&index);
    EXPECT_EQ(0U, index.functions[0].function_object);
    EXPECT_EQ(0U, index.functions[0].code_object);
    EXPECT_EQ(0U, index.functions[0].code_object_pool);
    EXPECT_EQ(0U, index.functions[0].owner_class);
    EXPECT_EQ(0U, index.functions[0].library);
    EXPECT_EQ(0x70000000U, index.functions[0].runtime_entry);
    EXPECT_EQ(0U, index.live_function_infos[0].function);
    EXPECT_EQ(0U, index.live_function_infos[0].code);
    EXPECT_EQ(0U, index.live_function_infos[0].code_object_pool);
    EXPECT_EQ(0U, index.live_function_infos[0].owner_class);
    EXPECT_EQ(0U, index.live_function_infos[0].library);
    EXPECT_EQ(0x70000000U, index.live_function_infos[0].code_entry_point);
}

TEST_CASE(LiveSnapshotStableDirectoryResolvesWithoutMovableHeapReceipts) {
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    SeedSyntheticLiveFunctionIndex(runtime, *module, target);
    dartplant::StabilizeLiveSnapshotIndexForPublication(
        &*dartplant::RuntimeIsolateGroup(runtime).live_snapshot_index);

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(DartPlantMethodQuery),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "add",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &method));
    EXPECT_TRUE(method != nullptr);
    EXPECT_EQ(0U, method->function->function_object);
    EXPECT_EQ(0U, method->function->code_object);
    EXPECT_EQ(reinterpret_cast<uintptr_t>(target), dartplant_method_runtime_address(method));

    dartplant_release_method(method);
    dartplant_runtime_destroy(runtime);
    dlclose(fixture);
}

TEST_CASE(LiveSnapshotReuseRequiresExactOwnerImageAndCapabilityAbi) {
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());
    EXPECT_TRUE(dartplant::RuntimeProfileCount() != 0);
    const auto& vm_profile = dartplant::RuntimeProfiles()[0];

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    SeedSyntheticLiveFunctionIndex(runtime, *module, target);

    auto& group = dartplant::RuntimeIsolateGroup(runtime);
    auto& index = *group.live_snapshot_index;
    index.vm_profile_version = vm_profile.live_vm.profile_version;
    index.live_index_abi_key = dartplant::vm_abi::BuildCapabilityAbiKey(
        vm_profile, dartplant::vm_abi::kCapabilityLiveFunctionIndexLayout);
    index.function_type_abi_key = dartplant::vm_abi::BuildCapabilityAbiKey(
        vm_profile, dartplant::vm_abi::kCapabilityFunctionTypeLayout);
    dartplant::StabilizeLiveSnapshotIndexForPublication(&index);

    EXPECT_TRUE(dartplant::CanReuseLiveSnapshotIndex(index, group.image_set, vm_profile, vm_profile,
                                                     group.live_function_index_info));

    // A full observation may legitimately publish implicit/synthetic live
    // Functions that are not members of Class.functions. Their immutable
    // semantic directory remains reusable while the exact owner/image state
    // is unchanged. It is also a valid base for an additive deferred delta:
    // unchanged slotless records are carried forward verbatim, while every
    // changed deferred record must independently provide a stable owner slot.
    const uint32_t saved_owner_class_id = index.live_function_infos.front().owner_class_id;
    const uint32_t saved_owner_function_index =
        index.live_function_infos.front().owner_function_index;
    index.live_function_infos.front().owner_class_id = 0;
    index.live_function_infos.front().owner_function_index = UINT32_MAX;
    index.functions.front().owner_class_id = 0;
    index.functions.front().owner_function_index = UINT32_MAX;
    for (auto& semantic : index.live_function_semantics) {
        semantic.owner_class_id = 0;
        semantic.owner_function_index = UINT32_MAX;
    }
    EXPECT_TRUE(dartplant::CanReuseLiveSnapshotIndex(index, group.image_set, vm_profile, vm_profile,
                                                     group.live_function_index_info));
    EXPECT_TRUE(dartplant::CanExtendLiveSnapshotIndex(index, group.image_set, vm_profile,
                                                      vm_profile, group.live_function_index_info));
    dartplant::RuntimeImageSet slotless_rebound;
    std::string slotless_bind_error;
    EXPECT_TRUE(dartplant::BindStableLiveSnapshotImageSemantics(
        index, group.image_set, &slotless_rebound, &slotless_bind_error));
    EXPECT_EQ(group.image_set.Root()->live_entry_count, slotless_rebound.Root()->live_entry_count);
    index.live_function_infos.front().owner_class_id = saved_owner_class_id;
    index.live_function_infos.front().owner_function_index = saved_owner_function_index;
    index.functions.front().owner_class_id = saved_owner_class_id;
    index.functions.front().owner_function_index = saved_owner_function_index;
    for (auto& semantic : index.live_function_semantics) {
        semantic.owner_class_id = saved_owner_class_id;
        semantic.owner_function_index = saved_owner_function_index;
    }

    dartplant::RuntimeImageSet unbound_images = group.image_set;
    unbound_images.ResetSemanticBindings();
    unbound_images.ActivateAll();
    EXPECT_FALSE(dartplant::CanReuseLiveSnapshotIndex(index, unbound_images, vm_profile, vm_profile,
                                                      group.live_function_index_info));

    dartplant::RuntimeImageSet wrong_generation = group.image_set;
    wrong_generation.BindGeneration(runtime->generation->load(std::memory_order_acquire) + 1);
    EXPECT_FALSE(dartplant::CanReuseLiveSnapshotIndex(index, wrong_generation, vm_profile,
                                                      vm_profile, group.live_function_index_info));

    const std::string saved_function_type_key = index.function_type_abi_key;
    index.function_type_abi_key = "wrong-function-type-abi";
    EXPECT_FALSE(dartplant::CanReuseLiveSnapshotIndex(index, group.image_set, vm_profile,
                                                      vm_profile, group.live_function_index_info));
    index.function_type_abi_key = saved_function_type_key;

    index.stable_live_directory = false;
    EXPECT_FALSE(dartplant::CanReuseLiveSnapshotIndex(index, group.image_set, vm_profile,
                                                      vm_profile, group.live_function_index_info));
    index.stable_live_directory = true;

    dartplant::ModuleImage deferred_module;
    deferred_module.name = "libdartplant_fixture.so-2.part.so";
    deferred_module.path = "/synthetic/libdartplant_fixture.so-2.part.so";
    deferred_module.build_id = "synthetic-deferred";
    deferred_module.load_bias = 0x500000;
    deferred_module.executable_ranges.push_back({
        .start = 0x501000,
        .end = 0x501100,
        .file_offset = 0x1000,
        .virtual_address = 0x1000,
        .file_size = 0x100,
    });
    dartplant::FlutterSnapshotSource deferred_snapshot = *group.snapshot;
    deferred_snapshot.module_name = deferred_module.name;
    deferred_snapshot.module_path = deferred_module.path;
    deferred_snapshot.module_build_id = deferred_module.build_id;
    deferred_snapshot.isolate_instructions_va = 0x1000;
    deferred_snapshot.isolate_instructions_runtime = 0x501000;
    deferred_snapshot.isolate_instructions_size = 0x100;
    deferred_snapshot.deferred_program_hash = 0x12345678;
    std::string deferred_error;
    EXPECT_TRUE(group.image_set.AddDeferred(deferred_module, deferred_snapshot, 2,
                                            runtime->generation->load(std::memory_order_acquire),
                                            &deferred_error));
    group.image_set.BindOwnerEpochs(dartplant::RuntimeEngine(runtime).incarnation_epoch,
                                    group.incarnation_epoch);
    group.image_set.ActivateAll();

    const auto* deferred_image = group.image_set.FindByLoadingUnitId(2);
    EXPECT_TRUE(deferred_image != nullptr);
    EXPECT_EQ(static_cast<int>(dartplant::RuntimeDeferredLoadState::kUnbound),
              static_cast<int>(deferred_image->deferred_load_state));

    // Relaxing CanExtend() for unchanged slotless Functions must not permit a
    // slotless record owned by the image being refreshed. The incremental
    // merge has no durable identity with which to prove replacement of such a
    // record, so it must reject before touching the live heap.
    auto changed_slotless_base = index;
    auto changed_slotless_info = changed_slotless_base.live_function_infos.front();
    changed_slotless_info.runtime_image_id = deferred_image->id;
    changed_slotless_info.runtime_image_incarnation_epoch = deferred_image->incarnation_epoch;
    changed_slotless_info.engine_incarnation_epoch = deferred_image->engine_incarnation_epoch;
    changed_slotless_info.isolate_group_incarnation_epoch =
        deferred_image->isolate_group_incarnation_epoch;
    changed_slotless_info.runtime_generation = deferred_image->runtime_generation;
    changed_slotless_info.loading_unit_id = deferred_image->loading_unit_id;
    changed_slotless_info.owner_class_id = 0;
    changed_slotless_info.owner_function_index = UINT32_MAX;
    changed_slotless_base.live_function_infos.push_back(changed_slotless_info);
    DartPlantLiveVmFunctionIndexInfo changed_slotless_base_info = group.live_function_index_info;
    changed_slotless_base_info.function_count =
        static_cast<uint32_t>(changed_slotless_base.live_function_infos.size());
    DartPlantLiveVmFunctionIndexInfo changed_slotless_out{};
    changed_slotless_out.struct_size = sizeof(changed_slotless_out);
    DartPlantLiveVmContext unused_context{};
    unused_context.struct_size = sizeof(unused_context);
    const std::array<uint64_t, 1> changed_images = {deferred_image->id};
    std::string changed_slotless_error;
    EXPECT_FALSE(dartplant::BuildDeferredLiveSnapshotIndexIncrement(
                     changed_slotless_base, unused_context, {}, changed_images, vm_profile,
                     vm_profile, vm_profile, nullptr, nullptr, changed_slotless_base_info,
                     &changed_slotless_out, &changed_slotless_error)
                     .has_value());
    EXPECT_EQ(std::string("changed deferred image contains a slotless stable-directory record"),
              changed_slotless_error);

    EXPECT_FALSE(dartplant::CanReuseLiveSnapshotIndex(index, group.image_set, vm_profile,
                                                      vm_profile, group.live_function_index_info));
    EXPECT_TRUE(dartplant::CanExtendLiveSnapshotIndex(index, group.image_set, vm_profile,
                                                      vm_profile, group.live_function_index_info));
    EXPECT_TRUE(group.image_set.BindDeferredProgramHash(0x12345678));
    EXPECT_FALSE(dartplant::CanExtendLiveSnapshotIndex(index, group.image_set, vm_profile,
                                                       vm_profile, group.live_function_index_info));

    EXPECT_TRUE(group.image_set.BindDeferredLoadState(deferred_image->id, 2, false));
    deferred_image = group.image_set.FindByLoadingUnitId(2);
    EXPECT_TRUE(deferred_image != nullptr);
    EXPECT_EQ(static_cast<int>(dartplant::RuntimeDeferredLoadState::kNotLoaded),
              static_cast<int>(deferred_image->deferred_load_state));
    EXPECT_TRUE(dartplant::CanReuseLiveSnapshotIndex(index, group.image_set, vm_profile, vm_profile,
                                                     group.live_function_index_info));
    EXPECT_TRUE(dartplant::CanExtendLiveSnapshotIndex(index, group.image_set, vm_profile,
                                                      vm_profile, group.live_function_index_info));

    dartplant::RuntimeImageSet loaded_images = group.image_set;
    EXPECT_TRUE(loaded_images.BindDeferredLoadState(deferred_image->id, 2, true));
    EXPECT_FALSE(group.image_set.SameDeferredLoadStates(loaded_images));
    EXPECT_TRUE(group.image_set.SameDeferredLoadStates(group.image_set));
    EXPECT_FALSE(group.image_set.BindDeferredLoadState(deferred_image->id, 3, true));
    EXPECT_FALSE(group.image_set.BindDeferredLoadState(deferred_image->id + 1000, 2, true));

    loaded_images.ResetSemanticBindings();
    const auto* reset_deferred = loaded_images.FindByLoadingUnitId(2);
    EXPECT_TRUE(reset_deferred != nullptr);
    EXPECT_EQ(static_cast<int>(dartplant::RuntimeDeferredLoadState::kUnbound),
              static_cast<int>(reset_deferred->deferred_load_state));

    dartplant_runtime_destroy(runtime);
    dlclose(fixture);
}

TEST_CASE(RuntimeArtifactIndexAndAbiEvidenceBindExactUncheckedEntry) {
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    SeedSyntheticArtifactImage(runtime, *module, target, "entry-kind-artifact");

    const std::string fingerprint = dartplant::FingerprintCode(target, 1);
    DartPlantSnapshotFunctionInfo functions[2]{};
    for (auto& function : functions) {
        function.struct_size = sizeof(function);
        function.library_uri = "package:fixture/main.dart";
        function.class_name = "Fixture";
        function.function_name = "entryKindTarget";
        function.signature = "";
        function.entry_va = 0x1000;
        function.code_size = 1;
        function.code_section_va = 0x1000;
        function.fingerprint = fingerprint.c_str();
        function.code_identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
        function.physical_entry_alias_count = 1;
        function.function_kind = 0;
        function.closure_call_entry_only = 0;
    }
    functions[0].entry_kind = DARTPLANT_ENTRY_DEFAULT;
    functions[1].entry_kind = DARTPLANT_ENTRY_UNCHECKED;

    DartPlantSnapshotIndexInfo source{};
    source.struct_size = sizeof(source);
    source.module_name = module->name.c_str();
    source.module_build_id = module->build_id.c_str();
    source.snapshot_hash = "entry-kind-artifact";
    source.dart_version = "test";
    source.profile_version = "entry-kind-artifact";
    source.functions = functions;
    source.function_count = 2;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_register_snapshot_index(runtime, &source));

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "entryKindTarget",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_UNCHECKED,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &method));
    EXPECT_TRUE(method != nullptr);
    EXPECT_EQ(reinterpret_cast<uintptr_t>(target), dartplant_method_runtime_address(method));
    EXPECT_EQ(DARTPLANT_ENTRY_UNCHECKED, method->record.entry_kind);

    // The exact artifact has two names for the same address. There is no
    // live family directory yet, so its other two entries remain unknown.
    DartPlantHookPlan* plan = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_build_hook_plan(runtime, method, DARTPLANT_ENTRY_MASK_ALL, &plan));
    DartPlantHookCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_plan_get_coverage(plan, &receipt));
    EXPECT_EQ(1U, receipt.physical_target_count);
    EXPECT_EQ(3U, receipt.proven_entry_mask);
    EXPECT_EQ(DARTPLANT_COVERAGE_UNKNOWN, receipt.entries[DARTPLANT_ENTRY_MONOMORPHIC]);
    EXPECT_EQ(DARTPLANT_COVERAGE_UNKNOWN, receipt.entries[DARTPLANT_ENTRY_MONOMORPHIC_UNCHECKED]);
    DartPlantCallRelationDiagnostics relation{};
    relation.struct_size = sizeof(relation);
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_diagnose_call_relation(runtime, plan, nullptr, &relation));
    EXPECT_EQ(DARTPLANT_RELATION_CURRENT_OWNER | DARTPLANT_RELATION_ARTIFACT_ENTRY,
              relation.evidence_mask);
    EXPECT_EQ(3U, relation.proven_entry_mask);
    EXPECT_EQ(1U, relation.physical_target_count);
    dartplant_release_hook_plan(plan);

    DartPlantCompilerAbiEvidence evidence{};
    evidence.struct_size = sizeof(evidence);
    evidence.snapshot_hash = "entry-kind-artifact";
    evidence.app_build_id = module->build_id.c_str();
    evidence.code_fingerprint = fingerprint.c_str();
    evidence.parameter_count = 0;
    evidence.result_representation = DARTPLANT_ABI_REPRESENTATION_TAGGED;
    evidence.library_uri = "package:fixture/main.dart";
    evidence.class_name = "Fixture";
    evidence.function_name = "entryKindTarget";
    evidence.entry_kind = DARTPLANT_ENTRY_UNCHECKED;
    evidence.entry_va = 0x1000;
    evidence.code_size = 1;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_register_compiler_abi_evidence(runtime, method, &evidence));
    DartPlantMethodAbiInfo abi{};
    abi.struct_size = sizeof(abi);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_method_abi_info(runtime, method, &abi));
    EXPECT_EQ(DARTPLANT_METHOD_ABI_VERIFIED, abi.state);
    EXPECT_EQ(1U, static_cast<uint32_t>(abi.has_verified_call_layout));
    EXPECT_FALSE(method->function->code_target->IsShared());

    dartplant_release_method(method);
    dartplant_runtime_destroy(runtime);
    dlclose(fixture);
}

TEST_CASE(RuntimeArtifactSnapshotIndexBindsDroppedFunctionFailClosed) {
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto modules = dartplant::EnumerateModules();
    const auto module = dartplant::FindModule(modules, "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    SeedSyntheticLiveFunctionIndex(runtime, *module, target);

    const std::string fingerprint = dartplant::FingerprintCode(target, 1);
    DartPlantSnapshotFunctionInfo function{};
    function.struct_size = sizeof(function);
    function.library_uri = "package:fixture/main.dart";
    function.class_name = "Fixture";
    function.function_name = "dropped";
    function.signature = "";
    function.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    function.entry_va = 0x1000;
    function.code_size = 1;
    function.code_section_va = 0x1000;
    function.fingerprint = fingerprint.c_str();
    function.code_identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    function.physical_entry_alias_count = 1;

    DartPlantSnapshotIndexInfo source{};
    source.struct_size = sizeof(source);
    source.module_name = module->name.c_str();
    source.module_build_id = module->build_id.c_str();
    source.snapshot_hash = "synthetic-live-index";
    source.dart_version = "test";
    source.profile_version = "artifact-test-v1";
    source.functions = &function;
    source.function_count = 1;

    const char* saved_build_id = source.module_build_id;
    source.module_build_id = "wrong-build-id";
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant_runtime_register_snapshot_index(runtime, &source));
    source.module_build_id = saved_build_id;

    const char* saved_fingerprint = function.fingerprint;
    function.fingerprint = "0000000000000000";
    EXPECT_EQ(DARTPLANT_FINGERPRINT_MISMATCH,
              dartplant_runtime_register_snapshot_index(runtime, &source));
    function.fingerprint = saved_fingerprint;

    function.physical_entry_alias_count = 0;
    EXPECT_EQ(DARTPLANT_METADATA_INVALID,
              dartplant_runtime_register_snapshot_index(runtime, &source));
    function.physical_entry_alias_count = 1;

    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_register_snapshot_index(runtime, &source));
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT,
              dartplant_runtime_register_snapshot_index(runtime, &source));

    const DartPlantMethodQuery dropped_query = {
        .struct_size = sizeof(dropped_query),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "dropped",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* dropped = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &dropped_query, &dropped));
    EXPECT_TRUE(dropped != nullptr);
    EXPECT_EQ(reinterpret_cast<uintptr_t>(target), dartplant_method_runtime_address(dropped));
    EXPECT_TRUE(dropped->function != nullptr);
    EXPECT_TRUE(dropped->function->source == dartplant::DartFunctionSource::kOfflineSnapshotIndex);

    DartPlantCompilerAbiEvidence dropped_evidence{};
    dropped_evidence.struct_size = sizeof(dropped_evidence);
    dropped_evidence.snapshot_hash = "synthetic-live-index";
    dropped_evidence.app_build_id = module->build_id.c_str();
    dropped_evidence.code_fingerprint = fingerprint.c_str();
    dropped_evidence.parameter_representations = nullptr;
    dropped_evidence.parameter_count = 0;
    dropped_evidence.result_representation = DARTPLANT_ABI_REPRESENTATION_TAGGED;
    dropped_evidence.max_parameters_in_registers = 0;
    dropped_evidence.library_uri = "package:fixture/main.dart";
    dropped_evidence.class_name = "Fixture";
    dropped_evidence.function_name = "dropped";
    dropped_evidence.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    dropped_evidence.entry_va = 0x1000;
    dropped_evidence.code_size = 1;
    dropped_evidence.structural_schema_version = 1;
    dropped_evidence.structural_decoded_instructions = 4;
    dropped_evidence.structural_basic_block_count = 1;
    dropped_evidence.structural_relation_count = 3;
    dropped_evidence.structural_verified = 1;
    dropped_evidence.structural_reached_return = 1;

    const char* saved_function_name = dropped_evidence.function_name;
    dropped_evidence.function_name = "different";
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, dartplant_runtime_register_compiler_abi_evidence(
                                              runtime, dropped, &dropped_evidence));
    dropped_evidence.function_name = saved_function_name;
    const uint64_t saved_entry_va = dropped_evidence.entry_va;
    dropped_evidence.entry_va = 0x1004;
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, dartplant_runtime_register_compiler_abi_evidence(
                                              runtime, dropped, &dropped_evidence));
    dropped_evidence.entry_va = saved_entry_va;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_register_compiler_abi_evidence(runtime, dropped,
                                                                             &dropped_evidence));
    DartPlantResolutionDiagnostics evidence_diagnostics{};
    evidence_diagnostics.struct_size = sizeof(evidence_diagnostics);
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_get_resolution_diagnostics(runtime, &evidence_diagnostics));
    EXPECT_EQ(static_cast<uint8_t>(DARTPLANT_RESOLVE_STRUCTURAL_EVIDENCE),
              static_cast<uint8_t>(evidence_diagnostics.stage));
    EXPECT_EQ(static_cast<uint8_t>(DARTPLANT_RESOLVE_RESOLVED),
              static_cast<uint8_t>(evidence_diagnostics.outcome));
    EXPECT_EQ(1U, evidence_diagnostics.abi_provider_count);
    EXPECT_EQ(1U, evidence_diagnostics.structural_candidate_count);
    EXPECT_EQ(3U, evidence_diagnostics.structural_relation_count);
    DartPlantMethodAbiInfo dropped_abi{};
    dropped_abi.struct_size = sizeof(dropped_abi);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_method_abi_info(runtime, dropped, &dropped_abi));
    EXPECT_EQ(DARTPLANT_METHOD_ABI_VERIFIED, dropped_abi.state);
    EXPECT_EQ(0U, dropped_abi.parameter_count);
    EXPECT_EQ(1U, static_cast<uint32_t>(dropped_abi.has_verified_call_layout));
    EXPECT_TRUE(dropped->function->code_target->HasProvenUniqueIdentity());

    const DartPlantMethodQuery live_query = {
        .struct_size = sizeof(live_query),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "add",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* live = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &live_query, &live));
    EXPECT_TRUE(live != nullptr);
    EXPECT_TRUE(live->function != nullptr);
    EXPECT_TRUE(live->function->source == dartplant::DartFunctionSource::kLiveVm);
    EXPECT_TRUE(dropped->function->code_target->IsShared());
    dropped_abi = {};
    dropped_abi.struct_size = sizeof(dropped_abi);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_method_abi_info(runtime, dropped, &dropped_abi));
    EXPECT_EQ(DARTPLANT_METHOD_ABI_UNSUPPORTED, dropped_abi.state);
    EXPECT_EQ(0U, static_cast<uint32_t>(dropped_abi.has_verified_call_layout));
    EXPECT_TRUE(dartplant::FindRuntimeCallLayoutLocked(runtime, dropped) == nullptr);
    dartplant_release_method(live);

    // Restore the test-only entry target to its compiler-proven unique state so
    // the next registration reaches the formal-shape consistency check. A
    // later provider is not allowed to redefine the established dimension.
    {
        std::lock_guard target_lock(dropped->function->code_target->mutex);
        dropped->function->code_target->aliases.resize(1);
        dropped->function->code_target->reported_alias_count = 1;
        dropped->function->code_target->identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    }
    const DartPlantAbiRepresentation one_parameter[] = {DARTPLANT_ABI_REPRESENTATION_TAGGED};
    dropped_evidence.parameter_representations = one_parameter;
    dropped_evidence.parameter_count = 1;
    dropped_evidence.max_parameters_in_registers = 1;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, dartplant_runtime_register_compiler_abi_evidence(
                                             runtime, dropped, &dropped_evidence));
    dropped_abi = {};
    dropped_abi.struct_size = sizeof(dropped_abi);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_method_abi_info(runtime, dropped, &dropped_abi));
    EXPECT_EQ(DARTPLANT_METHOD_ABI_CONFLICTING, dropped_abi.state);
    EXPECT_EQ(0U, static_cast<uint32_t>(dropped_abi.has_verified_call_layout));
    dartplant_release_method(dropped);

    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(runtime).artifact_snapshot_index.has_value());
    dartplant::RuntimeIsolateGroup(runtime).artifact_snapshot_index->functions[0].fingerprint =
        "ffffffffffffffff";
    dropped = nullptr;
    EXPECT_EQ(DARTPLANT_FINGERPRINT_MISMATCH,
              dartplant_runtime_find_method(runtime, &dropped_query, &dropped));
    EXPECT_TRUE(dropped == nullptr);

    dartplant_runtime_destroy(runtime);
    dlclose(fixture);
}

TEST_CASE(EmbeddedArtifactRegistryOwnsDataAndMergesLateSnapshotBundles) {
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    constexpr char kSnapshotHash[] = "artifact-owned-late-merge";
    SeedSyntheticArtifactImage(runtime, *module, target, kSnapshotHash);

    const std::string fingerprint = dartplant::FingerprintCode(target, 1);
    DartPlantSnapshotFunctionInfo first_function{};
    first_function.struct_size = sizeof(first_function);
    first_function.library_uri = "package:artifact_owned/main.dart";
    first_function.class_name = "Global";
    first_function.function_name = "lateOne";
    first_function.signature = "";
    first_function.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    first_function.entry_va = 0x1000;
    first_function.code_size = 1;
    first_function.code_section_va = 0x1000;
    first_function.fingerprint = fingerprint.c_str();
    first_function.code_identity_proof = DARTPLANT_CODE_IDENTITY_SHARED;
    first_function.physical_entry_alias_count = 2;
    DartPlantSnapshotIndexInfo first_index{};
    first_index.struct_size = sizeof(first_index);
    first_index.module_name = module->name.c_str();
    first_index.module_build_id = module->build_id.c_str();
    first_index.snapshot_hash = kSnapshotHash;
    first_index.dart_version = "test";
    first_index.profile_version = "owned-v1";
    first_index.functions = &first_function;
    first_index.function_count = 1;
    DartPlantArtifactBundle first_bundle{};
    first_bundle.struct_size = sizeof(first_bundle);
    first_bundle.version = DARTPLANT_ARTIFACT_BUNDLE_VERSION;
    first_bundle.snapshot_index = &first_index;
    EXPECT_EQ(DARTPLANT_OK, dartplant_register_embedded_artifact_bundle(&first_bundle));

    // Registration owns a deep copy. Mutating every caller-visible pointer
    // after the call must not alter the lazily consumed artifact.
    first_function.function_name = "corruptedAfterRegistration";
    first_index.snapshot_hash = "corrupted-after-registration";
    EXPECT_EQ(DARTPLANT_OK, dartplant::BindRegisteredArtifactIndexIfReady(runtime));

    const DartPlantMethodQuery first_query = {
        .struct_size = sizeof(first_query),
        .library_uri = "package:artifact_owned/main.dart",
        .class_name = "Global",
        .function_name = "lateOne",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* first_method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &first_query, &first_method));
    EXPECT_TRUE(first_method != nullptr);
    dartplant_release_method(first_method);

    DartPlantSnapshotFunctionInfo second_function{};
    second_function.struct_size = sizeof(second_function);
    second_function.library_uri = "package:artifact_owned/main.dart";
    second_function.class_name = "Global";
    second_function.function_name = "lateTwo";
    second_function.signature = "";
    second_function.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    second_function.entry_va = 0x1000;
    second_function.code_size = 1;
    second_function.code_section_va = 0x1000;
    second_function.fingerprint = fingerprint.c_str();
    second_function.code_identity_proof = DARTPLANT_CODE_IDENTITY_SHARED;
    second_function.physical_entry_alias_count = 2;
    DartPlantSnapshotIndexInfo second_index{};
    second_index.struct_size = sizeof(second_index);
    second_index.module_name = module->name.c_str();
    second_index.module_build_id = module->build_id.c_str();
    second_index.snapshot_hash = kSnapshotHash;
    second_index.dart_version = "test";
    second_index.profile_version = "owned-v1";
    second_index.functions = &second_function;
    second_index.function_count = 1;
    DartPlantArtifactBundle second_bundle{};
    second_bundle.struct_size = sizeof(second_bundle);
    second_bundle.version = DARTPLANT_ARTIFACT_BUNDLE_VERSION;
    second_bundle.snapshot_index = &second_index;
    EXPECT_EQ(DARTPLANT_OK, dartplant_register_embedded_artifact_bundle(&second_bundle));

    // A registry generation change must rebuild the already-bound merged index
    // instead of silently ignoring a sidecar from a later-loaded DSO.
    EXPECT_EQ(DARTPLANT_OK, dartplant::BindRegisteredArtifactIndexIfReady(runtime));
    EXPECT_TRUE(dartplant::RuntimeIsolateGroup(runtime).artifact_snapshot_index.has_value());
    EXPECT_EQ(
        2U, static_cast<uint32_t>(
                dartplant::RuntimeIsolateGroup(runtime).artifact_snapshot_index->functions.size()));
    const DartPlantMethodQuery second_query = {
        .struct_size = sizeof(second_query),
        .library_uri = "package:artifact_owned/main.dart",
        .class_name = "Global",
        .function_name = "lateTwo",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* second_method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &second_query, &second_method));
    EXPECT_TRUE(second_method != nullptr);
    dartplant_release_method(second_method);

    dartplant_runtime_destroy(runtime);
    dlclose(fixture);
}

TEST_CASE(EmbeddedArtifactRegistryAcceptsPreviousV2NestedStructSizes) {
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    constexpr char kSnapshotHash[] = "artifact-v2-prefix-compat";
    SeedSyntheticArtifactImage(runtime, *module, target, kSnapshotHash);

    const std::string fingerprint = dartplant::FingerprintCode(target, 1);
    DartPlantSnapshotFunctionInfo function{};
    function.struct_size = offsetof(DartPlantSnapshotFunctionInfo, function_kind);
    function.library_uri = "package:artifact_v2/main.dart";
    function.class_name = "Global";
    function.function_name = "legacyV2";
    function.signature = "";
    function.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    function.entry_va = 0x1000;
    function.code_size = 1;
    function.code_section_va = 0x1000;
    function.fingerprint = fingerprint.c_str();
    function.code_identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    function.physical_entry_alias_count = 1;

    DartPlantSnapshotIndexInfo index{};
    index.struct_size = sizeof(index);
    index.module_name = module->name.c_str();
    index.module_build_id = module->build_id.c_str();
    index.snapshot_hash = kSnapshotHash;
    index.dart_version = "legacy-v2";
    index.profile_version = "legacy-v2";
    index.functions = &function;
    index.function_count = 1;

    DartPlantCompilerAbiEvidence evidence{};
    evidence.struct_size = offsetof(DartPlantCompilerAbiEvidence, structural_schema_version);
    evidence.snapshot_hash = kSnapshotHash;
    evidence.app_build_id = module->build_id.c_str();
    evidence.code_fingerprint = fingerprint.c_str();
    evidence.result_representation = DARTPLANT_ABI_REPRESENTATION_TAGGED;
    evidence.library_uri = "package:artifact_v2/main.dart";
    evidence.class_name = "Global";
    evidence.function_name = "legacyV2";
    evidence.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    evidence.entry_va = 0x1000;
    evidence.code_size = 1;

    DartPlantArtifactBundle bundle{};
    bundle.struct_size = sizeof(bundle);
    bundle.version = DARTPLANT_ARTIFACT_BUNDLE_VERSION;
    bundle.snapshot_index = &index;
    bundle.compiler_abi_evidence = &evidence;
    bundle.compiler_abi_evidence_count = 1;
    EXPECT_EQ(DARTPLANT_OK, dartplant_register_embedded_artifact_bundle(&bundle));
    EXPECT_EQ(DARTPLANT_OK, dartplant::BindRegisteredArtifactIndexIfReady(runtime));

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:artifact_v2/main.dart",
        .class_name = "Global",
        .function_name = "legacyV2",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &method));
    EXPECT_TRUE(method != nullptr);
    EXPECT_EQ(0U, method->function->function_kind);
    EXPECT_FALSE(method->function->closure_call_entry_only);
    DartPlantMethodAbiInfo abi{};
    abi.struct_size = sizeof(abi);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_method_abi_info(runtime, method, &abi));
    EXPECT_EQ(DARTPLANT_METHOD_ABI_VERIFIED, abi.state);

    dartplant_release_method(method);
    dartplant_runtime_destroy(runtime);
    dlclose(fixture);
}

TEST_CASE(EmbeddedArtifactEvidenceSkipsStaleSameNameBundle) {
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    constexpr char kSnapshotHash[] = "artifact-evidence-selection";
    SeedSyntheticArtifactImage(runtime, *module, target, kSnapshotHash);

    const std::string fingerprint = dartplant::FingerprintCode(target, 1);
    DartPlantCompilerAbiEvidence stale_evidence{};
    stale_evidence.struct_size = sizeof(stale_evidence);
    stale_evidence.snapshot_hash = "older-app-incarnation";
    stale_evidence.app_build_id = module->build_id.c_str();
    stale_evidence.code_fingerprint = fingerprint.c_str();
    stale_evidence.result_representation = DARTPLANT_ABI_REPRESENTATION_TAGGED;
    stale_evidence.library_uri = "package:evidence_select/main.dart";
    stale_evidence.class_name = "Global";
    stale_evidence.function_name = "sameName";
    stale_evidence.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    stale_evidence.entry_va = 0x1000;
    stale_evidence.code_size = 1;
    DartPlantArtifactBundle stale_bundle{};
    stale_bundle.struct_size = sizeof(stale_bundle);
    stale_bundle.version = DARTPLANT_ARTIFACT_BUNDLE_VERSION;
    stale_bundle.compiler_abi_evidence = &stale_evidence;
    stale_bundle.compiler_abi_evidence_count = 1;
    EXPECT_EQ(DARTPLANT_OK, dartplant_register_embedded_artifact_bundle(&stale_bundle));

    DartPlantSnapshotFunctionInfo function{};
    function.struct_size = sizeof(function);
    function.library_uri = "package:evidence_select/main.dart";
    function.class_name = "Global";
    function.function_name = "sameName";
    function.signature = "";
    function.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    function.entry_va = 0x1000;
    function.code_size = 1;
    function.code_section_va = 0x1000;
    function.fingerprint = fingerprint.c_str();
    function.code_identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    function.physical_entry_alias_count = 1;
    DartPlantSnapshotIndexInfo index{};
    index.struct_size = sizeof(index);
    index.module_name = module->name.c_str();
    index.module_build_id = module->build_id.c_str();
    index.snapshot_hash = kSnapshotHash;
    index.dart_version = "test";
    index.profile_version = "evidence-v1";
    index.functions = &function;
    index.function_count = 1;

    DartPlantCompilerAbiEvidence current_evidence = stale_evidence;
    current_evidence.snapshot_hash = kSnapshotHash;
    DartPlantArtifactBundle current_bundle{};
    current_bundle.struct_size = sizeof(current_bundle);
    current_bundle.version = DARTPLANT_ARTIFACT_BUNDLE_VERSION;
    current_bundle.snapshot_index = &index;
    current_bundle.compiler_abi_evidence = &current_evidence;
    current_bundle.compiler_abi_evidence_count = 1;
    EXPECT_EQ(DARTPLANT_OK, dartplant_register_embedded_artifact_bundle(&current_bundle));
    EXPECT_EQ(DARTPLANT_OK, dartplant::BindRegisteredArtifactIndexIfReady(runtime));

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:evidence_select/main.dart",
        .class_name = "Global",
        .function_name = "sameName",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &method));
    EXPECT_TRUE(method != nullptr);
    DartPlantMethodAbiInfo abi{};
    abi.struct_size = sizeof(abi);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_method_abi_info(runtime, method, &abi));
    EXPECT_EQ(DARTPLANT_METHOD_ABI_VERIFIED, abi.state);
    EXPECT_EQ(1U, static_cast<uint32_t>(abi.has_verified_call_layout));

    dartplant_release_method(method);
    dartplant_runtime_destroy(runtime);
    dlclose(fixture);
}

TEST_CASE(EmbeddedArtifactEvidenceProcessesAllExactCandidatesAndFailsTypedConflictClosed) {
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto module =
        dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.app_module_name = "libdartplant_fixture.so";
    profile.runtime_module_name = "libdartplant_fixture.so";
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    constexpr char kSnapshotHash[] = "artifact-multi-evidence-conflict";
    SeedSyntheticArtifactImage(runtime, *module, target, kSnapshotHash);

    const std::string fingerprint = dartplant::FingerprintCode(target, 1);
    DartPlantSnapshotFunctionInfo function{};
    function.struct_size = sizeof(function);
    function.library_uri = "package:evidence_conflict/main.dart";
    function.class_name = "Global";
    function.function_name = "target";
    function.signature = "";
    function.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    function.entry_va = 0x1000;
    function.code_size = 1;
    function.code_section_va = 0x1000;
    function.fingerprint = fingerprint.c_str();
    function.code_identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    function.physical_entry_alias_count = 1;
    DartPlantSnapshotIndexInfo index{};
    index.struct_size = sizeof(index);
    index.module_name = module->name.c_str();
    index.module_build_id = module->build_id.c_str();
    index.snapshot_hash = kSnapshotHash;
    index.dart_version = "test";
    index.profile_version = "multi-evidence-v1";
    index.functions = &function;
    index.function_count = 1;

    const auto make_evidence = [&](DartPlantAbiRepresentation result) {
        DartPlantCompilerAbiEvidence evidence{};
        evidence.struct_size = sizeof(evidence);
        evidence.snapshot_hash = kSnapshotHash;
        evidence.app_build_id = module->build_id.c_str();
        evidence.code_fingerprint = fingerprint.c_str();
        evidence.result_representation = result;
        evidence.library_uri = "package:evidence_conflict/main.dart";
        evidence.class_name = "Global";
        evidence.function_name = "target";
        evidence.entry_kind = DARTPLANT_ENTRY_DEFAULT;
        evidence.entry_va = 0x1000;
        evidence.code_size = 1;
        return evidence;
    };
    DartPlantCompilerAbiEvidence first = make_evidence(DARTPLANT_ABI_REPRESENTATION_TAGGED);
    DartPlantCompilerAbiEvidence second = make_evidence(DARTPLANT_ABI_REPRESENTATION_UNBOXED_INT64);

    DartPlantArtifactBundle first_bundle{};
    first_bundle.struct_size = sizeof(first_bundle);
    first_bundle.version = DARTPLANT_ARTIFACT_BUNDLE_VERSION;
    first_bundle.snapshot_index = &index;
    first_bundle.compiler_abi_evidence = &first;
    first_bundle.compiler_abi_evidence_count = 1;
    EXPECT_EQ(DARTPLANT_OK, dartplant_register_embedded_artifact_bundle(&first_bundle));

    DartPlantArtifactBundle second_bundle{};
    second_bundle.struct_size = sizeof(second_bundle);
    second_bundle.version = DARTPLANT_ARTIFACT_BUNDLE_VERSION;
    second_bundle.compiler_abi_evidence = &second;
    second_bundle.compiler_abi_evidence_count = 1;
    EXPECT_EQ(DARTPLANT_OK, dartplant_register_embedded_artifact_bundle(&second_bundle));
    EXPECT_EQ(DARTPLANT_OK, dartplant::BindRegisteredArtifactIndexIfReady(runtime));

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:evidence_conflict/main.dart",
        .class_name = "Global",
        .function_name = "target",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &method));
    EXPECT_TRUE(method != nullptr);
    DartPlantMethodAbiInfo abi{};
    abi.struct_size = sizeof(abi);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_method_abi_info(runtime, method, &abi));
    EXPECT_EQ(DARTPLANT_METHOD_ABI_CONFLICTING, abi.state);
    EXPECT_EQ(0U, static_cast<uint32_t>(abi.has_verified_call_layout));

    dartplant_release_method(method);
    dartplant_runtime_destroy(runtime);
    dlclose(fixture);
}

TEST_CASE(RuntimeLiveVmCaptureRejectsForeignAndStaleInvocation) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    DartPlantRuntime* first = nullptr;
    DartPlantRuntime* second = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &first));
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &second));

    dartplant::FlutterSnapshotSource snapshot;
    snapshot.module_name = "libapp.so";
    snapshot.module_path = "/data/app/libapp.so";
    snapshot.snapshot_hash = "capture-generation-test";
    dartplant::RuntimeIsolateGroup(first).snapshot = snapshot;
    dartplant::RuntimeIsolateGroup(second).snapshot = snapshot;

    DartPlantMethod method{};
    method.runtime_generation = first->generation;
    method.expected_runtime_generation = first->generation->load(std::memory_order_acquire);
    DartPlantHook hook{};
    hook.runtime_generation = first->generation;
    hook.expected_runtime_generation = method.expected_runtime_generation;
    DartPlantInvocation invocation{};
    invocation.requested_method = &method;
    invocation.hook = &hook;

    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, dartplant_runtime_capture_live_vm(second, &invocation));
    first->generation->fetch_add(1, std::memory_order_acq_rel);
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, dartplant_runtime_capture_live_vm(first, &invocation));

    dartplant_runtime_destroy(second);
    dartplant_runtime_destroy(first);
}

TEST_CASE(RuntimeMethodResolutionRequiresAutomaticLiveFunctionIndex) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    dartplant::SetActiveProfileMatched(runtime, true);
    dartplant::SetActiveRuntimeState(runtime, DARTPLANT_RUNTIME_IMAGES_READY);

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "add",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, dartplant_runtime_find_method(runtime, &query, &method));
    EXPECT_TRUE(method == nullptr);

    DartPlantRuntimeInfo info{};
    info.struct_size = sizeof(info);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_info(runtime, &info));
    EXPECT_EQ(0U, static_cast<uint32_t>(info.live_function_index_ready));
    dartplant_runtime_destroy(runtime);
}

TEST_CASE(InvocationDecodesAndEncodesValidatedDartNull) {
    constexpr uint64_t kCanonicalNull = 0x7300000001;
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT |
                    DARTPLANT_PROFILE_TAGGED_GP_ARGUMENTS | DARTPLANT_PROFILE_TAGGED_GP_RESULT;
    profile.argument_count = 1;
    profile.argument_locations[0] = {DARTPLANT_ABI_GP_REGISTER, 1, {0, 0}};
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    DartPlantArm64Context context{};
    context.x[0] = kCanonicalNull;
    context.x[1] = kCanonicalNull;
    DartPlantInvocation invocation{};
    invocation.profile = &profile;
    invocation.context = &context;
    invocation.validated_null_value = kCanonicalNull;

    DartPlantValue value{};
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&invocation, 0, &value));
    EXPECT_EQ(DARTPLANT_VALUE_NULL, value.kind);
    EXPECT_EQ(kCanonicalNull, value.raw);

    const DartPlantValue null_value = {DARTPLANT_VALUE_NULL, 0, 0};
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_argument(&invocation, 0, &null_value));
    EXPECT_EQ(kCanonicalNull, context.x[1]);
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_result(&invocation, &null_value));
    EXPECT_EQ(kCanonicalNull, context.x[0]);
    EXPECT_TRUE(invocation.skip_original);
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_result(&invocation, &value));
    EXPECT_EQ(DARTPLANT_VALUE_NULL, value.kind);

    DartPlantArm64Context raw_context{};
    raw_context.x[1] = kCanonicalNull;
    DartPlantInvocation raw_invocation{};
    raw_invocation.profile = &profile;
    raw_invocation.context = &raw_context;
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&raw_invocation, 0, &value));
    EXPECT_EQ(DARTPLANT_VALUE_HEAP_OBJECT, value.kind);
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_invocation_set_argument(&raw_invocation, 0, &null_value));
    EXPECT_EQ(kCanonicalNull, raw_context.x[1]);

    const DartPlantValue bool_value = {DARTPLANT_VALUE_BOOL, 0, 1};
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_invocation_set_argument(&invocation, 0, &bool_value));

    DartPlantRuntimeProfile raw_profile = profile;
    raw_profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    DartPlantInvocation untagged_invocation{};
    untagged_invocation.profile = &raw_profile;
    untagged_invocation.context = &raw_context;
    untagged_invocation.validated_null_value = kCanonicalNull;
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&untagged_invocation, 0, &value));
    EXPECT_EQ(DARTPLANT_VALUE_RAW_WORD, value.kind);
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_invocation_set_argument(&untagged_invocation, 0, &null_value));
}

TEST_CASE(ExceptionPhaseRejectsOrdinaryArgumentAndRawRegisterAccess) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT |
                    DARTPLANT_PROFILE_TAGGED_GP_ARGUMENTS | DARTPLANT_PROFILE_TAGGED_GP_RESULT;
    profile.argument_count = 1;
    profile.argument_locations[0] = {DARTPLANT_ABI_GP_REGISTER, 1, {0, 0}};

    DartPlantArm64Context context{};
    context.x[1] = 0x7300000001;
    uint64_t fp = 0x123456789abcdef0ULL;
    std::memcpy(context.v[2], &fp, sizeof(fp));
    DartPlantInvocation invocation{};
    invocation.profile = &profile;
    invocation.context = &context;
    invocation.phase = DARTPLANT_INVOCATION_EXCEPTION;

    uint64_t raw = 0;
    DartPlantValue value{};
    DartPlantObjectHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
              dartplant_invocation_get_gp_register(&invocation, 1, &raw));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
              dartplant_invocation_set_gp_register(&invocation, 1, 0x55));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
              dartplant_invocation_get_fp_register(&invocation, 2, &raw));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
              dartplant_invocation_set_fp_register(&invocation, 2, 0x66));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
              dartplant_invocation_get_argument(&invocation, 0, &value));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
              dartplant_invocation_set_argument(&invocation, 0, &value));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
              dartplant_invocation_retain_argument_object(&invocation, 0, DARTPLANT_OBJECT_STRONG,
                                                          &handle));
    EXPECT_TRUE(handle == nullptr);
    EXPECT_EQ(0x7300000001ULL, context.x[1]);
    uint64_t unchanged_fp = 0;
    std::memcpy(&unchanged_fp, context.v[2], sizeof(unchanged_fp));
    EXPECT_EQ(fp, unchanged_fp);
}

TEST_CASE(VerifiedCallLayoutDoesNotImplyCanonicalSemanticRoots) {
    constexpr uint64_t kUnvalidatedCanonicalObject = 0x7300000001;
    dartplant::abi::DartCallLayout layout;
    layout.parameters.resize(1);
    layout.parameters[0].representation = dartplant::abi::DartAbiRepresentation::kTagged;
    layout.parameters[0].location.count = 1;
    layout.parameters[0].location.locations[0] = {dartplant::abi::DartAbiLocationKind::kGpRegister,
                                                  1, 0};
    layout.result.representation = dartplant::abi::DartAbiRepresentation::kTagged;
    layout.result.location.count = 1;
    layout.result.location.locations[0] = {dartplant::abi::DartAbiLocationKind::kGpRegister, 0, 0};

    DartPlantArm64Context context{};
    context.x[0] = kUnvalidatedCanonicalObject;
    context.x[1] = kUnvalidatedCanonicalObject;
    DartPlantInvocation invocation{};
    invocation.call_layout = &layout;
    invocation.context = &context;
    // This models artifact-first installation in IMAGES_READY: transport is
    // compiler-verified, while LiveVm canonical NULL/Bool roots are still 0.
    EXPECT_EQ(1U, static_cast<uint32_t>(dartplant_invocation_has_verified_abi(&invocation)));

    DartPlantValue value{};
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&invocation, 0, &value));
    EXPECT_EQ(DARTPLANT_VALUE_HEAP_OBJECT, value.kind);
    EXPECT_EQ(kUnvalidatedCanonicalObject, value.raw);
    invocation.phase = DARTPLANT_INVOCATION_LEAVE;
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_result(&invocation, &value));
    EXPECT_EQ(DARTPLANT_VALUE_HEAP_OBJECT, value.kind);

    const DartPlantValue null_value = {DARTPLANT_VALUE_NULL, 0, 0};
    const DartPlantValue bool_value = {DARTPLANT_VALUE_BOOL, 0, 1};
    invocation.phase = DARTPLANT_INVOCATION_ENTER;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_invocation_set_argument(&invocation, 0, &null_value));
    invocation.phase = DARTPLANT_INVOCATION_LEAVE;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, dartplant_invocation_set_result(&invocation, &bool_value));
    EXPECT_EQ(kUnvalidatedCanonicalObject, context.x[0]);
    EXPECT_EQ(kUnvalidatedCanonicalObject, context.x[1]);
}

TEST_CASE(InvocationDecodesAndEncodesValidatedCanonicalDartBool) {
    constexpr uint64_t kCanonicalTrue = 0x7300000011;
    constexpr uint64_t kCanonicalFalse = 0x7300000021;
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT |
                    DARTPLANT_PROFILE_TAGGED_GP_ARGUMENTS | DARTPLANT_PROFILE_TAGGED_GP_RESULT;
    profile.argument_count = 1;
    profile.argument_locations[0] = {DARTPLANT_ABI_GP_REGISTER, 1, {0, 0}};
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    DartPlantArm64Context context{};
    context.x[0] = kCanonicalFalse;
    context.x[1] = kCanonicalTrue;
    DartPlantInvocation invocation{};
    invocation.profile = &profile;
    invocation.context = &context;
    invocation.phase = DARTPLANT_INVOCATION_LEAVE;
    invocation.validated_bool_true_value = kCanonicalTrue;
    invocation.validated_bool_false_value = kCanonicalFalse;

    DartPlantValue value{};
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&invocation, 0, &value));
    EXPECT_EQ(DARTPLANT_VALUE_BOOL, value.kind);
    EXPECT_EQ(1ULL, value.raw);
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_result(&invocation, &value));
    EXPECT_EQ(DARTPLANT_VALUE_BOOL, value.kind);
    EXPECT_EQ(0ULL, value.raw);

    const DartPlantValue semantic_true = {DARTPLANT_VALUE_BOOL, 0, 1};
    const DartPlantValue semantic_false = {DARTPLANT_VALUE_BOOL, 0, 0};
    invocation.phase = DARTPLANT_INVOCATION_ENTER;
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_argument(&invocation, 0, &semantic_true));
    EXPECT_EQ(kCanonicalTrue, context.x[1]);
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_argument(&invocation, 0, &semantic_false));
    EXPECT_EQ(kCanonicalFalse, context.x[1]);

    invocation.phase = DARTPLANT_INVOCATION_LEAVE;
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_result(&invocation, &semantic_true));
    EXPECT_EQ(kCanonicalTrue, context.x[0]);
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_result(&invocation, &value));
    EXPECT_EQ(DARTPLANT_VALUE_BOOL, value.kind);
    EXPECT_EQ(1ULL, value.raw);

    const DartPlantValue invalid_bool = {DARTPLANT_VALUE_BOOL, 0, 2};
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant_invocation_set_result(&invocation, &invalid_bool));
    EXPECT_EQ(kCanonicalTrue, context.x[0]);

    DartPlantRuntimeProfile raw_profile = profile;
    raw_profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    invocation.profile = &raw_profile;
    invocation.phase = DARTPLANT_INVOCATION_ENTER;
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&invocation, 0, &value));
    EXPECT_EQ(DARTPLANT_VALUE_RAW_WORD, value.kind);
    EXPECT_EQ(kCanonicalFalse, value.raw);
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_invocation_set_argument(&invocation, 0, &semantic_true));
    EXPECT_EQ(kCanonicalFalse, context.x[1]);

    auto generation = std::make_shared<std::atomic_uint64_t>(7);
    DartPlantHook hook{};
    hook.runtime_generation = generation;
    hook.expected_runtime_generation = 7;
    invocation.profile = &profile;
    invocation.hook = &hook;
    // Semantic roots are listener/invocation scoped. The physical HookRecord
    // may continue to serve sibling owners after this listener generation
    // retires, so staleness must be proven from the invocation receipt rather
    // than the hook's historical first-owner fields.
    invocation.runtime_generation = generation;
    invocation.expected_runtime_generation = 7;
    context.x[1] = kCanonicalTrue;
    generation->store(8, std::memory_order_release);
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&invocation, 0, &value));
    EXPECT_EQ(DARTPLANT_VALUE_HEAP_OBJECT, value.kind);
    EXPECT_EQ(kCanonicalTrue, value.raw);
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_invocation_set_argument(&invocation, 0, &semantic_false));
    EXPECT_EQ(kCanonicalTrue, context.x[1]);
}

TEST_CASE(InvocationRejectsUntypedProfile) {
    DartPlantArm64Context context{};
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    DartPlantInvocation invocation{};
    invocation.profile = &profile;
    invocation.context = &context;
    DartPlantValue value{};
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, dartplant_invocation_get_argument(&invocation, 0, &value));
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, dartplant_invocation_get_result(&invocation, &value));
}

TEST_CASE(VerifiedCallLayoutOverridesLegacyProfileWithTypedArm64Locations) {
    constexpr uint64_t kCanonicalNull = 0x7300000001;
    constexpr uint64_t kDoubleBits = 0x3ff8000000000000ULL;     // 1.5
    constexpr uint64_t kNewDoubleBits = 0x4004000000000000ULL;  // 2.5

    dartplant::abi::DartFunctionAbiResolution abi;
    abi.parameters = {
        {.representation = dartplant::abi::DartAbiRepresentation::kUnboxedInt64,
         .proof = dartplant::abi::DartAbiProofState::kProven},
        {.representation = dartplant::abi::DartAbiRepresentation::kUnboxedDouble,
         .proof = dartplant::abi::DartAbiProofState::kProven},
        {.representation = dartplant::abi::DartAbiRepresentation::kTagged,
         .proof = dartplant::abi::DartAbiProofState::kProven},
    };
    abi.result = {
        .representation = dartplant::abi::DartAbiRepresentation::kUnboxedDouble,
        .proof = dartplant::abi::DartAbiProofState::kProven,
    };
    abi.has_stack_calling_convention = true;
    abi.has_optional_parameter_info = true;
    abi.has_optional_parameters = false;
    abi.has_max_parameters_in_registers = true;
    abi.max_parameters_in_registers = 2;
    abi.fully_proven = true;

    dartplant::abi::DartCallLayout layout;
    EXPECT_TRUE(dartplant::abi::ComputeArm64AotCallLayout(abi, &layout));
    EXPECT_EQ(15u, layout.dart_sp_register);
    EXPECT_EQ(0, layout.parameters[2].location.locations[0].stack_offset);

    uint64_t entry_stack[] = {kCanonicalNull};
    DartPlantArm64Context context{};
    context.x[1] = static_cast<uint64_t>(-7LL);
    context.x[15] = reinterpret_cast<uintptr_t>(entry_stack);
    // Architectural SP is deliberately unrelated: verified Dart stack slots
    // use SPREG=x15, matching the compiler's x15/fp-relative locations.
    context.sp = 0x12345678;
    std::memcpy(context.v[0], &kDoubleBits, sizeof(kDoubleBits));

    DartPlantRuntimeProfile legacy_profile{};
    dartplant_runtime_profile_init_arm64_aot(&legacy_profile);
    // Keep the legacy profile deliberately untyped. The verified overlay must
    // be sufficient on its own.
    DartPlantInvocation invocation{};
    invocation.profile = &legacy_profile;
    invocation.call_layout = &layout;
    invocation.context = &context;
    invocation.validated_null_value = kCanonicalNull;

    EXPECT_EQ(3u, dartplant_invocation_argument_count(&invocation));
    DartPlantValue value{};
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&invocation, 0, &value));
    EXPECT_EQ(DARTPLANT_VALUE_INT64, value.kind);
    EXPECT_EQ(static_cast<uint64_t>(-7LL), value.raw);

    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&invocation, 1, &value));
    EXPECT_EQ(DARTPLANT_VALUE_DOUBLE, value.kind);
    EXPECT_EQ(kDoubleBits, value.raw);

    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&invocation, 2, &value));
    EXPECT_EQ(DARTPLANT_VALUE_NULL, value.kind);

    const DartPlantValue new_int = {DARTPLANT_VALUE_INT64, 0, 42};
    const DartPlantValue new_double = {DARTPLANT_VALUE_DOUBLE, 0, kNewDoubleBits};
    const DartPlantValue new_smi = {DARTPLANT_VALUE_SMI, 0, 0x20};
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_argument(&invocation, 0, &new_int));
    EXPECT_EQ(42ULL, context.x[1]);
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_argument(&invocation, 1, &new_double));
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_argument(&invocation, 2, &new_smi));
    EXPECT_EQ(0x20ULL, entry_stack[0]);

    invocation.phase = DARTPLANT_INVOCATION_LEAVE;
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_result(&invocation, &value));
    EXPECT_EQ(DARTPLANT_VALUE_DOUBLE, value.kind);
    EXPECT_EQ(kNewDoubleBits, value.raw);
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_result(&invocation, &new_double));
}

TEST_CASE(RuntimeAbiEvidenceBindingRequiresIdentityTargetGenerationAndUniqueCode) {
    DartPlantRuntime runtime{};
    DartPlantMethod method{};
    method.function = std::make_shared<dartplant::DartFunctionHandle>();
    method.function->identity = {
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "typed",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    method.function->code_target = std::make_shared<dartplant::DartEntryTarget>();
    method.function->code_target->id = 0x12340000;
    method.function->code_target->entry = 0x12340000;

    auto layout = std::make_shared<dartplant::abi::DartCallLayout>();
    layout->dart_sp_register = 15;
    dartplant::RuntimeAbiEvidenceEntry evidence_entry;
    evidence_entry.identity = method.function->identity;
    evidence_entry.code_target = method.function->code_target->entry;
    evidence_entry.generation = 1;
    evidence_entry.layout_status = dartplant::abi::DartCallLayoutStatus::kOk;
    evidence_entry.call_layout = layout;
    dartplant::RuntimeIsolateGroup(&runtime).abi_evidence.push_back(std::move(evidence_entry));

    EXPECT_TRUE(dartplant::FindRuntimeCallLayoutLocked(&runtime, &method) == nullptr);
    method.function->code_target->identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    EXPECT_EQ(layout.get(), dartplant::FindRuntimeCallLayoutLocked(&runtime, &method).get());
    runtime.generation->store(2, std::memory_order_release);
    EXPECT_TRUE(dartplant::FindRuntimeCallLayoutLocked(&runtime, &method) == nullptr);

    runtime.generation->store(1, std::memory_order_release);
    method.function->code_target->reported_alias_count = 2;
    EXPECT_TRUE(dartplant::FindRuntimeCallLayoutLocked(&runtime, &method) == nullptr);
}

TEST_CASE(InvocationReportsVerifiedAbiOverlayIndependentlyFromRawContext) {
    DartPlantInvocation invocation{};
    EXPECT_EQ(0, static_cast<int>(dartplant_invocation_has_verified_abi(&invocation)));

    dartplant::abi::DartCallLayout layout;
    layout.dart_sp_register = 15;
    invocation.call_layout = &layout;
    EXPECT_EQ(1, static_cast<int>(dartplant_invocation_has_verified_abi(&invocation)));
}

TEST_CASE(VerifiedClosureReceiverUsesHiddenArm64X0WithoutChangingFormalCount) {
    dartplant::abi::DartCallLayout layout;
    layout.dart_sp_register = 15;
    layout.has_closure_receiver = true;
    layout.closure_receiver_location = {
        .kind = dartplant::abi::DartAbiLocationKind::kGpRegister,
        .register_index = 0,
    };
    DartPlantArm64Context context{};
    context.x[0] = 0x501;
    DartPlantInvocation invocation{};
    invocation.call_layout = &layout;
    invocation.context = &context;
    invocation.phase = DARTPLANT_INVOCATION_ENTER;

    EXPECT_EQ(1U, static_cast<uint32_t>(dartplant_invocation_has_closure_receiver(&invocation)));
    EXPECT_EQ(0U, dartplant_invocation_argument_count(&invocation));
    DartPlantValue receiver{};
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_closure_receiver(&invocation, &receiver));
    EXPECT_EQ(DARTPLANT_VALUE_HEAP_OBJECT, receiver.kind);
    EXPECT_EQ(0x501ULL, receiver.raw);

    invocation.phase = DARTPLANT_INVOCATION_LEAVE;
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
              dartplant_invocation_get_closure_receiver(&invocation, &receiver));
}

TEST_CASE(VerifiedClosureArgumentsDescriptorIncludesHiddenClosureReceiver) {
    alignas(8) std::array<uint8_t, 64> descriptor{};
    const uint64_t tags = uint64_t{90} << 12;  // Dart 3.4.4 ImmutableArrayCid.
    std::memcpy(descriptor.data(), &tags, sizeof(tags));
    const auto write_smi = [&](size_t offset, uint32_t value) {
        const uint32_t raw = value << 1;
        std::memcpy(descriptor.data() + offset, &raw, sizeof(raw));
    };
    write_smi(16, 0);  // type-args vector length.
    write_smi(20, 3);  // Hidden Closure receiver followed by two user arguments.
    write_smi(24, 3);  // boxed argument size.
    write_smi(28, 3);  // all fixed-arity call arguments are positional.

    dartplant::abi::DartCallLayout layout;
    layout.vm_call_profile = dartplant::FindRuntimeProfileByVersion(1);
    layout.vm_object_profile = layout.vm_call_profile;
    layout.parameters.resize(2);
    layout.has_closure_receiver = true;
    layout.closure_receiver_location = {
        .kind = dartplant::abi::DartAbiLocationKind::kGpRegister,
        .register_index = 0,
    };
    layout.has_arguments_descriptor = true;
    layout.arguments_descriptor_location = {
        .kind = dartplant::abi::DartAbiLocationKind::kGpRegister,
        .register_index = 4,
    };

    DartPlantMethod method{};
    method.function = std::make_shared<dartplant::DartFunctionHandle>();
    method.function->runtime_profile_version = 1;
    DartPlantArm64Context context{};
    context.x[4] = reinterpret_cast<uint64_t>(descriptor.data()) + 1;
    DartPlantInvocation invocation{};
    invocation.requested_method = &method;
    invocation.call_layout = &layout;
    invocation.context = &context;
    invocation.phase = DARTPLANT_INVOCATION_ENTER;

    DartPlantArgumentsDescriptorInfo info{};
    info.struct_size = sizeof(info);
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_arguments_descriptor(&invocation, &info));
    EXPECT_EQ(0U, info.type_args_len);
    EXPECT_EQ(3U, info.count);
    EXPECT_EQ(3U, info.size);
    EXPECT_EQ(3U, info.positional_count);
    EXPECT_EQ(0U, info.named_count);
    EXPECT_EQ(context.x[4], info.raw_descriptor);

    write_smi(20, 2);  // Omitting the hidden Closure receiver must fail closed.
    info = {};
    info.struct_size = sizeof(info);
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant_invocation_get_arguments_descriptor(&invocation, &info));
}

TEST_CASE(InvocationDoesNotRediscoverCallProfileFromFunctionVersion) {
    dartplant::abi::DartCallLayout layout;
    layout.has_arguments_descriptor = true;
    layout.arguments_descriptor_location = {
        .kind = dartplant::abi::DartAbiLocationKind::kGpRegister,
        .register_index = 4,
    };
    DartPlantMethod method{};
    method.function = std::make_shared<dartplant::DartFunctionHandle>();
    method.function->runtime_profile_version = 1;
    DartPlantArm64Context context{};
    DartPlantInvocation invocation{};
    invocation.requested_method = &method;
    invocation.call_layout = &layout;
    invocation.context = &context;
    invocation.phase = DARTPLANT_INVOCATION_ENTER;
    DartPlantArgumentsDescriptorInfo info{};
    info.struct_size = sizeof(info);
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant_invocation_get_arguments_descriptor(&invocation, &info));
}

TEST_CASE(LiveClosureAdmissionRequiresCurrentCapabilityBinding) {
    FakeVmState state{};
    state.proof_capability_from_evidence = true;
    DartPlantVmAdapterCallbacks callbacks{};
    callbacks.struct_size = sizeof(callbacks);
    callbacks.adapter_version = 5;
    callbacks.enter_isolate = FakeEnter;
    callbacks.leave_isolate = FakeLeave;
    callbacks.enter_scope = FakeEnterScope;
    callbacks.leave_scope = FakeLeaveScope;
    callbacks.retain_object = FakeRetain;
    callbacks.release_object = FakeRelease;
    callbacks.object_kind = FakeKind;
    callbacks.object_to_raw = FakeRaw;
    callbacks.object_is_alive = FakeAlive;
    callbacks.pin_generated_roots = FakePinGeneratedRoots;
    callbacks.generated_root_get = FakeGeneratedRootGet;
    callbacks.generated_root_set = FakeGeneratedRootSet;
    callbacks.unpin_generated_roots = FakeUnpinGeneratedRoots;
    callbacks.enter_generated_to_native = FakeEnterGeneratedToNative;
    callbacks.leave_native_to_generated = FakeLeaveNativeToGenerated;
    callbacks.prove_capability = FakeProveCapability;
    callbacks.begin_live_heap_observation = FakeBeginLiveHeapObservation;
    callbacks.end_live_heap_observation = FakeEndLiveHeapObservation;
    DartPlantVmAdapter* adapter = nullptr;
    const DartPlantIsolateIdentity isolate = {31, 32, 33};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));

    DartPlantMethod method{};
    method.function = std::make_shared<dartplant::DartFunctionHandle>();
    method.function->source = dartplant::DartFunctionSource::kLiveVm;
    method.function->function_kind = 2;
    method.function->closure_call_entry_only = true;
    method.function->live_observation_receipt = true;
    // This version is deliberately unusable: only the adapter's independent
    // capability bindings may supply the call/object ABI at admission.
    method.function->runtime_profile_version = UINT32_MAX;
    method.function->code_target = std::make_shared<dartplant::DartEntryTarget>();
    auto& target = *method.function->code_target;
    target.entry = reinterpret_cast<uintptr_t>(Replacement);
    target.identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    target.payload = std::make_shared<dartplant::DartCodePayload>();

    auto transport = std::make_shared<dartplant::abi::DartCallLayout>();
    const auto* semantic_profile = dartplant::FindRuntimeProfileByVersion(1);
    transport->vm_object_profile = semantic_profile;
    transport->vm_semantic_observation_receipt = true;
    transport->dart_sp_register = 15;
    transport->stack_words = 2;
    transport->parameters.resize(2);
    for (size_t i = 0; i < transport->parameters.size(); ++i) {
        auto& parameter = transport->parameters[i];
        parameter.representation = dartplant::abi::DartAbiRepresentation::kTagged;
        parameter.location.count = 1;
        parameter.location.locations[0] = {
            .kind = dartplant::abi::DartAbiLocationKind::kEntryStack,
            .stack_offset = static_cast<int32_t>((1 - i) * sizeof(uint64_t)),
        };
    }
    transport->has_closure_receiver = true;
    transport->closure_receiver_location = {
        .kind = dartplant::abi::DartAbiLocationKind::kGpRegister,
        .register_index = 0,
    };
    transport->has_arguments_descriptor = true;
    transport->closure_signature = dartplant::abi::DartClosureSignatureLayout{
        .implicit_parameter_count = 1,
        .fixed_parameter_count = 3,
        .formals =
            {
                {.signature_index = 1,
                 .kind = dartplant::abi::DartClosureFormalKind::kRequiredPositional,
                 .is_required = true,
                 .name = "left"},
                {.signature_index = 2,
                 .kind = dartplant::abi::DartClosureFormalKind::kRequiredPositional,
                 .is_required = true,
                 .name = "right"},
            },
    };
    const std::shared_ptr<const dartplant::abi::DartCallLayout> unbound = transport;
    auto layout = unbound;
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    DartPlantHookOptions options{};
    options.struct_size = sizeof(options);
    options.on_enter = OnEnter;

    // Exact typed stack transport does not replace the current VM binding.
    EXPECT_EQ(DARTPLANT_VM_BRIDGE_UNAVAILABLE,
              dartplant::ValidateCallbackHookPreparation(&method, profile, options, layout));
    EXPECT_EQ(0, state.capability_proofs);
    EXPECT_EQ(unbound, layout);
    options.vm_adapter = adapter;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::ValidateCallbackHookPreparation(&method, profile, options, layout));
    EXPECT_EQ(5U, state.capability_evidence.size());
    for (size_t i = 0; i < state.capability_evidence.size(); ++i) {
        const auto& evidence = state.capability_evidence[i];
        EXPECT_EQ(0ULL, evidence.function);
        EXPECT_EQ(0ULL, evidence.code);
        EXPECT_EQ(target.entry, evidence.expected_entry);
        if (i < 4) {
            EXPECT_TRUE((evidence.flags & DARTPLANT_VM_EVIDENCE_OBSERVATION_RECEIPT) != 0);
        }
    }
    EXPECT_EQ(DARTPLANT_VM_EVIDENCE_FUNCTION_TYPE, state.capability_evidence[3].kind);
    EXPECT_EQ(semantic_profile, layout->vm_call_profile);
    EXPECT_EQ(semantic_profile, layout->vm_object_profile);
    EXPECT_EQ(7ULL, layout->vm_artifact_generation);
    EXPECT_EQ(isolate.generation, layout->vm_isolate_generation);
    EXPECT_EQ(semantic_profile->arguments_descriptor_register,
              layout->arguments_descriptor_location.register_index);
    EXPECT_EQ(nullptr, unbound->vm_call_profile);
    EXPECT_EQ(0ULL, unbound->vm_artifact_generation);

    layout = unbound;
    method.function->live_observation_receipt = false;
    EXPECT_EQ(DARTPLANT_VM_BRIDGE_UNAVAILABLE,
              dartplant::ValidateCallbackHookPreparation(&method, profile, options, layout));
    EXPECT_EQ(unbound, layout);
    method.function->live_observation_receipt = true;
    state.proof_isolate_generation = isolate.generation + 1;
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant::ValidateCallbackHookPreparation(&method, profile, options, layout));
    EXPECT_EQ(unbound, layout);

    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(OptionalPositionalClosureArgumentsMapOnlySuppliedFormals) {
    alignas(8) std::array<uint8_t, 64> descriptor{};
    const uint64_t tags = uint64_t{90} << 12;
    std::memcpy(descriptor.data(), &tags, sizeof(tags));
    const auto write_smi = [&](size_t offset, uint32_t value) {
        const uint32_t raw = value << 1;
        std::memcpy(descriptor.data() + offset, &raw, sizeof(raw));
    };
    write_smi(16, 0);
    write_smi(20, 3);  // Closure receiver, required positional, one optional positional.
    write_smi(24, 3);
    write_smi(28, 3);

    dartplant::abi::DartCallLayout layout;
    layout.vm_call_profile = dartplant::FindRuntimeProfileByVersion(1);
    layout.vm_object_profile = layout.vm_call_profile;
    layout.parameters.resize(3);
    for (auto& parameter : layout.parameters) {
        parameter.representation = dartplant::abi::DartAbiRepresentation::kTagged;
    }
    layout.dart_sp_register = 15;
    layout.has_closure_receiver = true;
    layout.has_arguments_descriptor = true;
    layout.arguments_descriptor_location = {
        .kind = dartplant::abi::DartAbiLocationKind::kGpRegister,
        .register_index = 4,
    };
    dartplant::abi::DartClosureSignatureLayout signature;
    signature.implicit_parameter_count = 1;
    signature.fixed_parameter_count = 2;
    signature.optional_parameter_count = 2;
    signature.formals = {
        {.signature_index = 1,
         .kind = dartplant::abi::DartClosureFormalKind::kRequiredPositional,
         .is_required = true,
         .name = "required"},
        {.signature_index = 2,
         .kind = dartplant::abi::DartClosureFormalKind::kOptionalPositional,
         .name = "first"},
        {.signature_index = 3,
         .kind = dartplant::abi::DartClosureFormalKind::kOptionalPositional,
         .name = "second"},
    };
    layout.closure_signature = std::move(signature);

    DartPlantMethod method{};
    method.function = std::make_shared<dartplant::DartFunctionHandle>();
    method.function->runtime_profile_version = 1;
    std::array<uint64_t, 2> arguments = {0x40, 0x20};
    DartPlantArm64Context context{};
    context.x[4] = reinterpret_cast<uint64_t>(descriptor.data()) + 1;
    context.x[15] = reinterpret_cast<uint64_t>(arguments.data());
    DartPlantInvocation invocation{};
    invocation.requested_method = &method;
    invocation.call_layout = &layout;
    invocation.context = &context;
    invocation.phase = DARTPLANT_INVOCATION_ENTER;

    DartPlantValue value{};
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&invocation, 0, &value));
    EXPECT_EQ(0x20ULL, value.raw);
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&invocation, 1, &value));
    EXPECT_EQ(0x40ULL, value.raw);
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant_invocation_get_argument(&invocation, 2, &value));
}

TEST_CASE(ArtifactClosureSemanticReceiptNeverReplaysMovableFunctionPointers) {
    alignas(8) std::array<uint8_t, 64> descriptor{};
    const uint64_t tags = uint64_t{90} << 12;
    std::memcpy(descriptor.data(), &tags, sizeof(tags));
    const auto write_smi = [&](size_t offset, uint32_t value) {
        const uint32_t raw = value << 1;
        std::memcpy(descriptor.data() + offset, &raw, sizeof(raw));
    };
    write_smi(16, 0);
    write_smi(20, 3);  // Closure receiver + required + optional positional.
    write_smi(24, 3);
    write_smi(28, 3);

    FakeVmState state{};
    state.proof_capability_from_evidence = true;
    state.proof_artifact_generation = 7;
    const DartPlantVmAdapterCallbacks callbacks = {
        .struct_size = sizeof(DartPlantVmAdapterCallbacks),
        .adapter_version = 4,
        .enter_isolate = FakeEnter,
        .leave_isolate = FakeLeave,
        .enter_scope = FakeEnterScope,
        .leave_scope = FakeLeaveScope,
        .retain_object = FakeRetain,
        .release_object = FakeRelease,
        .object_kind = FakeKind,
        .object_to_raw = FakeRaw,
        .object_is_alive = FakeAlive,
        .pin_generated_roots = nullptr,
        .generated_root_get = nullptr,
        .generated_root_set = nullptr,
        .unpin_generated_roots = nullptr,
        .enter_generated_to_native = nullptr,
        .leave_native_to_generated = nullptr,
        .read_active_exception = nullptr,
        .read_active_stacktrace = nullptr,
        .read_type_arguments_element = nullptr,
        .prove_capability = FakeProveCapability,
        .begin_live_heap_observation = nullptr,
        .end_live_heap_observation = nullptr,
        .prove_receiver_type = nullptr,
        .prove_receiver_subtype = nullptr,
    };
    DartPlantVmAdapter* adapter = nullptr;
    const DartPlantIsolateIdentity isolate = {31, 32, 33};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));

    dartplant::abi::DartCallLayout layout;
    layout.vm_call_profile = dartplant::FindRuntimeProfileByVersion(1);
    layout.vm_object_profile = layout.vm_call_profile;
    layout.vm_artifact_generation = 7;
    layout.vm_isolate_generation = 33;
    layout.vm_semantic_observation_receipt = true;
    layout.parameters.resize(2);
    for (auto& parameter : layout.parameters) {
        parameter.representation = dartplant::abi::DartAbiRepresentation::kTagged;
    }
    layout.dart_sp_register = 15;
    layout.has_closure_receiver = true;
    layout.has_arguments_descriptor = true;
    layout.arguments_descriptor_location = {
        .kind = dartplant::abi::DartAbiLocationKind::kGpRegister,
        .register_index = 4,
    };
    dartplant::abi::DartClosureSignatureLayout signature;
    signature.implicit_parameter_count = 1;
    signature.fixed_parameter_count = 2;
    signature.optional_parameter_count = 1;
    signature.formals = {
        {.signature_index = 1,
         .kind = dartplant::abi::DartClosureFormalKind::kRequiredPositional,
         .is_required = true,
         .name = "required"},
        {.signature_index = 2,
         .kind = dartplant::abi::DartClosureFormalKind::kOptionalPositional,
         .name = "optional"},
    };
    layout.closure_signature = std::move(signature);

    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->entry = reinterpret_cast<uintptr_t>(Replacement);
    DartPlantMethod method{};
    method.record.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    method.function = std::make_shared<dartplant::DartFunctionHandle>();
    method.function->source = dartplant::DartFunctionSource::kOfflineSnapshotIndex;
    method.function->function_object = 0xdead0001;
    method.function->code_object = 0xbeef0001;
    method.function->code_target = target;

    std::array<uint64_t, 2> arguments = {0x40, 0x20};
    DartPlantArm64Context context{};
    context.x[4] = reinterpret_cast<uint64_t>(descriptor.data()) + 1;
    context.x[15] = reinterpret_cast<uint64_t>(arguments.data());
    DartPlantInvocation invocation{};
    invocation.requested_method = &method;
    invocation.code_target = target;
    invocation.call_layout = &layout;
    invocation.context = &context;
    invocation.phase = DARTPLANT_INVOCATION_ENTER;
    invocation.vm_adapter = adapter;

    DartPlantValue value{};
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&invocation, 0, &value));
    EXPECT_EQ(0x20ULL, value.raw);
    EXPECT_EQ(2, state.capability_proofs);
    EXPECT_EQ(2U, state.capability_evidence.size());
    EXPECT_EQ(DARTPLANT_VM_EVIDENCE_ARGUMENTS_DESCRIPTOR, state.capability_evidence[0].kind);
    EXPECT_EQ(DARTPLANT_VM_EVIDENCE_CLOSURE_CALL, state.capability_evidence[1].kind);
    EXPECT_TRUE((state.capability_evidence[1].flags & DARTPLANT_VM_EVIDENCE_SEMANTIC_RECEIPT) != 0);
    EXPECT_EQ(0ULL, state.capability_evidence[1].function);
    EXPECT_EQ(0ULL, state.capability_evidence[1].code);
    EXPECT_EQ(context.x[4], state.capability_evidence[1].descriptor);
    EXPECT_EQ(target->entry, state.capability_evidence[1].expected_entry);

    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(NamedGenericClosureArgumentsUseDescriptorNamesAndPositions) {
    alignas(8) std::array<uint8_t, 64> descriptor{};
    alignas(8) std::array<uint8_t, 32> name_object{};
    const uint64_t descriptor_tags = uint64_t{90} << 12;
    const uint64_t string_tags = uint64_t{94} << 12;
    std::memcpy(descriptor.data(), &descriptor_tags, sizeof(descriptor_tags));
    std::memcpy(name_object.data(), &string_tags, sizeof(string_tags));
    const uint32_t name_length = 1 << 1;
    std::memcpy(name_object.data() + 8, &name_length, sizeof(name_length));
    name_object[16] = 'b';

    const uint64_t tagged_name = reinterpret_cast<uint64_t>(name_object.data()) + 1;
    const uint64_t heap_base = tagged_name & ~uint64_t{UINT32_MAX};
    const uint32_t compressed_name = static_cast<uint32_t>(tagged_name - heap_base);
    const auto write_smi = [&](size_t offset, uint32_t value) {
        const uint32_t raw = value << 1;
        std::memcpy(descriptor.data() + offset, &raw, sizeof(raw));
    };
    write_smi(16, 1);  // One function type argument vector entry.
    write_smi(20, 3);  // Closure receiver, fixed user argument, named b.
    write_smi(24, 3);
    write_smi(28, 2);
    std::memcpy(descriptor.data() + 32, &compressed_name, sizeof(compressed_name));
    write_smi(36, 2);  // Actual call position, including the hidden receiver.

    dartplant::abi::DartCallLayout layout;
    layout.vm_call_profile = dartplant::FindRuntimeProfileByVersion(3);
    layout.vm_object_profile = layout.vm_call_profile;
    layout.parameters.resize(3);
    for (auto& parameter : layout.parameters) {
        parameter.representation = dartplant::abi::DartAbiRepresentation::kTagged;
    }
    layout.dart_sp_register = 15;
    layout.has_closure_receiver = true;
    layout.has_arguments_descriptor = true;
    layout.arguments_descriptor_location = {
        .kind = dartplant::abi::DartAbiLocationKind::kGpRegister,
        .register_index = 4,
    };
    dartplant::abi::DartClosureSignatureLayout signature;
    signature.implicit_parameter_count = 1;
    signature.fixed_parameter_count = 2;
    signature.optional_parameter_count = 2;
    signature.type_parameter_count = 1;
    signature.has_named_optional_parameters = true;
    signature.formals = {
        {.signature_index = 1,
         .kind = dartplant::abi::DartClosureFormalKind::kRequiredPositional,
         .is_required = true,
         .name = "required"},
        {.signature_index = 2, .kind = dartplant::abi::DartClosureFormalKind::kNamed, .name = "a"},
        {.signature_index = 3, .kind = dartplant::abi::DartClosureFormalKind::kNamed, .name = "b"},
    };
    layout.closure_signature = std::move(signature);

    DartPlantMethod method{};
    method.function = std::make_shared<dartplant::DartFunctionHandle>();
    method.function->runtime_profile_version = 3;
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    std::array<uint64_t, 4> arguments = {0x40, 0x20, 0, 0x801};
    DartPlantArm64Context context{};
    context.x[4] = reinterpret_cast<uint64_t>(descriptor.data()) + 1;
    context.x[15] = reinterpret_cast<uint64_t>(arguments.data());
    alignas(8) std::array<uint8_t, 0x60> thread{};
    std::memcpy(thread.data() + 0x58, &heap_base, sizeof(heap_base));
    context.x[26] = reinterpret_cast<uint64_t>(thread.data());
    DartPlantInvocation invocation{};
    invocation.profile = &profile;
    invocation.requested_method = &method;
    invocation.call_layout = &layout;
    invocation.context = &context;
    invocation.phase = DARTPLANT_INVOCATION_ENTER;

    DartPlantValue value{};
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&invocation, 0, &value));
    EXPECT_EQ(0x20ULL, value.raw);
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant_invocation_get_argument(&invocation, 1, &value));
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_argument(&invocation, 2, &value));
    EXPECT_EQ(0x40ULL, value.raw);
    EXPECT_EQ(24, invocation.closure_type_arguments_location.stack_offset);
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_closure_type_arguments(&invocation, &value));
    EXPECT_EQ(DARTPLANT_VALUE_HEAP_OBJECT, value.kind);
    EXPECT_EQ(0x801ULL, value.raw);

    const DartPlantValue replacement = {DARTPLANT_VALUE_SMI, 0, 0x80};
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_argument(&invocation, 2, &replacement));
    EXPECT_EQ(0x80ULL, arguments[0]);
}

TEST_CASE(VerifiedPairOfTaggedResultUsesBothArm64ReturnRegisters) {
    constexpr uint64_t kCanonicalNull = 0x7400000001ULL;
    dartplant::abi::DartFunctionAbiResolution abi;
    abi.result = {
        .representation = dartplant::abi::DartAbiRepresentation::kPairOfTagged,
        .proof = dartplant::abi::DartAbiProofState::kProven,
    };
    abi.has_stack_calling_convention = true;
    abi.has_optional_parameter_info = true;
    abi.has_max_parameters_in_registers = true;
    abi.fully_proven = true;

    dartplant::abi::DartCallLayout layout;
    EXPECT_TRUE(dartplant::abi::ComputeArm64AotCallLayout(abi, &layout));
    EXPECT_EQ(2u, layout.result.location.count);

    DartPlantArm64Context context{};
    context.x[0] = kCanonicalNull;
    context.x[1] = 0x20;
    DartPlantInvocation invocation{};
    invocation.call_layout = &layout;
    invocation.context = &context;
    invocation.phase = DARTPLANT_INVOCATION_LEAVE;
    invocation.validated_null_value = kCanonicalNull;

    DartPlantValuePair pair{};
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_result_pair(&invocation, &pair));
    EXPECT_EQ(DARTPLANT_VALUE_NULL, pair.first.kind);
    EXPECT_EQ(DARTPLANT_VALUE_SMI, pair.second.kind);
    EXPECT_EQ(0x20ULL, pair.second.raw);

    const DartPlantValuePair replacement = {
        .first = {DARTPLANT_VALUE_SMI, 0, 0x40},
        .second = {DARTPLANT_VALUE_NULL, 0, 0},
    };
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_result_pair(&invocation, &replacement));
    EXPECT_EQ(0x40ULL, context.x[0]);
    EXPECT_EQ(kCanonicalNull, context.x[1]);

    DartPlantValue single{};
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, dartplant_invocation_get_result(&invocation, &single));
}

TEST_CASE(LeaveDispatcherCapturesPairAndFloatingPointReturnChannels) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);

    DartPlantMethod method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->id = reinterpret_cast<uintptr_t>(Replacement);
    hook.code_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    hook.method_storage = std::make_unique<DartPlantMethod>(method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);

    DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = nullptr,
        .on_leave = CaptureWideReturnRegisters,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &method, options, 0, &listener));

    DartPlantArm64Context context{};
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    constexpr uint64_t kPairSecond = 0x1122334455667788ULL;
    constexpr uint64_t kFpResult = 0x400921fb54442d18ULL;
    g_leave_x1 = 0;
    g_leave_v0 = 0;
    dartplant_arm64_dispatch_leave_from_tls(7, kPairSecond, kFpResult);
    EXPECT_EQ(kPairSecond, g_leave_x1);
    EXPECT_EQ(kFpResult, g_leave_v0);

    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

TEST_CASE(InvocationDispatchRunsEnterLeaveAndOriginalPolicy) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.argument_count = 2;
    profile.argument_locations[0] = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};
    profile.argument_locations[1] = {DARTPLANT_ABI_GP_REGISTER, 1, {0, 0}};
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    DartPlantMethod method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->id = reinterpret_cast<uintptr_t>(Replacement);
    hook.code_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    hook.method_storage = std::make_unique<DartPlantMethod>(method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);
    DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OnEnter,
        .on_leave = OnLeave,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &method, options, 0, &listener));

    g_enter_calls = 0;
    g_leave_calls = 0;
    g_enter_depth = 0;
    g_leave_depth = 0;
    g_last_invocation = nullptr;
    DartPlantArm64Context context{};
    context.x[0] = 2;
    context.x[1] = 3;
    const auto enter = dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_EQ(reinterpret_cast<void*>(Replacement), enter.original);
    EXPECT_TRUE(enter.context != nullptr);
    EXPECT_EQ(1, g_enter_calls);
    EXPECT_EQ(12, static_cast<int>(enter.context->x[0]));
    EXPECT_EQ(1U, g_enter_depth);

    const auto leave = dartplant_arm64_dispatch_leave_from_tls(15, 0, 0);
    EXPECT_EQ(1, g_leave_calls);
    EXPECT_EQ(1U, g_leave_depth);
    EXPECT_EQ(115, static_cast<int>(leave.result));
    EXPECT_EQ(115, static_cast<int>(leave.context->x[0]));

    listener->record->options.on_enter = SkipWithResult;
    listener->record->options.on_leave = nullptr;
    context.x[0] = 1;
    const auto skipped = dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_EQ(nullptr, skipped.original);
    EXPECT_TRUE(skipped.context != nullptr);
    EXPECT_EQ(77, static_cast<int>(skipped.context->x[0]));

    listener->record->options.on_enter = CallOriginal;
    g_callback_status = DARTPLANT_OK;
    const auto explicit_original = dartplant_arm64_dispatch_enter(&context, &hook);
    // Host builds have no ARM64 synchronous-original bridge. A failed explicit
    // call must leave the invocation eligible for the normal automatic
    // original path instead of falsely marking it as already executed.
    EXPECT_EQ(DARTPLANT_HOOK_FAILED, g_callback_status);
    EXPECT_EQ(reinterpret_cast<void*>(Replacement), explicit_original.original);
    EXPECT_TRUE(g_last_invocation != nullptr);
    EXPECT_FALSE(dartplant_invocation_is_original_skipped(g_last_invocation));
    (void) dartplant_arm64_dispatch_leave_from_tls(15, 0, 0);
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

TEST_CASE(EntryObserverNeverConsumesReturnFrameOrMutatesOriginal) {
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.backup = reinterpret_cast<void*>(Replacement);
    hook.method_storage = std::make_unique<DartPlantMethod>();
    auto function = std::make_shared<dartplant::DartFunctionHandle>();
    function->source = dartplant::DartFunctionSource::kLiveVm;
    function->is_suspendable = true;
    hook.method_storage->runtime_generation = std::make_shared<std::atomic_uint64_t>(1);
    hook.method_storage->expected_runtime_generation = 1;
    hook.method_storage->function = function;
    hook.profile.flags = DARTPLANT_PROFILE_RAW_GP_RESULT;
    hook.profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};
    unsigned calls = 0;
    hook.options = {sizeof(DartPlantHookOptions),
                    DARTPLANT_HOOK_OBSERVE_ENTRY,
                    [](DartPlantInvocation* invocation, void* data) {
                        EXPECT_EQ(DARTPLANT_INVOCATION_OBSERVE_ENTRY,
                                  dartplant_invocation_phase(invocation));
                        EXPECT_EQ(1U, dartplant_invocation_depth(invocation));
                        const DartPlantValue value{DARTPLANT_VALUE_RAW_WORD, 0, 17};
                        EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
                                  dartplant_invocation_set_result(invocation, &value));
                        EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
                                  dartplant_invocation_set_gp_register(invocation, 0, 17));
                        EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
                                  dartplant_invocation_set_fp_register(invocation, 0, 17));
                        EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
                                  dartplant_invocation_call_original(invocation));
                        EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
                                  dartplant_invocation_skip_original(invocation));
                        ++*static_cast<unsigned*>(data);
                    },
                    nullptr,
                    &calls,
                    nullptr};
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, hook.method_storage.get(),
                                                           hook.options, 0, &listener));
    DartPlantArm64Context context{};
    context.x[0] = 42;
    context.x[30] = 0x5678;
    for (unsigned i = 0; i < 256; ++i) {
        const auto result = dartplant_arm64_dispatch_enter(&context, &hook);
        EXPECT_EQ(&context, result.context);
        EXPECT_EQ(reinterpret_cast<void*>(Replacement), result.original);
        EXPECT_EQ(42ULL, context.x[0]);
        EXPECT_EQ(0x5678ULL, context.x[30]);
        EXPECT_EQ(0ULL, hook.in_flight);
        EXPECT_TRUE(dartplant_listener_is_idle(listener));
    }
    EXPECT_EQ(256U, calls);
    hook.method_storage->runtime_generation->store(2);
    EXPECT_EQ(&context, dartplant_arm64_dispatch_enter(&context, &hook).context);
    EXPECT_EQ(256U, calls);
    EXPECT_EQ(0ULL, hook.in_flight);
    EXPECT_TRUE(dartplant_listener_is_idle(listener));
    auto options = hook.options;
    options.flags = 0;
    DartPlantListener* other = nullptr;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant::AddCallbackListener(&hook, hook.method_storage.get(), options, 0, &other));
    EXPECT_EQ(nullptr, other);
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

TEST_CASE(SuspendableEntryRewritesVerifiedArgumentsWithoutKeepingAReturnFrame) {
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.backup = reinterpret_cast<void*>(Replacement);
    hook.method_storage = std::make_unique<DartPlantMethod>();
    auto& method = *hook.method_storage;
    method.function = std::make_shared<dartplant::DartFunctionHandle>();
    method.function->source = dartplant::DartFunctionSource::kLiveVm;
    method.function->is_suspendable = true;
    method.runtime_generation = std::make_shared<std::atomic_uint64_t>(1);
    method.expected_runtime_generation = 1;
    using namespace dartplant::abi;
    auto layout = std::make_shared<DartCallLayout>();
    layout->dart_sp_register = 15;
    layout->stack_words = 1;
    layout->parameters.resize(2);
    for (auto& param : layout->parameters) {
        param.representation = DartAbiRepresentation::kTagged;
        param.location.count = 1;
    }
    layout->parameters[0].location.locations[0] = {DartAbiLocationKind::kEntryStack, 0, 0};
    layout->parameters[1].location.locations[0] = {DartAbiLocationKind::kGpRegister, 1, 0};
    hook.options = {
        sizeof(DartPlantHookOptions),
        DARTPLANT_HOOK_SUSPENDABLE_ENTRY,
        [](DartPlantInvocation* invocation, void*) {
            EXPECT_EQ(DARTPLANT_INVOCATION_SUSPENDABLE_ENTER,
                      dartplant_invocation_phase(invocation));
            EXPECT_EQ(1U, dartplant_invocation_depth(invocation));
            const DartPlantValue raw{DARTPLANT_VALUE_RAW_WORD, 0, 9};
            EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
                      dartplant_invocation_set_argument(invocation, 0, &raw));
            const DartPlantValue smi{DARTPLANT_VALUE_SMI, 0, 80};
            EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_argument(invocation, 0, &smi));
            EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_argument(invocation, 1, &smi));
            EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
                      dartplant_invocation_set_gp_register(invocation, 1, 0));
            EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
                      dartplant_invocation_set_fp_register(invocation, 1, 0));
            EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
                      dartplant_invocation_set_result(invocation, &smi));
            EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
                      dartplant_invocation_call_original(invocation));
            EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE,
                      dartplant_invocation_skip_original(invocation));
        },
        nullptr,
        nullptr,
        nullptr};
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant::AddCallbackListener(&hook, &method, hook.options, 0, &listener));
    auto bad = hook.options;
    bad.on_leave = OnLeave;
    EXPECT_EQ(
        DARTPLANT_INVALID_ARGUMENT,
        dartplant::AddCallbackListener(&hook, &method, bad, 0, &listener, {}, 0, 0, 0, 0, layout));
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &method, hook.options, 0,
                                                           &listener, {}, 0, 0, 0, 0, layout));
    DartPlantArm64Context context{};
    uint64_t argument = 0;
    context.x[15] = reinterpret_cast<uintptr_t>(&argument);
    context.x[30] = 0x5678;
    for (unsigned i = 0; i < 128; ++i) {
        argument = context.x[1] = 6;
        auto result = dartplant_arm64_dispatch_enter(&context, &hook);
        EXPECT_EQ(&context, result.context);
        EXPECT_EQ(reinterpret_cast<void*>(Replacement), result.original);
        EXPECT_EQ(80ULL, argument);
        EXPECT_EQ(80ULL, context.x[1]);
        EXPECT_EQ(0x5678ULL, context.x[30]);
        EXPECT_EQ(0ULL, hook.in_flight);
        EXPECT_TRUE(dartplant_listener_is_idle(listener));
    }
    ++*method.runtime_generation;
    argument = context.x[1] = 6;
    (void) dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_EQ(6ULL, argument);
    EXPECT_EQ(6ULL, context.x[1]);
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

TEST_CASE(InactivePublishedEntryFailsThroughWithoutStartingBridge) {
    DartPlantHook hook{};
    hook.active.store(false, std::memory_order_release);
    hook.has_method = true;
    hook.backup.store(reinterpret_cast<void*>(Replacement), std::memory_order_release);
    DartPlantArm64Context context{};
    context.x[0] = 0x1234;
    context.pc = 0x1230;
    context.x[30] = 0x5678;

    const auto result = dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_EQ(&context, result.context);
    EXPECT_EQ(0ULL, context.pc);
    EXPECT_EQ(0x5678ULL, context.x[30]);
    EXPECT_TRUE(result.original == reinterpret_cast<void*>(Replacement));
    const auto leave = dartplant_arm64_dispatch_leave_from_tls(0x55, 0, 0);
    EXPECT_TRUE(leave.context == nullptr);
    EXPECT_EQ(0x55ULL, leave.result);
}

TEST_CASE(ReturnDispatchRequiresMatchingDartCallerFrame) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    DartPlantMethod method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    auto physical_payload = std::make_shared<dartplant::DartCodePayload>();
    physical_payload->start = reinterpret_cast<uintptr_t>(Replacement);
    physical_payload->instructions_length = 4;
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    hook.code_target->payload = physical_payload;
    hook.method_storage = std::make_unique<DartPlantMethod>(method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);
    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = nullptr,
        .on_leave = OnLeave,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &method, options, 0, &listener));

    g_leave_calls = 0;
    DartPlantArm64Context context{};
    context.x[15] = 0x11223000U;
    context.x[29] = 0x55667788U;
    context.x[30] = 0x12345678U;
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);

    // A sibling entry can hit a RET patched to the same payload while the
    // outer invocation is still on TLS. A different caller frame must pass
    // through without consuming the outer DispatchFrame.
    const auto sibling_return = dartplant_arm64_dispatch_return_from_hook(
        &hook, 7, 0, 0, 0x87654321U, context.x[15], context.x[29]);
    EXPECT_TRUE(sibling_return.context == nullptr);
    EXPECT_EQ(0, g_leave_calls);

    const auto wrong_spreg = dartplant_arm64_dispatch_return_from_hook(
        &hook, 8, 0, 0, context.x[30], context.x[15] + 16, context.x[29]);
    EXPECT_TRUE(wrong_spreg.context == nullptr);
    EXPECT_EQ(0, g_leave_calls);

    const auto wrong_fp = dartplant_arm64_dispatch_return_from_hook(
        &hook, 8, 0, 0, context.x[30], context.x[15], context.x[29] + 16);
    EXPECT_TRUE(wrong_fp.context == nullptr);
    EXPECT_EQ(0, g_leave_calls);

    const auto owned_return = dartplant_arm64_dispatch_return_from_hook(
        &hook, 9, 0, 0, context.x[30], context.x[15], context.x[29]);
    EXPECT_TRUE(owned_return.context != nullptr);
    EXPECT_EQ(1, g_leave_calls);

    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

TEST_CASE(PayloadReturnDispatchKeepsSiblingHookFramesIndependent) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    auto payload = std::make_shared<dartplant::DartCodePayload>();
    payload->id = 0x1000;
    payload->start = 0x1000;
    payload->instructions_length = 0x100;

    DartPlantMethod first_method{};
    DartPlantHook first_hook{};
    first_hook.active = true;
    first_hook.has_method = true;
    first_hook.state = dartplant::HookRecordState::kInstalled;
    first_hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    first_hook.code_target->entry = 0x1020;
    first_hook.code_target->payload = payload;
    first_hook.method_storage = std::make_unique<DartPlantMethod>(first_method);
    first_hook.profile = profile;
    first_hook.backup = reinterpret_cast<void*>(Replacement);

    DartPlantMethod second_method{};
    DartPlantHook second_hook{};
    second_hook.active = true;
    second_hook.has_method = true;
    second_hook.state = dartplant::HookRecordState::kInstalled;
    second_hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    second_hook.code_target->entry = 0x1040;
    second_hook.code_target->payload = payload;
    second_hook.method_storage = std::make_unique<DartPlantMethod>(second_method);
    second_hook.profile = profile;
    second_hook.backup = reinterpret_cast<void*>(Replacement);

    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = nullptr,
        .on_leave = OnLeave,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* first_listener = nullptr;
    DartPlantListener* second_listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&first_hook, &first_method, options, 0,
                                                           &first_listener));
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&second_hook, &second_method, options, 0,
                                                           &second_listener));

    g_leave_calls = 0;
    DartPlantArm64Context first_context{};
    first_context.x[15] = 0x2000;
    first_context.x[29] = 0x3000;
    first_context.x[30] = 0x4000;
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&first_context, &first_hook).original != nullptr);

    DartPlantArm64Context second_context{};
    second_context.x[15] = 0x1f00;
    second_context.x[29] = 0x2f00;
    second_context.x[30] = 0x5000;
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&second_context, &second_hook).original != nullptr);

    // Both entries share one payload-level return veneer. While the second
    // invocation is on top, a return belonging to the first must pass through.
    const auto premature_first = dartplant_arm64_dispatch_return_from_payload(
        payload.get(), 11, 0, 0, first_context.x[30], first_context.x[15], first_context.x[29]);
    EXPECT_TRUE(premature_first.context == nullptr);
    EXPECT_EQ(0, g_leave_calls);

    const auto second_return = dartplant_arm64_dispatch_return_from_payload(
        payload.get(), 22, 0, 0, second_context.x[30], second_context.x[15], second_context.x[29]);
    EXPECT_TRUE(second_return.context != nullptr);
    EXPECT_EQ(1, g_leave_calls);

    const auto first_return = dartplant_arm64_dispatch_return_from_payload(
        payload.get(), 33, 0, 0, first_context.x[30], first_context.x[15], first_context.x[29]);
    EXPECT_TRUE(first_return.context != nullptr);
    EXPECT_EQ(2, g_leave_calls);

    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(second_listener));
    dartplant_release_listener(second_listener);
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(first_listener));
    dartplant_release_listener(first_listener);
}

TEST_CASE(RuntimeBoundCallbackHookAdmitsFreshListenerAfterGenerationAdvance) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    DartPlantMethod method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    hook.method_storage = std::make_unique<DartPlantMethod>(method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);
    hook.runtime_generation = std::make_shared<std::atomic_uint64_t>(7);
    hook.expected_runtime_generation = 7;

    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OnEnter,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &method, options, 0, &listener,
                                                           hook.runtime_generation, 7));

    hook.runtime_generation->store(8, std::memory_order_release);
    g_enter_calls = 0;
    DartPlantArm64Context context{};
    const auto stale = dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_EQ(reinterpret_cast<void*>(Replacement), stale.original);
    EXPECT_EQ(0, g_enter_calls);

    DartPlantListener* fresh = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &method, options, 0, &fresh,
                                                           hook.runtime_generation, 8));
    EXPECT_TRUE(fresh != nullptr);

    g_enter_calls = 0;
    const auto current = dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_EQ(reinterpret_cast<void*>(Replacement), current.original);
    EXPECT_EQ(1, g_enter_calls);
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);

    hook.state = dartplant::HookRecordState::kUnhooked;
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(fresh));
    dartplant_release_listener(fresh);
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

TEST_CASE(PhysicalHookAcceptsListenerFromDifferentOwnerGenerationToken) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    auto owner_a_generation = std::make_shared<std::atomic_uint64_t>(7);
    auto owner_b_generation = std::make_shared<std::atomic_uint64_t>(7);
    DartPlantMethod physical_method{};
    DartPlantMethod owner_b_method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    hook.method_storage = std::make_unique<DartPlantMethod>(physical_method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);
    hook.runtime_generation = owner_a_generation;
    hook.expected_runtime_generation = 7;

    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OnEnter,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &owner_b_method, options, 0,
                                                           &listener, owner_b_generation, 7));
    EXPECT_TRUE(listener != nullptr);
    EXPECT_EQ(1U, hook.listeners.size());
    EXPECT_TRUE(hook.listeners[0]->runtime_generation == owner_b_generation);
    EXPECT_EQ(7U, hook.listeners[0]->expected_runtime_generation);
    EXPECT_TRUE(hook.runtime_generation == owner_a_generation);
    EXPECT_EQ(7U, owner_a_generation->load(std::memory_order_acquire));
    EXPECT_EQ(7U, owner_b_generation->load(std::memory_order_acquire));
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

TEST_CASE(RuntimeAddListenerAcceptsSecondOwnerOnExistingPhysicalHook) {
#if !defined(__aarch64__)
    return;
#endif
    InstallTestHost(FakeHook, FakeUnhook);
    g_fake_unhook_calls = 0;

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    DartPlantRuntime* runtime = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
    EXPECT_TRUE(runtime != nullptr);

    auto& engine = dartplant::RuntimeEngine(runtime);
    engine.incarnation_epoch = 1;
    auto& group_a = dartplant::RuntimeIsolateGroup(runtime);
    group_a.incarnation_epoch = 1;
    dartplant::SetActiveRuntimeState(runtime, DARTPLANT_RUNTIME_READY);
    dartplant::SetActiveProfileMatched(runtime, true);

    auto physical_target = std::make_shared<dartplant::DartEntryTarget>();
    physical_target->id = reinterpret_cast<uintptr_t>(MultiOwnerPublicTarget);
    physical_target->entry = reinterpret_cast<uintptr_t>(MultiOwnerPublicTarget);
    physical_target->identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;

    const auto make_method = [&](const std::shared_ptr<std::atomic_uint64_t>& generation,
                                 uint64_t expected_generation) {
        DartPlantMethod method{};
        method.runtime_generation = generation;
        method.expected_runtime_generation = expected_generation;
        method.function = std::make_shared<dartplant::DartFunctionHandle>();
        method.function->source = dartplant::DartFunctionSource::kSynthetic;
        method.function->code_target = physical_target;
        return method;
    };

    DartPlantMethod method_a =
        make_method(group_a.generation, group_a.generation->load(std::memory_order_acquire));
    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OnEnter,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* listener_a = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_add_listener(runtime, &method_a, &options, 0, &listener_a));
    EXPECT_TRUE(listener_a != nullptr);
    DartPlantHook* hook = listener_a->hook;
    EXPECT_TRUE(hook != nullptr);
    EXPECT_EQ(1U, hook->listeners.size());

    auto group_b = std::make_unique<dartplant::RuntimeIsolateGroupState>();
    group_b->incarnation_epoch = 2;
    group_b->runtime_state = DARTPLANT_RUNTIME_READY;
    group_b->profile_matched = true;
    auto generation_b = group_b->generation;
    const uint64_t expected_b = generation_b->load(std::memory_order_acquire);
    engine.isolate_groups.push_back(std::move(group_b));
    engine.active_isolate_group_index = engine.isolate_groups.size() - 1;
    dartplant::ProjectActiveGeneration(runtime);
    dartplant::ProjectActiveRuntimeState(runtime);

    DartPlantMethod method_b = make_method(generation_b, expected_b);
    DartPlantListener* listener_b = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_add_listener(runtime, &method_b, &options, 0, &listener_b));
    EXPECT_TRUE(listener_b != nullptr);
    EXPECT_TRUE(listener_b->hook == hook);
    EXPECT_EQ(2U, hook->listeners.size());
    EXPECT_TRUE(hook->listeners[0]->runtime_generation == method_a.runtime_generation ||
                hook->listeners[1]->runtime_generation == method_a.runtime_generation);
    EXPECT_TRUE(hook->listeners[0]->runtime_generation == generation_b ||
                hook->listeners[1]->runtime_generation == generation_b);

    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener_a));
    EXPECT_EQ(0, g_fake_unhook_calls);
    EXPECT_TRUE(hook->active.load(std::memory_order_acquire));
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener_b));
    EXPECT_EQ(1, g_fake_unhook_calls);
    dartplant_release_listener(listener_a);
    dartplant_release_listener(listener_b);
    dartplant_runtime_destroy(runtime);
    dartplant_reset();
}

TEST_CASE(RuntimeInvalidationRemovesOnlyMatchingOwnerListenerFromSharedPhysicalHook) {
#if !defined(__aarch64__)
    return;
#endif
    InstallTestHost(FakeHook, FakeUnhook);
    g_fake_unhook_calls = 0;

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = reinterpret_cast<uintptr_t>(MultiOwnerInvalidationTarget);
    target->entry = reinterpret_cast<uintptr_t>(MultiOwnerInvalidationTarget);
    target->identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    auto generation_a = std::make_shared<std::atomic_uint64_t>(11);
    auto generation_b = std::make_shared<std::atomic_uint64_t>(17);

    const auto make_method = [&](const std::shared_ptr<std::atomic_uint64_t>& generation,
                                 uint64_t expected_generation) {
        DartPlantMethod method{};
        method.runtime_generation = generation;
        method.expected_runtime_generation = expected_generation;
        method.function = std::make_shared<dartplant::DartFunctionHandle>();
        method.function->source = dartplant::DartFunctionSource::kSynthetic;
        method.function->code_target = target;
        return method;
    };
    DartPlantMethod method_a = make_method(generation_a, 11);
    DartPlantMethod method_b = make_method(generation_b, 17);

    int callback_a = 1;
    int callback_b = 2;
    DartPlantHookOptions options_a = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OrderedEnter,
        .on_leave = nullptr,
        .user_data = &callback_a,
        .vm_adapter = nullptr,
    };
    DartPlantHookOptions options_b = options_a;
    options_b.user_data = &callback_b;

    DartPlantHook* hook = nullptr;
    DartPlantListener* listener_a = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::InstallCallbackHook(&method_a, profile, options_a, 0, &hook,
                                                           &listener_a, 0, generation_a, 11));
    EXPECT_TRUE(hook != nullptr);
    EXPECT_TRUE(listener_a != nullptr);

    DartPlantListener* listener_b = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(hook, &method_b, options_b, 0,
                                                           &listener_b, generation_b, 17));
    EXPECT_EQ(2U, hook->listeners.size());

    // Retiring A's logical runtime generation must not tear down the process-
    // wide entry patch while B still owns a listener on that same target.
    EXPECT_EQ(DARTPLANT_OK, dartplant::InvalidateRuntimeHooks(generation_a));
    EXPECT_EQ(0, g_fake_unhook_calls);
    EXPECT_TRUE(hook->active.load(std::memory_order_acquire));
    EXPECT_EQ(1U, hook->listeners.size());
    EXPECT_FALSE(dartplant_listener_is_active(listener_a));
    EXPECT_TRUE(dartplant_listener_is_active(listener_b));
    EXPECT_TRUE(hook->listeners.front() == listener_b->record);

    g_callback_order.clear();
    DartPlantArm64Context context{};
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, hook).original != nullptr);
    EXPECT_EQ(1U, g_callback_order.size());
    EXPECT_EQ(2, g_callback_order[0]);
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);

    // Once B retires too, the last logical user is gone and physical unhook is
    // allowed to run exactly once.
    EXPECT_EQ(DARTPLANT_OK, dartplant::InvalidateRuntimeHooks(generation_b));
    EXPECT_EQ(1, g_fake_unhook_calls);
    EXPECT_TRUE(!hook->active.load(std::memory_order_acquire));
    EXPECT_TRUE(hook->listeners.empty());

    dartplant_release_listener(listener_a);
    dartplant_release_listener(listener_b);
    dartplant_release_hook(hook);
    dartplant_reset();
}

TEST_CASE(RuntimeRetirementRemovesOnlyMatchingOwnerListenerFromSharedPhysicalHook) {
#if !defined(__aarch64__)
    return;
#endif
    InstallTestHost(FakeHook, FakeUnhook);
    g_fake_unhook_calls = 0;

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = reinterpret_cast<uintptr_t>(MultiOwnerInvalidationTarget);
    target->entry = reinterpret_cast<uintptr_t>(MultiOwnerInvalidationTarget);
    target->identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    auto generation_a = std::make_shared<std::atomic_uint64_t>(21);
    auto generation_b = std::make_shared<std::atomic_uint64_t>(29);

    const auto make_method = [&](const std::shared_ptr<std::atomic_uint64_t>& generation,
                                 uint64_t expected_generation) {
        DartPlantMethod method{};
        method.runtime_generation = generation;
        method.expected_runtime_generation = expected_generation;
        method.function = std::make_shared<dartplant::DartFunctionHandle>();
        method.function->source = dartplant::DartFunctionSource::kSynthetic;
        method.function->code_target = target;
        return method;
    };
    DartPlantMethod method_a = make_method(generation_a, 21);
    DartPlantMethod method_b = make_method(generation_b, 29);

    int callback_a = 1;
    int callback_b = 2;
    DartPlantHookOptions options_a = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OrderedEnter,
        .on_leave = nullptr,
        .user_data = &callback_a,
        .vm_adapter = nullptr,
    };
    DartPlantHookOptions options_b = options_a;
    options_b.user_data = &callback_b;

    DartPlantHook* hook = nullptr;
    DartPlantListener* listener_a = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::InstallCallbackHook(&method_a, profile, options_a, 0, &hook,
                                                           &listener_a, 0, generation_a, 21));
    DartPlantListener* listener_b = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(hook, &method_b, options_b, 0,
                                                           &listener_b, generation_b, 29));
    EXPECT_EQ(2U, hook->listeners.size());

    dartplant::RetireRuntimeHooks(generation_a);
    EXPECT_EQ(0, g_fake_unhook_calls);
    EXPECT_TRUE(hook->active.load(std::memory_order_acquire));
    EXPECT_EQ(1U, hook->listeners.size());
    EXPECT_FALSE(dartplant_listener_is_active(listener_a));
    EXPECT_TRUE(dartplant_listener_is_active(listener_b));
    EXPECT_TRUE(hook->listeners.front() == listener_b->record);

    g_callback_order.clear();
    DartPlantArm64Context context{};
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, hook).original != nullptr);
    EXPECT_EQ(1U, g_callback_order.size());
    EXPECT_EQ(2, g_callback_order[0]);
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);

    dartplant::RetireRuntimeHooks(generation_b);
    EXPECT_TRUE(!hook->active.load(std::memory_order_acquire));
    EXPECT_TRUE(hook->state == dartplant::HookRecordState::kRetired);
    EXPECT_TRUE(hook->listeners.empty());
    EXPECT_EQ(0, g_fake_unhook_calls);

    dartplant_release_listener(listener_a);
    dartplant_release_listener(listener_b);
    dartplant_release_hook(hook);
    dartplant_reset();
}

TEST_CASE(VmAdapterQuiesceRemovesOnlyItsListenerFromSharedPhysicalHook) {
#if !defined(__aarch64__)
    return;
#endif
    InstallTestHost(FakeHook, FakeUnhook);
    g_fake_unhook_calls = 0;

    FakeVmState state_a{};
    FakeVmState state_b{};
    const DartPlantVmAdapterCallbacks callbacks = {
        .struct_size = sizeof(DartPlantVmAdapterCallbacks),
        .adapter_version = 1,
        .enter_isolate = FakeEnter,
        .leave_isolate = FakeLeave,
        .enter_scope = FakeEnterScope,
        .leave_scope = FakeLeaveScope,
        .retain_object = FakeRetain,
        .release_object = FakeRelease,
        .object_kind = FakeKind,
        .object_to_raw = FakeRaw,
        .object_is_alive = FakeAlive,
        .pin_generated_roots = nullptr,
        .generated_root_get = nullptr,
        .generated_root_set = nullptr,
        .unpin_generated_roots = nullptr,
        .enter_generated_to_native = nullptr,
        .leave_native_to_generated = nullptr,
        .read_active_exception = nullptr,
        .read_active_stacktrace = nullptr,
        .read_type_arguments_element = nullptr,
        .prove_capability = nullptr,
        .begin_live_heap_observation = nullptr,
        .end_live_heap_observation = nullptr,
        .prove_receiver_type = nullptr,
        .prove_receiver_subtype = nullptr,
    };
    DartPlantVmAdapter* adapter_a = nullptr;
    DartPlantVmAdapter* adapter_b = nullptr;
    const DartPlantIsolateIdentity isolate_a = {0x101, 0x201, 11};
    const DartPlantIsolateIdentity isolate_b = {0x102, 0x202, 17};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state_a, &adapter_a));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state_b, &adapter_b));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter_a, &isolate_a));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter_b, &isolate_b));

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = reinterpret_cast<uintptr_t>(MultiOwnerQuiesceTarget);
    target->entry = reinterpret_cast<uintptr_t>(MultiOwnerQuiesceTarget);
    target->identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    auto generation_a = std::make_shared<std::atomic_uint64_t>(11);
    auto generation_b = std::make_shared<std::atomic_uint64_t>(17);

    const auto make_method = [&](const std::shared_ptr<std::atomic_uint64_t>& generation,
                                 uint64_t expected_generation) {
        DartPlantMethod method{};
        method.runtime_generation = generation;
        method.expected_runtime_generation = expected_generation;
        method.function = std::make_shared<dartplant::DartFunctionHandle>();
        method.function->source = dartplant::DartFunctionSource::kSynthetic;
        method.function->code_target = target;
        return method;
    };
    DartPlantMethod method_a = make_method(generation_a, 11);
    DartPlantMethod method_b = make_method(generation_b, 17);

    int callback_a = 1;
    int callback_b = 2;
    DartPlantHookOptions options_a = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OrderedEnter,
        .on_leave = nullptr,
        .user_data = &callback_a,
        .vm_adapter = adapter_a,
    };
    DartPlantHookOptions options_b = options_a;
    options_b.user_data = &callback_b;
    options_b.vm_adapter = adapter_b;

    DartPlantHook* hook = nullptr;
    DartPlantListener* listener_a = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::InstallCallbackHook(&method_a, profile, options_a, 0, &hook,
                                                           &listener_a, 0, generation_a, 11));
    DartPlantListener* listener_b = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(hook, &method_b, options_b, 0,
                                                           &listener_b, generation_b, 17));
    EXPECT_EQ(2U, hook->listeners.size());

    EXPECT_EQ(DARTPLANT_OK, dartplant::QuiesceVmAdapterHooks(adapter_a));
    EXPECT_EQ(0, g_fake_unhook_calls);
    EXPECT_TRUE(hook->active.load(std::memory_order_acquire));
    EXPECT_EQ(1U, hook->listeners.size());
    EXPECT_FALSE(dartplant_listener_is_active(listener_a));
    EXPECT_TRUE(dartplant_listener_is_active(listener_b));
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterCheckQuiescent(adapter_a));

    g_callback_order.clear();
    DartPlantArm64Context context{};
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, hook).original != nullptr);
    EXPECT_EQ(1U, g_callback_order.size());
    EXPECT_EQ(2, g_callback_order[0]);
    EXPECT_EQ(0, state_a.scope_enters);
    EXPECT_EQ(1, state_b.scope_enters);
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);
    EXPECT_EQ(0, state_a.scope_leaves);
    EXPECT_EQ(1, state_b.scope_leaves);

    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener_b));
    EXPECT_EQ(1, g_fake_unhook_calls);
    dartplant_release_listener(listener_a);
    dartplant_release_listener(listener_b);
    dartplant_release_hook(hook);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter_a, &isolate_a));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter_b, &isolate_b));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter_a));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter_b));
    dartplant_reset();
}

TEST_CASE(PhysicalReturnCookieRemainsPhysicalAcrossLogicalOwnerTargetSwitch) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    EXPECT_TRUE(dartplant::RuntimeProfileCount() != 0);
    const auto& owner_profile = dartplant::RuntimeProfiles()[0];
    EXPECT_TRUE(owner_profile.live_vm.thr_register < 31);
    EXPECT_TRUE(owner_profile.live_vm.thread_isolate_group_offset != 0);

    auto physical_payload = std::make_shared<dartplant::DartCodePayload>();
    physical_payload->start = reinterpret_cast<uintptr_t>(Replacement);
    physical_payload->instructions_length = 4;
    auto physical_target = std::make_shared<dartplant::DartEntryTarget>();
    physical_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    physical_target->payload = physical_payload;
    auto logical_payload_b = std::make_shared<dartplant::DartCodePayload>();
    logical_payload_b->start = reinterpret_cast<uintptr_t>(Replacement);
    logical_payload_b->instructions_length = 4;
    auto logical_target_b = std::make_shared<dartplant::DartEntryTarget>();
    logical_target_b->entry = physical_target->entry;
    logical_target_b->payload = logical_payload_b;
    auto generation_a = std::make_shared<std::atomic_uint64_t>(11);
    auto generation_b = std::make_shared<std::atomic_uint64_t>(17);
    constexpr uint64_t kGroupA = 0x11111000ULL;
    constexpr uint64_t kGroupB = 0x22222000ULL;

    const auto make_owner_method = [&](uint64_t group,
                                       const std::shared_ptr<std::atomic_uint64_t>& generation,
                                       uint64_t expected_generation,
                                       const std::shared_ptr<dartplant::DartEntryTarget>& target) {
        DartPlantMethod method{};
        method.runtime_generation = generation;
        method.expected_runtime_generation = expected_generation;
        method.function = std::make_shared<dartplant::DartFunctionHandle>();
        method.function->source = dartplant::DartFunctionSource::kLiveVm;
        method.function->runtime_profile_version = owner_profile.live_vm.profile_version;
        method.function->isolate_group_identity = group;
        method.function->owner.runtime_generation = expected_generation;
        method.function->thread_jump_to_frame_entry_point_offset = 8;
        method.function->code_target = target;
        return method;
    };
    DartPlantMethod method_a = make_owner_method(kGroupA, generation_a, 11, physical_target);
    DartPlantMethod method_b = make_owner_method(kGroupB, generation_b, 17, logical_target_b);

    // Keep the physical representative synthetic: this unit test is about
    // listener-scoped owner selection and adapter routing, not the real-Dart
    // generated/native bridge or JumpToFrame installation.
    DartPlantMethod physical_method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = physical_target;
    hook.method_storage = std::make_unique<DartPlantMethod>(physical_method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);
    hook.runtime_generation = generation_a;
    hook.expected_runtime_generation = 11;

    int callback_a = 1;
    int callback_b = 2;
    DartPlantHookOptions options_a = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OrderedEnter,
        .on_leave = OnLeave,
        .user_data = &callback_a,
        .vm_adapter = nullptr,
    };
    DartPlantHookOptions options_b = options_a;
    options_b.user_data = &callback_b;
    auto call_layout = std::make_shared<dartplant::abi::DartCallLayout>();
    call_layout->dart_sp_register = 15;

    DartPlantListener* listener_a = nullptr;
    DartPlantListener* listener_b = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(&hook, &method_a, options_a, 0, &listener_a,
                                             generation_a, 11, 0, 0, 0, call_layout));
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(&hook, &method_b, options_b, 0, &listener_b,
                                             generation_b, 17, 0, 0, 0, call_layout));
    EXPECT_EQ(2U, hook.listeners.size());
    EXPECT_EQ(kGroupA, listener_a->record->requested_method->function->isolate_group_identity);
    EXPECT_EQ(kGroupB, listener_b->record->requested_method->function->isolate_group_identity);
    EXPECT_TRUE(listener_a->record->requested_method->function->code_target == physical_target);
    EXPECT_TRUE(listener_b->record->requested_method->function->code_target == logical_target_b);

    std::vector<uint8_t> fake_thread(owner_profile.live_vm.thread_isolate_group_offset +
                                     sizeof(uint64_t));
    std::array<uint64_t, 16> fake_stack{};
    DartPlantArm64Context context{};
    context.x[owner_profile.live_vm.thr_register] = reinterpret_cast<uintptr_t>(fake_thread.data());
    context.x[15] = reinterpret_cast<uintptr_t>(fake_stack.data() + 8);
    context.x[29] = context.x[15] + 4 * sizeof(uint64_t);
    context.x[30] = reinterpret_cast<uintptr_t>(Replacement);

    g_callback_order.clear();
    std::memcpy(fake_thread.data() + owner_profile.live_vm.thread_isolate_group_offset, &kGroupA,
                sizeof(kGroupA));
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_EQ(1U, g_callback_order.size());
    EXPECT_EQ(1, g_callback_order[0]);
    g_leave_calls = 0;
    const auto return_a = dartplant_arm64_dispatch_return_from_payload(
        physical_payload.get(), 5, 0, 0, context.x[30], context.x[15], context.x[29]);
    EXPECT_TRUE(return_a.context != nullptr);
    EXPECT_EQ(1, g_leave_calls);

    g_callback_order.clear();
    std::memcpy(fake_thread.data() + owner_profile.live_vm.thread_isolate_group_offset, &kGroupB,
                sizeof(kGroupB));
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_EQ(1U, g_callback_order.size());
    EXPECT_EQ(2, g_callback_order[0]);
    EXPECT_TRUE(method_b.function->code_target->payload.get() != physical_payload.get());
    g_leave_calls = 0;
    EXPECT_EQ(1U, listener_b->record->in_flight.load(std::memory_order_acquire));
    EXPECT_EQ(1U, hook.in_flight);
    const auto logical_return_b = dartplant_arm64_dispatch_return_from_payload(
        logical_payload_b.get(), 5, 0, 0, context.x[30], context.x[15], context.x[29]);
    EXPECT_TRUE(logical_return_b.context == nullptr);
    EXPECT_EQ(0, g_leave_calls);
    EXPECT_EQ(1U, listener_b->record->in_flight.load(std::memory_order_acquire));
    EXPECT_EQ(1U, hook.in_flight);
    const auto return_b = dartplant_arm64_dispatch_return_from_payload(
        physical_payload.get(), 5, 0, 0, context.x[30], context.x[15], context.x[29]);
    EXPECT_TRUE(return_b.context != nullptr);
    EXPECT_EQ(1, g_leave_calls);
    EXPECT_EQ(0U, listener_b->record->in_flight.load(std::memory_order_acquire));
    EXPECT_EQ(0U, hook.in_flight);

    // Retiring A's logical generation must make only A fail closed. B keeps
    // using the same physical patch and its own adapter/binding.
    generation_a->store(12, std::memory_order_release);
    g_callback_order.clear();
    std::memcpy(fake_thread.data() + owner_profile.live_vm.thread_isolate_group_offset, &kGroupA,
                sizeof(kGroupA));
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_TRUE(g_callback_order.empty());
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);

    std::memcpy(fake_thread.data() + owner_profile.live_vm.thread_isolate_group_offset, &kGroupB,
                sizeof(kGroupB));
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_EQ(1U, g_callback_order.size());
    EXPECT_EQ(2, g_callback_order[0]);
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);

    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener_a));
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener_b));
    dartplant_release_listener(listener_a);
    dartplant_release_listener(listener_b);
}

TEST_CASE(ExecutionBindingRequiresEquivalentCompleteCallLayout) {
    using Layout = dartplant::abi::DartCallLayout;
    using LocationKind = dartplant::abi::DartAbiLocationKind;
    using Representation = dartplant::abi::DartAbiRepresentation;
    using FormalKind = dartplant::abi::DartClosureFormalKind;

    Layout base{};
    base.vm_artifact_generation = 7;
    base.vm_isolate_generation = 11;
    base.vm_semantic_observation_receipt = true;
    base.dart_sp_register = 15;
    base.stack_words = 1;
    base.parameters.resize(2);
    base.parameters[0].representation = Representation::kTagged;
    base.parameters[0].location.count = 1;
    base.parameters[0].location.locations[0] = {.kind = LocationKind::kGpRegister,
                                                .register_index = 1};
    base.parameters[1].representation = Representation::kUnboxedDouble;
    base.parameters[1].location.count = 1;
    base.parameters[1].location.locations[0] = {.kind = LocationKind::kEntryStack,
                                                .stack_offset = 0};
    base.result.representation = Representation::kTagged;
    base.result.location.count = 1;
    base.result.location.locations[0] = {.kind = LocationKind::kGpRegister, .register_index = 0};
    base.has_closure_receiver = true;
    base.closure_receiver_location = {.kind = LocationKind::kGpRegister, .register_index = 0};
    base.has_arguments_descriptor = true;
    base.arguments_descriptor_location = {.kind = LocationKind::kGpRegister, .register_index = 4};
    base.closure_signature = dartplant::abi::DartClosureSignatureLayout{};
    base.closure_signature->implicit_parameter_count = 1;
    base.closure_signature->fixed_parameter_count = 2;
    base.closure_signature->optional_parameter_count = 1;
    base.closure_signature->type_parameter_count = 1;
    base.closure_signature->parent_type_argument_count = 1;
    base.closure_signature->has_named_optional_parameters = true;
    base.closure_signature->formals.push_back(
        {.signature_index = 1, .kind = FormalKind::kNamed, .is_required = true, .name = "value"});

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    const auto run_case = [&](const Layout& second_layout, bool equivalent) {
        auto target = std::make_shared<dartplant::DartEntryTarget>();
        target->entry = reinterpret_cast<uintptr_t>(Replacement);
        auto generation = std::make_shared<std::atomic_uint64_t>(11);
        DartPlantMethod method{};
        method.runtime_generation = generation;
        method.expected_runtime_generation = 11;
        method.function = std::make_shared<dartplant::DartFunctionHandle>();
        method.function->source = dartplant::DartFunctionSource::kSynthetic;
        method.function->code_target = target;

        DartPlantHook hook{};
        hook.active = true;
        hook.has_method = true;
        hook.state = dartplant::HookRecordState::kInstalled;
        hook.code_target = target;
        hook.method_storage = std::make_unique<DartPlantMethod>(method);
        hook.profile = profile;
        hook.backup = reinterpret_cast<void*>(Replacement);

        int first_label = 1;
        int second_label = 2;
        DartPlantHookOptions options = {
            .struct_size = sizeof(DartPlantHookOptions),
            .flags = 0,
            .on_enter = OrderedEnter,
            .on_leave = OnLeave,
            .user_data = &first_label,
            .vm_adapter = nullptr,
        };
        DartPlantListener* first = nullptr;
        DartPlantListener* second = nullptr;
        const auto first_layout = std::make_shared<const Layout>(base);
        const auto second_binding = std::make_shared<const Layout>(second_layout);
        EXPECT_TRUE(first_layout.get() != second_binding.get());
        EXPECT_EQ(DARTPLANT_OK,
                  dartplant::AddCallbackListener(&hook, &method, options, 0, &first, generation, 11,
                                                 0, 0, 0, first_layout));
        options.user_data = &second_label;
        EXPECT_EQ(DARTPLANT_OK,
                  dartplant::AddCallbackListener(&hook, &method, options, 0, &second, generation,
                                                 11, 0, 0, 0, second_binding));

        g_callback_order.clear();
        g_leave_calls = 0;
        DartPlantArm64Context context{};
        EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
        EXPECT_EQ(equivalent ? 2U : 1U, g_callback_order.size());
        EXPECT_EQ(1, g_callback_order[0]);
        if (equivalent) EXPECT_EQ(2, g_callback_order[1]);
        EXPECT_EQ(1U, first->record->in_flight.load(std::memory_order_acquire));
        EXPECT_EQ(equivalent ? 1U : 0U, second->record->in_flight.load(std::memory_order_acquire));
        (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);
        EXPECT_EQ(equivalent ? 2 : 1, g_leave_calls);
        EXPECT_EQ(0U, first->record->in_flight.load(std::memory_order_acquire));
        EXPECT_EQ(0U, second->record->in_flight.load(std::memory_order_acquire));
        EXPECT_EQ(0U, hook.in_flight);
        EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(first));
        EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(second));
        dartplant_release_listener(first);
        dartplant_release_listener(second);
    };

    // Separate immutable layout instances with the same complete structure
    // may share the execution binding; pointer equality is not required.
    run_case(base, true);
    const std::vector<void (*)(Layout&)> mutations = {
        [](Layout& value) { ++value.vm_artifact_generation; },
        [](Layout& value) { ++value.vm_isolate_generation; },
        [](Layout& value) { value.vm_semantic_observation_receipt = false; },
        [](Layout& value) { value.parameters.pop_back(); },
        [](Layout& value) { value.parameters[0].representation = Representation::kUnboxedInt64; },
        [](Layout& value) { value.parameters[0].location.count = 0; },
        [](Layout& value) { value.parameters[0].location.locations[0].register_index = 2; },
        [](Layout& value) { value.parameters[1].location.locations[0].stack_offset = 8; },
        [](Layout& value) { value.result.representation = Representation::kUnboxedInt64; },
        [](Layout& value) { value.result.location.count = 0; },
        [](Layout& value) { value.result.location.locations[0].register_index = 1; },
        [](Layout& value) { ++value.stack_words; },
        [](Layout& value) { value.dart_sp_register = 14; },
        [](Layout& value) { value.has_closure_receiver = false; },
        [](Layout& value) { value.closure_receiver_location.register_index = 1; },
        [](Layout& value) { value.has_arguments_descriptor = false; },
        [](Layout& value) { value.arguments_descriptor_location.register_index = 5; },
        [](Layout& value) { value.closure_signature.reset(); },
        [](Layout& value) { ++value.closure_signature->implicit_parameter_count; },
        [](Layout& value) { ++value.closure_signature->fixed_parameter_count; },
        [](Layout& value) { ++value.closure_signature->optional_parameter_count; },
        [](Layout& value) { ++value.closure_signature->type_parameter_count; },
        [](Layout& value) { ++value.closure_signature->parent_type_argument_count; },
        [](Layout& value) { value.closure_signature->has_named_optional_parameters = false; },
        [](Layout& value) { value.closure_signature->formals.clear(); },
        [](Layout& value) { ++value.closure_signature->formals[0].signature_index; },
        [](Layout& value) {
            value.closure_signature->formals[0].kind = FormalKind::kOptionalPositional;
        },
        [](Layout& value) { value.closure_signature->formals[0].is_required = false; },
        [](Layout& value) { value.closure_signature->formals[0].name = "other"; },
    };
    for (auto mutate : mutations) {
        Layout mismatched = base;
        mutate(mismatched);
        run_case(mismatched, false);
    }
}

TEST_CASE(PhysicalHookRoutesDifferentOwnersToTheirOwnVmAdapters) {
#if !defined(__aarch64__)
    return;
#endif
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    EXPECT_TRUE(dartplant::RuntimeProfileCount() != 0);
    const auto& owner_profile = dartplant::RuntimeProfiles()[0];
    EXPECT_TRUE(owner_profile.live_vm.thr_register < 31);
    EXPECT_TRUE(owner_profile.live_vm.thread_isolate_group_offset != 0);

    FakeVmState state_a{};
    FakeVmState state_b{};
    const DartPlantVmAdapterCallbacks callbacks = {
        .struct_size = sizeof(DartPlantVmAdapterCallbacks),
        .adapter_version = 1,
        .enter_isolate = FakeEnter,
        .leave_isolate = FakeLeave,
        .enter_scope = FakeEnterScope,
        .leave_scope = FakeLeaveScope,
        .retain_object = FakeRetain,
        .release_object = FakeRelease,
        .object_kind = FakeKind,
        .object_to_raw = FakeRaw,
        .object_is_alive = FakeAlive,
        .pin_generated_roots = nullptr,
        .generated_root_get = nullptr,
        .generated_root_set = nullptr,
        .unpin_generated_roots = nullptr,
        .enter_generated_to_native = nullptr,
        .leave_native_to_generated = nullptr,
        .read_active_exception = nullptr,
        .read_active_stacktrace = nullptr,
        .read_type_arguments_element = nullptr,
        .prove_capability = nullptr,
        .begin_live_heap_observation = nullptr,
        .end_live_heap_observation = nullptr,
        .prove_receiver_type = nullptr,
        .prove_receiver_subtype = nullptr,
    };
    DartPlantVmAdapter* adapter_a = nullptr;
    DartPlantVmAdapter* adapter_b = nullptr;
    const DartPlantIsolateIdentity isolate_a = {0x101, 0x201, 11};
    const DartPlantIsolateIdentity isolate_b = {0x102, 0x202, 17};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state_a, &adapter_a));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state_b, &adapter_b));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter_a, &isolate_a));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter_b, &isolate_b));

    auto physical_target = std::make_shared<dartplant::DartEntryTarget>();
    physical_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    auto generation_a = std::make_shared<std::atomic_uint64_t>(11);
    auto generation_b = std::make_shared<std::atomic_uint64_t>(17);
    constexpr uint64_t kGroupA = 0x11111000ULL;
    constexpr uint64_t kGroupB = 0x22222000ULL;

    const auto make_owner_method = [&](uint64_t group,
                                       const std::shared_ptr<std::atomic_uint64_t>& generation,
                                       uint64_t expected_generation) {
        DartPlantMethod method{};
        method.runtime_generation = generation;
        method.expected_runtime_generation = expected_generation;
        method.function = std::make_shared<dartplant::DartFunctionHandle>();
        method.function->source = dartplant::DartFunctionSource::kLiveVm;
        method.function->runtime_profile_version = owner_profile.live_vm.profile_version;
        method.function->isolate_group_identity = group;
        method.function->owner.runtime_generation = expected_generation;
        method.function->thread_jump_to_frame_entry_point_offset = 8;
        method.function->code_target = physical_target;
        return method;
    };
    DartPlantMethod method_a = make_owner_method(kGroupA, generation_a, 11);
    DartPlantMethod method_b = make_owner_method(kGroupB, generation_b, 17);

    // Keep the physical representative synthetic: this unit test is about
    // listener-scoped owner selection and adapter routing, not the real-Dart
    // generated/native bridge or JumpToFrame installation.
    DartPlantMethod physical_method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = physical_target;
    hook.method_storage = std::make_unique<DartPlantMethod>(physical_method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);
    hook.runtime_generation = generation_a;
    hook.expected_runtime_generation = 11;
    hook.vm_adapter = adapter_a;

    int callback_a = 1;
    int callback_b = 2;
    DartPlantHookOptions options_a = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OrderedEnter,
        .on_leave = nullptr,
        .user_data = &callback_a,
        .vm_adapter = adapter_a,
    };
    DartPlantHookOptions options_b = options_a;
    options_b.user_data = &callback_b;
    options_b.vm_adapter = adapter_b;
    auto call_layout = std::make_shared<dartplant::abi::DartCallLayout>();
    call_layout->dart_sp_register = 15;

    DartPlantListener* listener_a = nullptr;
    DartPlantListener* listener_b = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(&hook, &method_a, options_a, 0, &listener_a,
                                             generation_a, 11, 0, 0, 0, call_layout));
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(&hook, &method_b, options_b, 0, &listener_b,
                                             generation_b, 17, 0, 0, 0, call_layout));
    EXPECT_EQ(2U, hook.listeners.size());

    std::vector<uint8_t> fake_thread(owner_profile.live_vm.thread_isolate_group_offset +
                                     sizeof(uint64_t));
    std::array<uint64_t, 16> fake_stack{};
    DartPlantArm64Context context{};
    context.x[owner_profile.live_vm.thr_register] = reinterpret_cast<uintptr_t>(fake_thread.data());
    context.x[15] = reinterpret_cast<uintptr_t>(fake_stack.data() + 8);
    context.x[29] = context.x[15] + 4 * sizeof(uint64_t);
    context.x[30] = reinterpret_cast<uintptr_t>(Replacement);

    g_callback_order.clear();
    std::memcpy(fake_thread.data() + owner_profile.live_vm.thread_isolate_group_offset, &kGroupA,
                sizeof(kGroupA));
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_EQ(1U, g_callback_order.size());
    EXPECT_EQ(1, g_callback_order[0]);
    EXPECT_EQ(1, state_a.scope_enters);
    EXPECT_EQ(0, state_b.scope_enters);
    EXPECT_EQ(1, state_a.generated_enters);
    EXPECT_EQ(0, state_b.generated_enters);
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);
    EXPECT_EQ(1, state_a.scope_leaves);
    EXPECT_EQ(0, state_b.scope_leaves);
    EXPECT_EQ(1, state_a.generated_leaves);
    EXPECT_EQ(0, state_b.generated_leaves);

    g_callback_order.clear();
    std::memcpy(fake_thread.data() + owner_profile.live_vm.thread_isolate_group_offset, &kGroupB,
                sizeof(kGroupB));
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_EQ(1U, g_callback_order.size());
    EXPECT_EQ(2, g_callback_order[0]);
    EXPECT_EQ(1, state_a.scope_enters);
    EXPECT_EQ(1, state_b.scope_enters);
    EXPECT_EQ(1, state_a.generated_enters);
    EXPECT_EQ(1, state_b.generated_enters);
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);
    EXPECT_EQ(1, state_a.scope_leaves);
    EXPECT_EQ(1, state_b.scope_leaves);
    EXPECT_EQ(1, state_a.generated_leaves);
    EXPECT_EQ(1, state_b.generated_leaves);

    // Retiring A's logical generation must make only A fail closed. B keeps
    // using the same physical patch and its own adapter/binding.
    generation_a->store(12, std::memory_order_release);
    g_callback_order.clear();
    std::memcpy(fake_thread.data() + owner_profile.live_vm.thread_isolate_group_offset, &kGroupA,
                sizeof(kGroupA));
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_TRUE(g_callback_order.empty());
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);

    std::memcpy(fake_thread.data() + owner_profile.live_vm.thread_isolate_group_offset, &kGroupB,
                sizeof(kGroupB));
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_EQ(1U, g_callback_order.size());
    EXPECT_EQ(2, g_callback_order[0]);
    EXPECT_EQ(2, state_b.scope_enters);
    EXPECT_EQ(2, state_b.generated_enters);
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);
    EXPECT_EQ(2, state_b.scope_leaves);
    EXPECT_EQ(2, state_b.generated_leaves);

    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener_a));
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener_b));
    dartplant_release_listener(listener_a);
    dartplant_release_listener(listener_b);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter_a, &isolate_a));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter_b, &isolate_b));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter_a));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter_b));
}

TEST_CASE(ListenerOwnerAdmissionRejectsStaleGenerationWithReusedIsolateGroupAddress) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    EXPECT_TRUE(dartplant::RuntimeProfileCount() != 0);
    const auto& owner_profile = dartplant::RuntimeProfiles()[0];
    EXPECT_TRUE(owner_profile.live_vm.thr_register < 31);
    EXPECT_TRUE(owner_profile.live_vm.thread_isolate_group_offset != 0);

    auto owner_generation = std::make_shared<std::atomic_uint64_t>(7);
    constexpr uint64_t kReusedGroup = 0x12345000ULL;
    DartPlantMethod owner_method{};
    owner_method.runtime_generation = owner_generation;
    owner_method.expected_runtime_generation = 7;
    owner_method.function = std::make_shared<dartplant::DartFunctionHandle>();
    owner_method.function->source = dartplant::DartFunctionSource::kLiveVm;
    owner_method.function->runtime_profile_version = owner_profile.live_vm.profile_version;
    owner_method.function->isolate_group_identity = kReusedGroup;
    owner_method.function->owner.runtime_generation = 7;

    // Keep the physical hook synthetic so this unit test exercises only the
    // listener-level owner admission gate rather than requiring a real Dart
    // exception bridge/generated-native transition.
    DartPlantMethod physical_method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    hook.method_storage = std::make_unique<DartPlantMethod>(physical_method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);

    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OnEnter,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(&hook, &owner_method, options, 0, &listener));

    std::vector<uint8_t> fake_thread(owner_profile.live_vm.thread_isolate_group_offset +
                                     sizeof(uint64_t));
    std::memcpy(fake_thread.data() + owner_profile.live_vm.thread_isolate_group_offset,
                &kReusedGroup, sizeof(kReusedGroup));
    DartPlantArm64Context context{};
    context.x[owner_profile.live_vm.thr_register] = reinterpret_cast<uintptr_t>(fake_thread.data());

    g_enter_calls = 0;
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_EQ(1, g_enter_calls);
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);

    // Simulate owner retirement followed by native-address reuse. The raw
    // IsolateGroup* visible from THR is intentionally unchanged; only the
    // durable generation receipt proves that this listener belongs to the old
    // physical owner and must fail closed.
    owner_generation->store(8, std::memory_order_release);
    g_enter_calls = 0;
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_EQ(0, g_enter_calls);
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);

    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

TEST_CASE(ListenerOwnerAdmissionRemainsStableAcrossForeignGroupAlternation) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    EXPECT_TRUE(dartplant::RuntimeProfileCount() != 0);
    const auto& owner_profile = dartplant::RuntimeProfiles()[0];
    EXPECT_TRUE(owner_profile.live_vm.thr_register < 31);
    EXPECT_TRUE(owner_profile.live_vm.thread_isolate_group_offset != 0);

    auto owner_generation = std::make_shared<std::atomic_uint64_t>(11);
    constexpr uint64_t kGroupA = 0x11111000ULL;
    constexpr uint64_t kGroupB = 0x22222000ULL;
    DartPlantMethod owner_method{};
    owner_method.runtime_generation = owner_generation;
    owner_method.expected_runtime_generation = 11;
    owner_method.function = std::make_shared<dartplant::DartFunctionHandle>();
    owner_method.function->source = dartplant::DartFunctionSource::kLiveVm;
    owner_method.function->runtime_profile_version = owner_profile.live_vm.profile_version;
    owner_method.function->isolate_group_identity = kGroupA;
    owner_method.function->owner.runtime_generation = 11;

    DartPlantMethod physical_method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    hook.method_storage = std::make_unique<DartPlantMethod>(physical_method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);
    hook.runtime_generation = owner_generation;
    hook.expected_runtime_generation = 11;

    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OnEnter,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &owner_method, options, 0,
                                                           &listener, owner_generation, 11));

    std::vector<uint8_t> fake_thread(owner_profile.live_vm.thread_isolate_group_offset +
                                     sizeof(uint64_t));
    DartPlantArm64Context context{};
    context.x[owner_profile.live_vm.thr_register] = reinterpret_cast<uintptr_t>(fake_thread.data());

    g_enter_calls = 0;
    constexpr int kCycles = 256;
    for (int cycle = 0; cycle < kCycles; ++cycle) {
        std::memcpy(fake_thread.data() + owner_profile.live_vm.thread_isolate_group_offset,
                    &kGroupA, sizeof(kGroupA));
        EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
        EXPECT_EQ(cycle + 1, g_enter_calls);
        (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);
        EXPECT_TRUE(dartplant_listener_is_idle(listener));

        std::memcpy(fake_thread.data() + owner_profile.live_vm.thread_isolate_group_offset,
                    &kGroupB, sizeof(kGroupB));
        EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
        EXPECT_EQ(cycle + 1, g_enter_calls);
        (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);
        EXPECT_TRUE(dartplant_listener_is_idle(listener));

        // A foreign-owner passthrough must not mutate the physical hook's
        // owner generation or make the A listener stale. Returning to A on the
        // very next invocation must resume callbacks without any rebind.
        EXPECT_TRUE(hook.runtime_generation == owner_generation);
        EXPECT_EQ(11U, hook.expected_runtime_generation);
        EXPECT_EQ(11U, owner_generation->load(std::memory_order_acquire));
    }

    EXPECT_EQ(kCycles, g_enter_calls);
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

TEST_CASE(ForeignOwnerBypassDoesNotEnterPhysicalHookVmAdapter) {
#if !defined(__aarch64__)
    return;
#endif
    FakeVmState state{};
    const DartPlantVmAdapterCallbacks callbacks = {
        .struct_size = sizeof(DartPlantVmAdapterCallbacks),
        .adapter_version = 1,
        .enter_isolate = FakeEnter,
        .leave_isolate = FakeLeave,
        .enter_scope = FakeEnterScope,
        .leave_scope = FakeLeaveScope,
        .retain_object = FakeRetain,
        .release_object = FakeRelease,
        .object_kind = FakeKind,
        .object_to_raw = FakeRaw,
        .object_is_alive = FakeAlive,
        .pin_generated_roots = FakePinGeneratedRoots,
        .generated_root_get = FakeGeneratedRootGet,
        .generated_root_set = FakeGeneratedRootSet,
        .unpin_generated_roots = FakeUnpinGeneratedRoots,
        .enter_generated_to_native = FakeEnterGeneratedToNative,
        .leave_native_to_generated = FakeLeaveNativeToGenerated,
        .read_active_exception = nullptr,
        .read_active_stacktrace = nullptr,
        .read_type_arguments_element = nullptr,
        .prove_capability = nullptr,
        .begin_live_heap_observation = nullptr,
        .end_live_heap_observation = nullptr,
        .prove_receiver_type = nullptr,
        .prove_receiver_subtype = nullptr,
    };
    DartPlantVmAdapter* adapter = nullptr;
    const DartPlantIsolateIdentity isolate = {41, 42, 43};
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &state, &adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    EXPECT_TRUE(dartplant::RuntimeProfileCount() != 0);
    const auto& owner_profile = dartplant::RuntimeProfiles()[0];
    auto owner_generation = std::make_shared<std::atomic_uint64_t>(13);
    constexpr uint64_t kGroupA = 0x33333000ULL;
    constexpr uint64_t kGroupB = 0x44444000ULL;

    DartPlantMethod owner_method{};
    owner_method.runtime_generation = owner_generation;
    owner_method.expected_runtime_generation = 13;
    owner_method.function = std::make_shared<dartplant::DartFunctionHandle>();
    owner_method.function->source = dartplant::DartFunctionSource::kLiveVm;
    owner_method.function->runtime_profile_version = owner_profile.live_vm.profile_version;
    owner_method.function->isolate_group_identity = kGroupA;
    owner_method.function->owner.runtime_generation = 13;

    DartPlantMethod physical_method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    hook.method_storage = std::make_unique<DartPlantMethod>(physical_method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);
    hook.runtime_generation = owner_generation;
    hook.expected_runtime_generation = 13;
    hook.vm_adapter = adapter;

    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OnEnter,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = adapter,
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &owner_method, options, 0,
                                                           &listener, owner_generation, 13));

    std::vector<uint8_t> fake_thread(owner_profile.live_vm.thread_isolate_group_offset +
                                     sizeof(uint64_t));
    std::array<uint64_t, 16> fake_stack{};
    DartPlantArm64Context context{};
    context.x[owner_profile.live_vm.thr_register] = reinterpret_cast<uintptr_t>(fake_thread.data());
    context.x[15] = reinterpret_cast<uintptr_t>(fake_stack.data() + 8);
    context.x[29] = context.x[15] + 4 * sizeof(uint64_t);
    context.x[30] = reinterpret_cast<uintptr_t>(Replacement);

    std::memcpy(fake_thread.data() + owner_profile.live_vm.thread_isolate_group_offset, &kGroupA,
                sizeof(kGroupA));
    g_enter_calls = 0;
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_EQ(1, g_enter_calls);
    EXPECT_EQ(1, state.scope_enters);
    EXPECT_EQ(1, state.generated_enters);
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);
    EXPECT_EQ(1, state.scope_leaves);
    EXPECT_EQ(1, state.generated_leaves);

    std::memcpy(fake_thread.data() + owner_profile.live_vm.thread_isolate_group_offset, &kGroupB,
                sizeof(kGroupB));
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_EQ(1, g_enter_calls);
    EXPECT_EQ(1, state.scope_enters);
    EXPECT_EQ(1, state.scope_leaves);
    (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);
    EXPECT_EQ(1, state.scope_enters);
    EXPECT_EQ(1, state.scope_leaves);

    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
}

TEST_CASE(HookChainUsesPrioritySnapshotAndPairedLeaveOrder) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    DartPlantMethod method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->id = reinterpret_cast<uintptr_t>(Replacement);
    hook.code_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    hook.method_storage = std::make_unique<DartPlantMethod>(method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);

    int high = 1;
    int low = 2;
    DartPlantHookOptions high_options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = OrderedEnter,
        .on_leave = OrderedLeave,
        .user_data = &high,
        .vm_adapter = nullptr,
    };
    DartPlantHookOptions low_options = high_options;
    low_options.user_data = &low;
    DartPlantListener* high_listener = nullptr;
    DartPlantListener* low_listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(&hook, &method, low_options, 0, &low_listener));
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(&hook, &method, high_options, 100, &high_listener));

    g_callback_order.clear();
    DartPlantArm64Context context{};
    const auto enter = dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_EQ(reinterpret_cast<void*>(Replacement), enter.original);
    EXPECT_EQ(2U, g_callback_order.size());
    EXPECT_EQ(1, g_callback_order[0]);
    EXPECT_EQ(2, g_callback_order[1]);

    // Removal only affects future snapshots. This invocation still gets the
    // corresponding low-priority leave callback.
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(low_listener));
    EXPECT_FALSE(dartplant_listener_is_idle(low_listener));
    dartplant_arm64_dispatch_leave_from_tls(9, 0, 0);
    EXPECT_EQ(4U, g_callback_order.size());
    EXPECT_EQ(-2, g_callback_order[2]);
    EXPECT_EQ(-1, g_callback_order[3]);
    EXPECT_TRUE(dartplant_listener_is_idle(low_listener));

    dartplant_release_listener(low_listener);
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(high_listener));
    dartplant_release_listener(high_listener);
}

TEST_CASE(LateSharedCodeWithoutOptInBypassesCallbacksAndVerifiedAbi) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);

    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = reinterpret_cast<uintptr_t>(Replacement);
    target->entry = reinterpret_cast<uintptr_t>(Replacement);
    target->identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    const dartplant::DartMethodIdentity first_identity = {
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "first",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    target->AddAlias(first_identity);

    DartPlantMethod method{};
    method.function = std::make_shared<dartplant::DartFunctionHandle>();
    method.function->identity = first_identity;
    method.function->source = dartplant::DartFunctionSource::kSynthetic;
    method.function->code_target = target;

    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = target;
    hook.method_storage = std::make_unique<DartPlantMethod>(method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);
    hook.shared_code_opt_in = false;
    auto layout = std::make_shared<dartplant::abi::DartCallLayout>();
    layout->dart_sp_register = 15;
    hook.call_layout = layout;

    DartPlantHookOptions options = {
        .struct_size = sizeof(options),
        .flags = 0,
        .on_enter = LateSharedEnter,
        .on_leave = LateSharedLeave,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &method, options, 0, &listener));

    const dartplant::DartMethodIdentity late_alias = {
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "second",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    target->AddAlias(late_alias);
    EXPECT_TRUE(target->IsShared());

    g_late_shared_enter_calls = 0;
    g_late_shared_leave_calls = 0;
    DartPlantArm64Context context{};
    const auto enter = dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_EQ(reinterpret_cast<void*>(Replacement), enter.original);
    EXPECT_EQ(0, g_late_shared_enter_calls);
    EXPECT_EQ(0, g_late_shared_leave_calls);
    dartplant_arm64_dispatch_leave_from_tls(9, 0, 0);
    EXPECT_EQ(0, g_late_shared_enter_calls);
    EXPECT_EQ(0, g_late_shared_leave_calls);
    EXPECT_EQ(0ULL, hook.in_flight);
    EXPECT_TRUE(dartplant_listener_is_idle(listener));

    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

TEST_CASE(LateSharedCodeWithOptInKeepsRawCallbackButDropsVerifiedAbi) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);

    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = reinterpret_cast<uintptr_t>(Replacement);
    target->entry = reinterpret_cast<uintptr_t>(Replacement);
    target->identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    const dartplant::DartMethodIdentity first_identity = {
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "first",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    target->AddAlias(first_identity);

    DartPlantMethod method{};
    method.function = std::make_shared<dartplant::DartFunctionHandle>();
    method.function->identity = first_identity;
    method.function->source = dartplant::DartFunctionSource::kSynthetic;
    method.function->code_target = target;

    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = target;
    hook.method_storage = std::make_unique<DartPlantMethod>(method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);
    hook.shared_code_opt_in = true;
    auto layout = std::make_shared<dartplant::abi::DartCallLayout>();
    layout->dart_sp_register = 15;
    hook.call_layout = layout;

    DartPlantHookOptions options = {
        .struct_size = sizeof(options),
        .flags = DARTPLANT_HOOK_ALLOW_SHARED_CODE,
        .on_enter = LateSharedEnter,
        .on_leave = LateSharedLeave,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &method, options, 0, &listener));

    const dartplant::DartMethodIdentity late_alias = {
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "second",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    target->AddAlias(late_alias);

    g_late_shared_enter_calls = 0;
    g_late_shared_leave_calls = 0;
    g_late_shared_identity_ambiguous = 0;
    g_late_shared_verified_abi = 1;
    g_late_shared_raw_status = DARTPLANT_NOT_INITIALIZED;
    g_late_shared_typed_status = DARTPLANT_NOT_INITIALIZED;
    DartPlantArm64Context context{};
    context.x[1] = 0x44;
    const auto enter = dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_EQ(reinterpret_cast<void*>(Replacement), enter.original);
    EXPECT_EQ(1, g_late_shared_enter_calls);
    EXPECT_EQ(1, static_cast<int>(g_late_shared_identity_ambiguous));
    EXPECT_EQ(0, static_cast<int>(g_late_shared_verified_abi));
    EXPECT_EQ(DARTPLANT_OK, g_late_shared_raw_status);
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, g_late_shared_typed_status);
    dartplant_arm64_dispatch_leave_from_tls(9, 0, 0);
    EXPECT_EQ(1, g_late_shared_leave_calls);

    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

TEST_CASE(LiveVmProfilesRequireExactSnapshotIdentity) {
    struct ExpectedProfile {
        const char* hash;
        const char* version;
        uint32_t profile_version;
        uint32_t global_pool_offset;
        uint32_t libraries_offset;
        uint32_t object_pool_cid;
    };
    constexpr ExpectedProfile expected[] = {
        {"d20a1be77c3d3c41b2a5accaee1ce549", "3.4.4", 1, 0x758, 0x3a8, 22},
        {"80a49c7111088100a233b2ae788e1f48", "3.5.0", 2, 0x778, 0x380, 22},
        {"ace654289f5abc240509fc941453ebc5", "3.12.1", 3, 0x6e0, 0x3e0, 23},
    };
    for (const auto& item : expected) {
        DartPlantFlutterSnapshotInfo snapshot{};
        snapshot.struct_size = sizeof(snapshot);
        snapshot.snapshot_hash = item.hash;
        snapshot.profile_name = "flutter-arm64-product-compressed";
        snapshot.compressed_pointers = 1;
        DartPlantLiveVmProfile profile{};
        profile.struct_size = sizeof(profile);
        EXPECT_EQ(DARTPLANT_OK, dartplant_live_vm_select_profile(&snapshot, &profile));
        EXPECT_EQ(item.profile_version, profile.profile_version);
        EXPECT_EQ(std::string(item.version), std::string(profile.dart_version));
        EXPECT_EQ(item.global_pool_offset, profile.thread_global_object_pool_offset);
        EXPECT_EQ(item.libraries_offset, profile.object_store_libraries_offset);
        EXPECT_EQ(item.object_pool_cid, profile.cid_object_pool);
        EXPECT_EQ(0x10U, profile.object_pool_elements_offset);

        DartPlantLiveVmProfile legacy_prefix{};
        legacy_prefix.struct_size =
            offsetof(DartPlantLiveVmProfile, code_unchecked_entry_point_offset);
        legacy_prefix.code_unchecked_entry_point_offset = 0xfeedbeefU;
        EXPECT_EQ(DARTPLANT_OK, dartplant_live_vm_select_profile(&snapshot, &legacy_prefix));
        EXPECT_EQ(offsetof(DartPlantLiveVmProfile, code_unchecked_entry_point_offset),
                  legacy_prefix.struct_size);
        EXPECT_EQ(item.profile_version, legacy_prefix.profile_version);
        EXPECT_EQ(item.global_pool_offset, legacy_prefix.thread_global_object_pool_offset);
        EXPECT_EQ(0xfeedbeefU, legacy_prefix.code_unchecked_entry_point_offset);
    }

    DartPlantFlutterSnapshotInfo unknown{};
    unknown.struct_size = sizeof(unknown);
    unknown.snapshot_hash = "00000000000000000000000000000000";
    unknown.profile_name = "flutter-arm64-product-compressed";
    unknown.compressed_pointers = 1;
    DartPlantLiveVmProfile profile{};
    profile.struct_size = sizeof(profile);
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, dartplant_live_vm_select_profile(&unknown, &profile));
}

TEST_CASE(ListenerRemovalInsideEnterDefersUnhookUntilLeave) {
    InstallTestHost(FakeHook, FakeUnhook);
    g_fake_unhook_calls = 0;

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    DartPlantMethod method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.backend_installed = true;
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->id = reinterpret_cast<uintptr_t>(Replacement);
    hook.code_target->entry = reinterpret_cast<uintptr_t>(Replacement);
    hook.method_storage = std::make_unique<DartPlantMethod>(method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(Replacement);

    DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = RemoveSelfOnEnter,
        .on_leave = SelfRemovedLeave,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    g_self_remove_leave_calls = 0;
    g_self_removing_listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &method, options, 0,
                                                           &g_self_removing_listener));

    DartPlantArm64Context context{};
    const auto enter = dartplant_arm64_dispatch_enter(&context, &hook);
    EXPECT_EQ(reinterpret_cast<void*>(Replacement), enter.original);
    EXPECT_EQ(0, g_fake_unhook_calls);
    EXPECT_FALSE(dartplant_listener_is_active(g_self_removing_listener));
    EXPECT_FALSE(dartplant_listener_is_idle(g_self_removing_listener));

    dartplant_arm64_dispatch_leave_from_tls(9, 0, 0);
    EXPECT_EQ(1, g_self_remove_leave_calls);
    EXPECT_EQ(1, g_fake_unhook_calls);
    EXPECT_TRUE(dartplant_listener_is_idle(g_self_removing_listener));
    dartplant_release_listener(g_self_removing_listener);
    g_self_removing_listener = nullptr;
}

namespace {

void PlanCallback(DartPlantInvocation*, void*) {}

struct PlanFixture {
    void* library = nullptr;
    DartPlantRuntime* runtime = nullptr;
    DartPlantMethod* method = nullptr;
    DartPlantHookPlan* plan = nullptr;
    std::vector<DartPlantHook*> hooks;
    DartPlantHookOptions options{
        sizeof(DartPlantHookOptions), 0, PlanCallback, nullptr, nullptr, nullptr};

    explicit PlanFixture(std::array<uint32_t, 4> offsets, uint32_t mask = 15,
                         std::span<uint32_t> code = {}) {
        InstallTestHost(FakeHook, FakeFailUnhook);
        g_fake_fail_unhook_enabled = false;
        library = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
        EXPECT_TRUE(library != nullptr);
        void* target = dlsym(library, "DartPlantFixtureAdd");
        auto module =
            dartplant::FindModule(dartplant::EnumerateModules(), "libdartplant_fixture.so");
        EXPECT_TRUE(module.has_value());
        if (!code.empty()) {
            // Only the synthetic image sees these bytes. No code is executed or patched.
            target = code.data();
            const auto base = reinterpret_cast<uintptr_t>(target);
            module->executable_ranges.push_back({base, base + code.size_bytes()});
        }
        DartPlantRuntimeProfile profile{};
        dartplant_runtime_profile_init_arm64_aot(&profile);
        profile.app_module_name = profile.runtime_module_name = "libdartplant_fixture.so";
        EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_create(&profile, &runtime));
        SeedSyntheticLiveFunctionIndex(runtime, *module, target);
        auto& index = *dartplant::RuntimeIsolateGroup(runtime).live_snapshot_index;
        auto first = index.functions[0];
        index.functions.clear();
        const auto base = reinterpret_cast<uintptr_t>(target);
        for (uint32_t kind = 0; kind < 4; ++kind) {
            if ((mask & (1u << kind)) == 0) continue;
            auto function = first;
            function.entry_kind = static_cast<DartPlantEntryKind>(kind);
            function.runtime_entry = function.code_entry = base + offsets[kind];
            function.code_size = 32 - offsets[kind];
            function.code_payload_start = base;
            function.code_instructions_length = 32;
            index.functions.push_back(function);
        }
        index.live_function_infos[0].entry_kind_mask = static_cast<uint8_t>(mask);
        const DartPlantMethodQuery query{
            sizeof(query),          "package:fixture/main.dart", "Fixture", "add", "",
            DARTPLANT_ENTRY_DEFAULT};
        EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(runtime, &query, &method));
    }

    void Build() {
        EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_build_hook_plan(runtime, method, 15, &plan));
    }

    DartPlantHookCoverageReceipt Receipt() const {
        DartPlantHookCoverageReceipt receipt{};
        receipt.struct_size = sizeof(receipt);
        EXPECT_EQ(DARTPLANT_OK, dartplant_hook_plan_get_coverage(plan, &receipt));
        return receipt;
    }

    void ExistingTargets(uint32_t count = DARTPLANT_ENTRY_KIND_COUNT) {
        // Host tests exercise plan/listener transactions using registered
        // synthetic hooks. Actual executable AOT entry patches run on device.
        hooks.resize(plan->coverage.physical_target_count);
        for (uint32_t kind = 0; kind < 4; ++kind) {
            auto entry = plan->entries[kind];
            if ((plan->coverage.proven_entry_mask & (1u << kind)) == 0) continue;
            entry->function->source = dartplant::DartFunctionSource::kSynthetic;
            const auto index = plan->coverage.target_indices[kind];
            if (index >= count || hooks[index] != nullptr) continue;
            void* backup = nullptr;
            EXPECT_EQ(DARTPLANT_OK, dartplant::InstallHook(entry->function->code_target,
                                                           reinterpret_cast<void*>(Replacement),
                                                           &backup, &hooks[index]));
            hooks[index]->has_method = true;
            hooks[index]->method_storage = std::make_unique<DartPlantMethod>(*entry);
            hooks[index]->profile = runtime->profile.profile;
        }
    }

    ~PlanFixture() {
        g_fake_fail_unhook_enabled = false;
        dartplant_release_hook_plan(plan);
        dartplant_release_method(method);
        dartplant_runtime_destroy(runtime);
        dartplant_reset();
        dlclose(library);
    }
};

size_t PlanSnapshot(DartPlantHook* hook) {
    std::vector<std::shared_ptr<dartplant::DartPlantListenerRecord>> listeners;
    EXPECT_TRUE(dartplant::BeginInvocation(hook, &listeners));
    for (const auto& listener : listeners) --listener->in_flight;
    dartplant::InvocationExited(hook);
    return listeners.size();
}

}  // namespace

TEST_CASE(HookPlanDeduplicatesAliasedEntriesAndRetainsRequestedIdentities) {
    PlanFixture fixture({0, 0, 0, 0});
    fixture.Build();
    const auto receipt = fixture.Receipt();
    EXPECT_EQ(15U, receipt.proven_entry_mask);
    EXPECT_EQ(1U, receipt.physical_target_count);
    EXPECT_EQ(0U, receipt.installed_entry_mask);
    EXPECT_TRUE(receipt.requested_coverage_complete);
    EXPECT_TRUE(receipt.all_entries_covered);
    for (uint32_t kind = 0; kind < 4; ++kind) {
        EXPECT_EQ(0U, receipt.target_indices[kind]);
        EXPECT_EQ(kind, static_cast<uint32_t>(fixture.plan->entries[kind]->record.entry_kind));
    }
    fixture.ExistingTargets();
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(1U, handle->listeners.size());
    auto installed = receipt;
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_coverage(handle, &installed));
    EXPECT_EQ(15U, installed.installed_entry_mask);
    EXPECT_TRUE(installed.all_entries_covered);
    EXPECT_EQ(DARTPLANT_COVERAGE_UNSUPPORTED, installed.inline_coverage);
    EXPECT_EQ(1U, PlanSnapshot(fixture.hooks[0]));
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_coverage(handle, &installed));
    EXPECT_EQ(0U, installed.installed_entry_mask);
    EXPECT_FALSE(installed.all_entries_covered);
    dartplant_release_hook_handle(handle);
}

TEST_CASE(HookPlanRelationRechecksOwnerAndAliasEvidenceWithoutInstallation) {
    PlanFixture fixture({0, 8, 0, 8});
    fixture.Build();
    DartPlantCallRelationDiagnostics d{};
    const auto check = [&] {
        return dartplant_runtime_diagnose_call_relation(fixture.runtime, fixture.plan, nullptr, &d);
    };
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT, check());
    d.struct_size = sizeof(d);
    EXPECT_EQ(DARTPLANT_OK, check());
    EXPECT_EQ(DARTPLANT_RESOLVE_COMPLETE, d.stage);
    EXPECT_EQ(DARTPLANT_REJECT_NONE, d.reject_reason);
    EXPECT_EQ(DARTPLANT_RELATION_CURRENT_OWNER | DARTPLANT_RELATION_LIVE_ENTRY, d.evidence_mask);
    EXPECT_FALSE(d.has_site);
    const auto& owner = fixture.method->function->owner;
    EXPECT_EQ(owner.runtime_generation, d.runtime_generation);
    EXPECT_EQ(owner.engine_incarnation_epoch, d.engine_incarnation_epoch);
    EXPECT_EQ(owner.isolate_group_incarnation_epoch, d.isolate_group_incarnation_epoch);
    EXPECT_EQ(owner.image_id, d.image_id);
    EXPECT_EQ(owner.image_incarnation_epoch, d.image_incarnation_epoch);
    EXPECT_EQ(15U, d.requested_entry_mask);
    EXPECT_EQ(15U, d.proven_entry_mask);
    EXPECT_EQ(2U, d.physical_target_count);

    fixture.plan->entries[1]->function->code_target->AddAlias(
        {"other.dart", "Other", "other", "", DARTPLANT_ENTRY_DEFAULT});
    EXPECT_EQ(DARTPLANT_SHARED_CODE_ENTRY, check());
    EXPECT_EQ(DARTPLANT_RESOLVE_CODE_TARGET, d.stage);
    EXPECT_EQ(DARTPLANT_REJECT_CODE_TARGET_AMBIGUOUS, d.reject_reason);
    EXPECT_EQ(10U, d.ambiguous_entry_mask);
    EXPECT_EQ(5U, d.proven_entry_mask);
    EXPECT_EQ(1U, d.physical_target_count);

    dartplant::RuntimeIsolateGroup(fixture.runtime)
        .image_set.BindOwnerEpochs(owner.engine_incarnation_epoch,
                                   owner.isolate_group_incarnation_epoch + 1);
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, check());
    EXPECT_EQ(DARTPLANT_REJECT_STALE_GENERATION, d.reject_reason);
    EXPECT_EQ(0U, d.evidence_mask);
    EXPECT_EQ(0U, d.proven_entry_mask);
    EXPECT_EQ(0U, d.ambiguous_entry_mask);
    EXPECT_EQ(0U, fixture.Receipt().installed_entry_mask);
}

TEST_CASE(ObservedCallerRequiresUniqueRetainedBodyAndCurrentOwner) {
    std::array<uint32_t, 9> code{};
    PlanFixture fixture({0, 0, 0, 0}, 15, code);
    fixture.Build();
    fixture.ExistingTargets();
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    DartPlantCallerIdentity identity{};
    identity.struct_size = sizeof(identity);
    const auto query = [&] {
        return dartplant_runtime_resolve_observed_caller(fixture.runtime, handle, 0, 0, &identity);
    };
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT, query());
    DartPlantArm64Context context{};
    // LR is outside both the Code and the image, but LR - 4 is the last instruction.
    context.x[30] = reinterpret_cast<uintptr_t>(code.data() + code.size());
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, fixture.hooks[0]).original != nullptr);
    dartplant_arm64_dispatch_leave_from_tls(9, 0, 0);
    EXPECT_EQ(DARTPLANT_METHOD_NOT_FOUND, query());
    auto& functions =
        dartplant::RuntimeIsolateGroup(fixture.runtime).live_snapshot_index->functions;
    auto caller = functions.front();
    caller.code_payload_start = caller.runtime_entry = caller.code_entry =
        reinterpret_cast<uintptr_t>(code.data() + 8);
    caller.code_instructions_length = caller.code_size = 4;
    caller.function_name = "caller";
    caller.owner_function_index = 1;
    functions.push_back(caller);
    EXPECT_EQ(DARTPLANT_OK, query());
    EXPECT_EQ(1U, identity.observed.hits);
    EXPECT_EQ(0U, identity.call_offset);
    EXPECT_EQ(caller.function_name, std::string(identity.function_name));
    EXPECT_EQ(caller.runtime_image_incarnation_epoch, identity.image_incarnation_epoch);
    caller.entry_kind = DARTPLANT_ENTRY_UNCHECKED;
    functions.push_back(caller);
    EXPECT_EQ(DARTPLANT_OK, query());
    functions.back().library_uri = "other.dart";
    EXPECT_EQ(DARTPLANT_AMBIGUOUS_METHOD, query());
    EXPECT_EQ(0U, identity.observed.hits);
    functions.pop_back();
    functions.back().entry_alias_count = 2;
    EXPECT_EQ(DARTPLANT_SHARED_CODE_ENTRY, query());
    functions.back().entry_alias_count = 1;
    ++functions.back().runtime_image_incarnation_epoch;
    EXPECT_EQ(DARTPLANT_METHOD_NOT_FOUND, query());
    --functions.back().runtime_image_incarnation_epoch;
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    EXPECT_EQ(DARTPLANT_OK, query());
    ++*fixture.runtime->generation;
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, query());
    dartplant_release_hook_handle(handle);
}

TEST_CASE(SingleMethodHandleReportsCallerAndReturnSitesThroughUnhook) {
    PlanFixture fixture({0, 8, 0, 8});
    fixture.Build();
    fixture.ExistingTargets();
    fixture.hooks[1]->payload_return_sites = {0x2100, 0x2104};
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_hook_method_handle(
                  fixture.runtime, fixture.plan->entries[DARTPLANT_ENTRY_UNCHECKED].get(),
                  &fixture.options, &handle));
    DartPlantHookCoverageReceipt coverage{};
    coverage.struct_size = sizeof(coverage);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_coverage(handle, &coverage));
    EXPECT_EQ(1U, coverage.physical_target_count);
    EXPECT_EQ(0U, coverage.target_indices[DARTPLANT_ENTRY_UNCHECKED]);
    DartPlantArm64Context context{};
    context.x[30] = 0x1400;
    dartplant::DartCodePayload::ReturnSite site{fixture.hooks[1]->code_target->payload.get(),
                                                0x2104, nullptr};
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, fixture.hooks[1]).original != nullptr);
    EXPECT_TRUE(
        dartplant_arm64_dispatch_return_from_site(&site, 13, 0, 0, context.x[30], 0, 0).context !=
        nullptr);
    for (bool removed : {false, true}) {
        if (removed) EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
        DartPlantTargetReceipt detail{};
        detail.struct_size = sizeof(detail);
        EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_target_receipt(handle, 0, &detail));
        EXPECT_EQ(1U, detail.entries);
        EXPECT_EQ(1U, detail.leaves);
        EXPECT_EQ(2U, detail.return_sites);
        EXPECT_EQ(1U, detail.physical_returns);
        EXPECT_FALSE(detail.all_known_returns_observed);
        EXPECT_EQ(1U, detail.observed_callers);
        DartPlantSiteHits hits{};
        EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_return_site(handle, 0, 1, &hits));
        EXPECT_EQ(site.pc, hits.pc);
        EXPECT_EQ(1U, hits.hits);
        EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_observed_caller(handle, 0, 0, &hits));
        EXPECT_EQ(0x1400U, hits.pc);
        EXPECT_EQ(1U, hits.hits);
        EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT,
                  dartplant_hook_handle_get_target_receipt(handle, 1, &detail));
    }
    dartplant_release_hook_handle(handle);
}

TEST_CASE(SynchronousOriginalReturnOnlyCountsListenersAlreadyEntered) {
    PlanFixture fixture({0, 0, 0, 0});
    fixture.Build();
    fixture.ExistingTargets();
    fixture.hooks[0]->payload_return_sites = {0x2100};
    struct Probe {
        dartplant::DartCodePayload::ReturnSite site;
        bool resumed = false;
    } probe{{fixture.hooks[0]->code_target->payload.get(), 0x2100, nullptr}};
    auto original = fixture.options;
    original.user_data = &probe;
    original.on_enter = [](DartPlantInvocation* invocation, void* data) {
        // Model the ARM64 call_original handoff while on_enter is still on the stack.
        auto& state = *static_cast<Probe*>(data);
        if (!dartplant_arm64_prepare_invoke_original_frame(0x5000)) return;
        auto result = dartplant_arm64_dispatch_return_from_site(&state.site, 13, 0, 0, 0x1400,
                                                                0x1000, 0x1200);
        state.resumed = result.resume_native_sp == 0x5000 &&
                        dartplant_invocation_skip_original(invocation) == DARTPLANT_OK;
    };
    DartPlantHookHandle* handles[3]{};
    for (size_t i = 0; i < 3; ++i)
        EXPECT_EQ(DARTPLANT_OK,
                  dartplant_runtime_install_hook_plan(
                      fixture.runtime, fixture.plan, i == 1 ? &original : &fixture.options,
                      DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handles[i]));
    DartPlantArm64Context context{};
    context.x[15] = 0x1000;
    context.x[29] = 0x1200;
    context.x[30] = 0x1400;
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, fixture.hooks[0]).original == nullptr);
    EXPECT_TRUE(probe.resumed);
    for (auto* handle : handles) {
        const unsigned expected = handle == handles[2] ? 0 : 1;
        DartPlantTargetReceipt detail{};
        detail.struct_size = sizeof(detail);
        EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_target_receipt(handle, 0, &detail));
        EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
        dartplant_release_hook_handle(handle);
        EXPECT_EQ(expected, detail.entries);
        EXPECT_EQ(expected, detail.leaves);
        EXPECT_EQ(expected, detail.physical_returns);
        EXPECT_EQ(expected, detail.all_known_returns_observed);
    }
}

void CheckIndirectSiteTargets(DartPlantCallSiteKind site_kind) {
    std::array<uint32_t, 9> code{};
    code[8] = 0xd63f0000;
    PlanFixture fixture({0, 8, 0, 8}, 15, code);
    fixture.Build();
    const auto& image = *dartplant::RuntimeIsolateGroup(fixture.runtime).image_set.Root();
    const auto fingerprint = dartplant::FingerprintCode(code.data() + 8, 4);
    DartPlantCallSite site{sizeof(site),
                           site_kind,
                           image.snapshot.module_build_id.c_str(),
                           image.snapshot.snapshot_hash.c_str(),
                           "caller",
                           0x1020,
                           4,
                           fingerprint.c_str(),
                           0,
                           0};
    DartPlantHookPlan* selected = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_build_site_hook_plan(fixture.runtime, fixture.plan,
                                                                   &site, &selected));
    EXPECT_TRUE(selected != nullptr);
    fixture.ExistingTargets();
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_install_hook_plan(fixture.runtime, selected, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    dartplant_release_hook_plan(selected);
    EXPECT_TRUE(handle != nullptr);
    DartPlantArm64Context context{};
    for (auto* hook : fixture.hooks) {
        for (auto offset : {8, 9}) {
            context.x[30] = reinterpret_cast<uintptr_t>(code.data() + offset);
            auto result = dartplant_arm64_dispatch_enter(&context, hook);
            EXPECT_TRUE(result.original != nullptr);
            // Even the filtered caller owns a physical frame until its return.
            EXPECT_EQ(offset == 8, dartplant_hook_handle_is_idle(handle) != 0);
            dartplant_arm64_dispatch_leave_from_tls(9, 0, 0);
            EXPECT_EQ(0U, hook->in_flight);
        }
    }
    DartPlantSemanticCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_semantic_coverage(handle, &receipt));
    EXPECT_EQ(2U, receipt.site_hits);
    EXPECT_EQ(1U, receipt.target_hits[0]);
    EXPECT_EQ(1U, receipt.target_hits[1]);
    DartPlantEntryCoverage state{};
    DartPlantCallSiteKind kind{};
    EXPECT_TRUE(receipt.site_installed);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_site_coverage(handle, &kind, &state));
    EXPECT_EQ(site_kind, kind);
    EXPECT_EQ(DARTPLANT_COVERAGE_HOOKED, state);
    if (site_kind == DARTPLANT_SITE_DYNAMIC) {
        // A detached listener loses installation, but the target is still unique.
        EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(handle->listeners[1]));
        EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_semantic_coverage(handle, &receipt));
        EXPECT_EQ(5U, receipt.installed_entry_mask);
        EXPECT_FALSE(receipt.site_installed);
        EXPECT_EQ(DARTPLANT_COVERAGE_PROVEN, receipt.site_evidence);
        EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_site_coverage(handle, &kind, &state));
        EXPECT_EQ(DARTPLANT_COVERAGE_PROVEN, state);
    }
    fixture.plan->entries[DARTPLANT_ENTRY_UNCHECKED]->function->code_target->AddAlias(
        {"other.dart", "Other", "other", "", DARTPLANT_ENTRY_DEFAULT});
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_semantic_coverage(handle, &receipt));
    EXPECT_EQ(5U, receipt.installed_entry_mask);
    EXPECT_EQ(2U, receipt.site_hits);
    EXPECT_FALSE(receipt.site_installed);
    EXPECT_EQ(DARTPLANT_COVERAGE_AMBIGUOUS, receipt.site_evidence);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_site_coverage(handle, &kind, &state));
    EXPECT_EQ(DARTPLANT_COVERAGE_AMBIGUOUS, state);
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_semantic_coverage(handle, &receipt));
    EXPECT_EQ(0U, receipt.installed_entry_mask);
    EXPECT_EQ(2U, receipt.site_hits);
    EXPECT_FALSE(receipt.site_installed);
    EXPECT_EQ(DARTPLANT_COVERAGE_AMBIGUOUS, receipt.site_evidence);
    dartplant_release_hook_handle(handle);
}

TEST_CASE(HookPlanIndirectSiteTracksDistinctTargetsOnlyForMatchingCaller) {
    CheckIndirectSiteTargets(DARTPLANT_SITE_DISPATCH);
}

TEST_CASE(HookPlanDynamicSiteDoesNotReportPartialInstallationAsHooked) {
    CheckIndirectSiteTargets(DARTPLANT_SITE_DYNAMIC);
}

namespace {

using DiscoveredSitePlan =
    std::unique_ptr<DartPlantHookPlan, decltype(&dartplant_release_hook_plan)>;

struct DirectCallerDiscoveryFixture {
    static constexpr uint32_t kNop = 0xd503201f;
    static constexpr uint32_t kRet = 0xd65f03c0;
    std::array<uint32_t, 64> code = [] {
        std::array<uint32_t, 64> words{};
        words.fill(kNop);
        words[7] = kRet;
        return words;
    }();
    PlanFixture fixture;
    DartPlantCallRelationSet* set = nullptr;

    explicit DirectCallerDiscoveryFixture(bool all_alias = false, uint32_t mask = 15)
        : fixture(
              all_alias ? std::array<uint32_t, 4>{0, 0, 0, 0} : std::array<uint32_t, 4>{0, 8, 0, 8},
              mask, code) {
        for (auto& function : Functions()) {
            function.code_owner_matches_function = true;
            // Production's stable directory does not retain movable heap
            // identities. Discovery must work from the immutable owner data.
            function.function_object = function.code_object = 0;
        }
        RefreshFingerprints();
        fixture.Build();
    }

    ~DirectCallerDiscoveryFixture() { dartplant_release_call_relation_set(set); }

    std::vector<dartplant::SnapshotFunction>& Functions() {
        return dartplant::RuntimeIsolateGroup(fixture.runtime).live_snapshot_index->functions;
    }

    static uint32_t Bl(size_t instruction, size_t target) {
        const auto delta = static_cast<int32_t>(target) - static_cast<int32_t>(instruction);
        return 0x94000000 | (static_cast<uint32_t>(delta) & 0x03ffffff);
    }

    size_t AddCaller(size_t start, size_t words, const char* name = "caller",
                     const char* library = "package:fixture/main.dart") {
        EXPECT_TRUE(start >= 8 && words >= 2 && start + words <= code.size());
        code[start + words - 1] = kRet;
        auto caller = Functions().front();
        caller.library_uri = library;
        caller.function_name = name;
        caller.owner_function_index = static_cast<uint32_t>(Functions().size() + 1);
        caller.entry_kind = DARTPLANT_ENTRY_DEFAULT;
        caller.entry_va = caller.code_payload_va = 0x1000 + start * 4;
        caller.runtime_entry = caller.code_entry = caller.code_payload_start =
            reinterpret_cast<uintptr_t>(code.data() + start);
        caller.code_size = caller.code_instructions_length = static_cast<uint32_t>(words * 4);
        caller.entry_alias_count = 1;
        caller.code_owner_matches_function = true;
        caller.fingerprint = dartplant::FingerprintCode(code.data() + start, words * 4);
        Functions().push_back(std::move(caller));
        return Functions().size() - 1;
    }

    void RefreshFingerprints() {
        for (auto& function : Functions()) {
            function.fingerprint = dartplant::FingerprintCode(
                reinterpret_cast<const void*>(function.runtime_entry), function.code_size);
        }
    }

    void Discover(const DartPlantCallDiscoveryOptions* options = nullptr) {
        EXPECT_EQ(nullptr, set);
        EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_discover_direct_callers(
                                    fixture.runtime, fixture.plan, options, &set));
        EXPECT_TRUE(set != nullptr);
    }

    DartPlantCallRelationSetReceipt Receipt() const {
        DartPlantCallRelationSetReceipt receipt{};
        receipt.struct_size = sizeof(receipt);
        EXPECT_EQ(DARTPLANT_OK, dartplant_call_relation_set_get_receipt(set, &receipt));
        return receipt;
    }

    DartPlantDiscoveredCallRelation Relation(size_t index) const {
        DartPlantDiscoveredCallRelation relation{};
        relation.struct_size = sizeof(relation);
        EXPECT_EQ(DARTPLANT_OK, dartplant_call_relation_set_get_relation(set, index, &relation));
        return relation;
    }

    DiscoveredSitePlan Build(size_t index = 0) const {
        DartPlantHookPlan* plan = nullptr;
        EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_build_discovered_site_hook_plan(
                                    fixture.runtime, set, index, &plan));
        EXPECT_TRUE(plan != nullptr);
        return {plan, dartplant_release_hook_plan};
    }
};

}  // namespace

TEST_CASE(DirectCallerDiscoveryMatchesDistinctEntriesAndPreservesCallerIdentity) {
    DirectCallerDiscoveryFixture test;
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 0);
    test.code[9] = DirectCallerDiscoveryFixture::Bl(9, 2);
    test.code[10] = DirectCallerDiscoveryFixture::Bl(10, 1);  // No proven entry here.
    test.code[11] = 0xd63f0000;  // BLR x0 is not a statically proven direct call.
    test.AddCaller(8, 5);
    test.Discover();
    const auto receipt = test.Receipt();
    EXPECT_EQ(2U, receipt.relation_count);
    EXPECT_EQ(2U, receipt.scanned_callers);
    EXPECT_EQ(3U, receipt.direct_calls);
    EXPECT_TRUE(receipt.retained_scope_complete);
    EXPECT_EQ(0U, receipt.shared_callers);
    const auto& owner = test.fixture.method->function->owner;
    EXPECT_EQ(owner.runtime_generation, receipt.runtime_generation);
    EXPECT_EQ(owner.engine_incarnation_epoch, receipt.engine_incarnation_epoch);
    EXPECT_EQ(owner.isolate_group_incarnation_epoch, receipt.isolate_group_incarnation_epoch);
    EXPECT_EQ(owner.image_id, receipt.image_id);
    EXPECT_EQ(owner.image_incarnation_epoch, receipt.image_incarnation_epoch);
    for (size_t i = 0; i < 2; ++i) {
        const auto relation = test.Relation(i);
        EXPECT_EQ(std::string("caller"), std::string(relation.caller.function_name));
        EXPECT_EQ(std::string("package:fixture/main.dart"),
                  std::string(relation.caller.library_uri));
        EXPECT_EQ(reinterpret_cast<uintptr_t>(test.code.data() + 8), relation.caller_payload_start);
        EXPECT_EQ(20U, relation.caller_size);
        EXPECT_EQ(i * 4, relation.caller.call_offset);
        EXPECT_EQ(reinterpret_cast<uintptr_t>(test.code.data() + 8 + i), relation.call_pc);
        EXPECT_EQ(relation.call_pc + 4, relation.caller.observed.pc);
        EXPECT_EQ(0U, relation.caller.observed.hits);
        EXPECT_EQ(i == 0 ? 5U : 10U, relation.matched_entry_mask);
        EXPECT_EQ(reinterpret_cast<uintptr_t>(test.code.data() + i * 2), relation.target_entry);
        EXPECT_TRUE(relation.evidence_mask & DARTPLANT_RELATION_CALLER_LIVE_IDENTITY);
        EXPECT_TRUE(relation.evidence_mask & DARTPLANT_RELATION_CALLER_UNIQUE_CODE);
        EXPECT_TRUE(relation.evidence_mask & DARTPLANT_RELATION_DIRECT_TARGET);
        EXPECT_FALSE(relation.evidence_mask & DARTPLANT_RELATION_INLINE_ATTRIBUTION);
        auto selected = test.Build(i);
        DartPlantHookCoverageReceipt coverage{};
        coverage.struct_size = sizeof(coverage);
        EXPECT_EQ(DARTPLANT_OK, dartplant_hook_plan_get_coverage(selected.get(), &coverage));
        EXPECT_EQ(relation.matched_entry_mask, coverage.requested_entry_mask);
        EXPECT_EQ(relation.matched_entry_mask, coverage.proven_entry_mask);
        EXPECT_EQ(1U, coverage.physical_target_count);
        EXPECT_FALSE(coverage.all_entries_covered);
    }
    EXPECT_EQ(0U, test.fixture.Receipt().installed_entry_mask);
    EXPECT_FALSE(test.fixture.plan->site);
}

TEST_CASE(DirectCallerDiscoveryDeduplicatesSiblingCallerAndTargetAliases) {
    DirectCallerDiscoveryFixture test(true);
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 0);
    const auto caller = test.AddCaller(8, 2);
    auto sibling = test.Functions()[caller];
    sibling.entry_kind = DARTPLANT_ENTRY_UNCHECKED;
    test.Functions().push_back(std::move(sibling));
    test.Discover();
    EXPECT_EQ(2U, test.Receipt().candidate_callers);
    EXPECT_EQ(2U, test.Receipt().scanned_callers);
    EXPECT_EQ(1U, test.Receipt().relation_count);
    EXPECT_EQ(15U, test.Relation(0).matched_entry_mask);
    auto selected = test.Build();
    DartPlantHookCoverageReceipt coverage{};
    coverage.struct_size = sizeof(coverage);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_plan_get_coverage(selected.get(), &coverage));
    EXPECT_EQ(15U, coverage.proven_entry_mask);
    EXPECT_EQ(1U, coverage.physical_target_count);
    EXPECT_FALSE(coverage.all_entries_covered);
}

TEST_CASE(DirectCallerDiscoveryIgnoresUnreachableBlWordsAfterRetAndAcrossBranch) {
    DirectCallerDiscoveryFixture test;
    test.AddCaller(8, 4, "afterRet");
    test.code[8] = DirectCallerDiscoveryFixture::kRet;
    test.code[9] = DirectCallerDiscoveryFixture::Bl(9, 0);
    test.AddCaller(16, 4, "branchOverData");
    test.code[16] = 0x14000002;  // B skips the following word.
    test.code[17] = DirectCallerDiscoveryFixture::Bl(17, 0);
    test.code[18] = DirectCallerDiscoveryFixture::kRet;
    test.code[1] = DirectCallerDiscoveryFixture::Bl(1, 2);  // Reachable forward recursive call.
    test.RefreshFingerprints();
    test.Discover();
    EXPECT_EQ(1U, test.Receipt().relation_count);
    EXPECT_EQ(1U, test.Receipt().direct_calls);
    const auto relation = test.Relation(0);
    EXPECT_EQ(std::string("add"), std::string(relation.caller.function_name));
    EXPECT_EQ(reinterpret_cast<uintptr_t>(test.code.data() + 1), relation.call_pc);
    EXPECT_EQ(10U, relation.matched_entry_mask);
}

TEST_CASE(DirectCallerDiscoveryDoesNotPublishRelationsFromUnknownControlFlow) {
    DirectCallerDiscoveryFixture test;
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 0);
    test.code[9] = 0xd61f0000;  // BR x0 has no proven successor inside this Code.
    test.AddCaller(8, 3);
    test.Discover();
    EXPECT_EQ(0U, test.Receipt().relation_count);
    EXPECT_TRUE(test.Receipt().unsupported_callers > 0);
    EXPECT_FALSE(test.Receipt().retained_scope_complete);
}

TEST_CASE(DirectCallerDiscoverySkipsSharedAndOverlappingCallerCode) {
    DirectCallerDiscoveryFixture test;
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 0);
    test.AddCaller(8, 4, "overlapA");
    test.code[10] = DirectCallerDiscoveryFixture::Bl(10, 0);
    test.AddCaller(10, 2, "overlapB");
    test.code[16] = DirectCallerDiscoveryFixture::Bl(16, 0);
    const auto shared = test.AddCaller(16, 2, "shared");
    test.Functions()[shared].entry_alias_count = 2;
    test.code[24] = DirectCallerDiscoveryFixture::Bl(24, 0);
    test.AddCaller(24, 2, "unique");
    test.RefreshFingerprints();
    test.Discover();
    EXPECT_EQ(1U, test.Receipt().relation_count);
    EXPECT_TRUE(test.Receipt().shared_callers >= 3);
    EXPECT_FALSE(test.Receipt().retained_scope_complete);
    EXPECT_EQ(std::string("unique"), std::string(test.Relation(0).caller.function_name));
}

TEST_CASE(DirectCallerDiscoveryKeepsSameNameDifferentLibraryCallersSeparate) {
    DirectCallerDiscoveryFixture test;
    for (const size_t start : {8U, 16U}) {
        test.code[start] = DirectCallerDiscoveryFixture::Bl(start, 0);
        test.AddCaller(start, 2, "sameName",
                       start == 8 ? "package:fixture/main.dart" : "package:other/main.dart");
    }
    test.Discover();
    EXPECT_EQ(2U, test.Receipt().relation_count);
    EXPECT_EQ(std::string("sameName"), std::string(test.Relation(0).caller.function_name));
    EXPECT_EQ(std::string("sameName"), std::string(test.Relation(1).caller.function_name));
    EXPECT_TRUE(std::string(test.Relation(0).caller.library_uri) !=
                std::string(test.Relation(1).caller.library_uri));
}

TEST_CASE(DirectCallerDiscoveryRejectsContradictoryBodiesForOneRetainedOwnerSlot) {
    DirectCallerDiscoveryFixture test;
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 0);
    const auto first = test.AddCaller(8, 2, "sameSlot");
    test.code[16] = DirectCallerDiscoveryFixture::Bl(16, 2);
    const auto second = test.AddCaller(16, 2, "sameSlot");
    test.Functions()[second].owner_class_id = test.Functions()[first].owner_class_id;
    test.Functions()[second].owner_function_index = test.Functions()[first].owner_function_index;
    test.Discover();
    EXPECT_EQ(0U, test.Receipt().relation_count);
    EXPECT_EQ(2U, test.Receipt().shared_callers);
    EXPECT_FALSE(test.Receipt().retained_scope_complete);
}

TEST_CASE(DirectCallerDiscoveryBudgetsNeverPublishPartialResults) {
    DirectCallerDiscoveryFixture test;
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 0);
    test.code[9] = DirectCallerDiscoveryFixture::Bl(9, 2);
    test.AddCaller(8, 3);
    for (const unsigned budget : {0U, 1U, 2U}) {
        DartPlantCallDiscoveryOptions options{};
        options.struct_size = sizeof(options);
        if (budget == 0) options.max_callers = 1;
        if (budget == 1) options.max_code_bytes = 32;
        if (budget == 2) options.max_relations = 1;
        auto* result = reinterpret_cast<DartPlantCallRelationSet*>(uintptr_t{1});
        EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
                  dartplant_runtime_discover_direct_callers(test.fixture.runtime, test.fixture.plan,
                                                            &options, &result));
        EXPECT_EQ(nullptr, result);
        EXPECT_EQ(0U, test.fixture.Receipt().installed_entry_mask);
    }
    test.Discover();
    EXPECT_EQ(2U, test.Receipt().relation_count);
}

TEST_CASE(DirectCallerDiscoveryRejectsStaleOwnerWhileKeepingHistoricalReceipt) {
    DirectCallerDiscoveryFixture test;
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 0);
    test.AddCaller(8, 2);
    test.Discover();
    const auto historical = test.Receipt();
    const auto& owner = test.fixture.method->function->owner;
    dartplant::RuntimeIsolateGroup(test.fixture.runtime)
        .image_set.BindOwnerEpochs(owner.engine_incarnation_epoch,
                                   owner.isolate_group_incarnation_epoch + 1);
    DartPlantHookPlan* plan = reinterpret_cast<DartPlantHookPlan*>(uintptr_t{1});
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, dartplant_runtime_build_discovered_site_hook_plan(
                                               test.fixture.runtime, test.set, 0, &plan));
    EXPECT_EQ(nullptr, plan);
    auto* result = reinterpret_cast<DartPlantCallRelationSet*>(uintptr_t{1});
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant_runtime_discover_direct_callers(test.fixture.runtime, test.fixture.plan,
                                                        nullptr, &result));
    EXPECT_EQ(nullptr, result);
    EXPECT_EQ(historical.isolate_group_incarnation_epoch,
              test.Receipt().isolate_group_incarnation_epoch);
    EXPECT_EQ(1U, test.Receipt().relation_count);
}

TEST_CASE(DirectCallerDiscoveryRechecksChangedInstructionAtDerivationAndInstallation) {
    DirectCallerDiscoveryFixture test;
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 0);
    test.AddCaller(8, 2);
    test.Discover();
    const auto word = test.code[8];
    test.code[8] = DirectCallerDiscoveryFixture::kNop;
    DartPlantHookPlan* rejected = reinterpret_cast<DartPlantHookPlan*>(uintptr_t{1});
    EXPECT_TRUE(dartplant_runtime_build_discovered_site_hook_plan(test.fixture.runtime, test.set, 0,
                                                                  &rejected) != DARTPLANT_OK);
    EXPECT_EQ(nullptr, rejected);
    test.code[8] = word;
    auto selected = test.Build();
    test.fixture.ExistingTargets();
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 2);
    DartPlantHookHandle* handle = reinterpret_cast<DartPlantHookHandle*>(uintptr_t{1});
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant_runtime_install_hook_plan(test.fixture.runtime, selected.get(),
                                                  &test.fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
    EXPECT_EQ(0U, PlanSnapshot(test.fixture.hooks[0]));
    EXPECT_EQ(0U, PlanSnapshot(test.fixture.hooks[1]));
}

TEST_CASE(DirectCallerDiscoveryRechecksCallerIdentityAndNewOverlapBeforeInstall) {
    DirectCallerDiscoveryFixture test;
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 0);
    const auto caller = test.AddCaller(8, 2);
    test.Discover();
    auto selected = test.Build();
    test.fixture.ExistingTargets();
    test.Functions()[caller].library_uri = "package:replacement/main.dart";
    DartPlantHookPlan* rejected = nullptr;
    EXPECT_TRUE(dartplant_runtime_build_discovered_site_hook_plan(test.fixture.runtime, test.set, 0,
                                                                  &rejected) != DARTPLANT_OK);
    EXPECT_EQ(nullptr, rejected);
    test.Functions()[caller].library_uri = "package:fixture/main.dart";
    auto conflict = test.Functions()[caller];
    conflict.function_name = "overlappingReplacement";
    conflict.owner_function_index += 100;
    test.Functions().push_back(std::move(conflict));
    EXPECT_TRUE(dartplant_runtime_build_discovered_site_hook_plan(test.fixture.runtime, test.set, 0,
                                                                  &rejected) != DARTPLANT_OK);
    EXPECT_EQ(nullptr, rejected);
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant_runtime_install_hook_plan(test.fixture.runtime, selected.get(),
                                                  &test.fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
    EXPECT_EQ(0U, PlanSnapshot(test.fixture.hooks[0]));
}

TEST_CASE(DirectCallerDiscoveryIgnoresForeignAndStaleCallerRecords) {
    DirectCallerDiscoveryFixture test;
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 0);
    const auto caller = test.AddCaller(8, 2);
    auto stale = test.Functions()[caller];
    ++stale.runtime_image_incarnation_epoch;
    stale.function_name = "staleOwner";
    test.Functions().push_back(stale);
    ++stale.isolate_group_incarnation_epoch;
    stale.function_name = "foreignGroup";
    test.Functions().push_back(stale);
    test.Discover();
    EXPECT_EQ(1U, test.Receipt().relation_count);
    EXPECT_EQ(0U, test.Receipt().shared_callers);
    EXPECT_EQ(std::string("caller"), std::string(test.Relation(0).caller.function_name));
}

TEST_CASE(DirectCallerDiscoveryInstallRechecksCallerNameAndCodeBoundaryWithoutByteChanges) {
    for (const bool change_boundary : {false, true}) {
        DirectCallerDiscoveryFixture test;
        test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 0);
        const auto caller = test.AddCaller(8, 2);
        test.Discover();
        auto selected = test.Build();
        test.fixture.ExistingTargets();
        const auto bytes = test.code;
        if (change_boundary) {
            test.Functions()[caller].code_instructions_length += 4;
            test.Functions()[caller].code_size += 4;
        } else {
            test.Functions()[caller].function_name = "renamedAtSameAddress";
        }
        EXPECT_TRUE(bytes == test.code);
        DartPlantHookHandle* handle = nullptr;
        EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
                  dartplant_runtime_install_hook_plan(test.fixture.runtime, selected.get(),
                                                      &test.fixture.options,
                                                      DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
        EXPECT_EQ(nullptr, handle);
        EXPECT_EQ(0U, PlanSnapshot(test.fixture.hooks[0]));
        EXPECT_EQ(0U, PlanSnapshot(test.fixture.hooks[1]));
    }
}

TEST_CASE(DirectCallerDiscoveryEmptyRetainedSubsetDoesNotInventCalls) {
    DirectCallerDiscoveryFixture test;
    test.AddCaller(8, 2);
    test.Discover();
    EXPECT_EQ(0U, test.Receipt().relation_count);
    EXPECT_EQ(0U, test.Receipt().direct_calls);
    EXPECT_TRUE(test.Receipt().retained_scope_complete);
    DartPlantDiscoveredCallRelation relation{};
    relation.struct_size = sizeof(relation);
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT,
              dartplant_call_relation_set_get_relation(test.set, 0, &relation));
    DartPlantHookPlan* rejected = nullptr;
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT, dartplant_runtime_build_discovered_site_hook_plan(
                                              test.fixture.runtime, test.set, 0, &rejected));
    EXPECT_EQ(nullptr, rejected);
}

TEST_CASE(DirectCallerDiscoveryMissingRetainedDirectoryFailsClosed) {
    DirectCallerDiscoveryFixture test;
    dartplant::RuntimeIsolateGroup(test.fixture.runtime).live_snapshot_index.reset();
    DartPlantCallRelationSet* result = nullptr;
    EXPECT_EQ(DARTPLANT_METHOD_NOT_FOUND,
              dartplant_runtime_discover_direct_callers(test.fixture.runtime, test.fixture.plan,
                                                        nullptr, &result));
    EXPECT_EQ(nullptr, result);
}

TEST_CASE(DirectCallerDiscoveryInstallFiltersCallerAndRetainsFailedUnhookForRetry) {
    DirectCallerDiscoveryFixture test;
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 2);
    test.AddCaller(8, 2);
    test.Discover();
    auto selected = test.Build();
    test.fixture.ExistingTargets();
    unsigned enters = 0;
    test.fixture.options.user_data = &enters;
    test.fixture.options.on_enter = [](DartPlantInvocation*, void* data) {
        ++*static_cast<unsigned*>(data);
    };
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_install_hook_plan(
                                test.fixture.runtime, selected.get(), &test.fixture.options,
                                DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(0U, PlanSnapshot(test.fixture.hooks[0]));
    for (const size_t return_index : {9U, 10U}) {
        DartPlantArm64Context context{};
        context.x[30] = reinterpret_cast<uintptr_t>(test.code.data() + return_index);
        EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, test.fixture.hooks[1]).original !=
                    nullptr);
        dartplant_arm64_dispatch_leave_from_tls(9, 0, 0);
    }
    EXPECT_EQ(1U, enters);
    g_fake_fail_unhook_enabled = true;
    EXPECT_EQ(DARTPLANT_UNHOOK_FAILED, dartplant_unhook_handle(handle));
    EXPECT_FALSE(dartplant_hook_handle_is_active(handle));
    EXPECT_TRUE(test.fixture.hooks[1]->backend_installed);
    DartPlantHookCoverageReceipt coverage{};
    coverage.struct_size = sizeof(coverage);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_coverage(handle, &coverage));
    EXPECT_EQ(0U, coverage.installed_entry_mask);
    g_fake_fail_unhook_enabled = false;
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    EXPECT_FALSE(test.fixture.hooks[1]->backend_installed);
    dartplant_release_hook_handle(handle);
}

TEST_CASE(DirectCallerDiscoveryFailedInstallDoesNotPublishSiteOrSiblingCoverage) {
    DirectCallerDiscoveryFixture test;
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 2);
    test.AddCaller(8, 2);
    test.Discover();
    auto selected = test.Build();
    // Both requested identities alias the selected physical entry. Make all
    // selected aliases synthetic so this Host test reaches backend failure
    // injection rather than requiring a real Dart VM callback bridge.
    for (const auto& entry : selected->entries)
        if (entry) entry->function->source = dartplant::DartFunctionSource::kSynthetic;
    InstallTestHost(FakeFailHook, FakeFailUnhook);
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_HOOK_FAILED,
              dartplant_runtime_install_hook_plan(test.fixture.runtime, selected.get(),
                                                  &test.fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
    DartPlantHookCoverageReceipt coverage{};
    coverage.struct_size = sizeof(coverage);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_plan_get_coverage(selected.get(), &coverage));
    EXPECT_EQ(10U, coverage.proven_entry_mask);
    EXPECT_EQ(0U, coverage.installed_entry_mask);
    EXPECT_EQ(0U, test.fixture.Receipt().installed_entry_mask);
}

TEST_CASE(DirectCallerDiscoveryRejectsLateSharedCalleeBeforeDerivation) {
    DirectCallerDiscoveryFixture test;
    test.code[8] = DirectCallerDiscoveryFixture::Bl(8, 2);
    test.AddCaller(8, 2);
    test.Discover();
    test.fixture.plan->entries[DARTPLANT_ENTRY_UNCHECKED]->function->code_target->AddAlias(
        {"package:other/main.dart", "Other", "other", "", DARTPLANT_ENTRY_DEFAULT});
    DartPlantHookPlan* rejected = nullptr;
    EXPECT_EQ(DARTPLANT_SHARED_CODE_ENTRY, dartplant_runtime_build_discovered_site_hook_plan(
                                               test.fixture.runtime, test.set, 0, &rejected));
    EXPECT_EQ(nullptr, rejected);
    DartPlantCallRelationSet* result = nullptr;
    EXPECT_EQ(DARTPLANT_SHARED_CODE_ENTRY,
              dartplant_runtime_discover_direct_callers(test.fixture.runtime, test.fixture.plan,
                                                        nullptr, &result));
    EXPECT_EQ(nullptr, result);
}

void CheckDirectSiteTarget(uint32_t target_kind, uint32_t entry_mask, bool all_alias = false) {
    std::array<uint32_t, 9> code{};
    code[8] = target_kind == DARTPLANT_ENTRY_DEFAULT ? 0x97fffff8 : 0x97fffffa;
    PlanFixture fixture(
        all_alias ? std::array<uint32_t, 4>{0, 0, 0, 0} : std::array<uint32_t, 4>{0, 8, 0, 8},
        entry_mask, code);
    fixture.Build();
    const auto parent = fixture.Receipt();
    EXPECT_EQ(all_alias ? 1U : 2U, parent.physical_target_count);
    const auto& image = *dartplant::RuntimeIsolateGroup(fixture.runtime).image_set.Root();
    const auto fingerprint = dartplant::FingerprintCode(code.data() + 8, 4);
    const DartPlantCallSite site{sizeof(site),
                                 DARTPLANT_SITE_DIRECT,
                                 image.snapshot.module_build_id.c_str(),
                                 image.snapshot.snapshot_hash.c_str(),
                                 "caller",
                                 0x1020,
                                 4,
                                 fingerprint.c_str(),
                                 0,
                                 target_kind == DARTPLANT_ENTRY_DEFAULT ? 0x1000U : 0x1008U};
    const uint32_t selected_mask =
        all_alias ? entry_mask : entry_mask & (target_kind == DARTPLANT_ENTRY_DEFAULT ? 5 : 10);
    DartPlantCallRelationDiagnostics diagnostics{};
    diagnostics.struct_size = sizeof(diagnostics);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_diagnose_call_relation(fixture.runtime, fixture.plan,
                                                                     &site, &diagnostics));
    EXPECT_EQ(selected_mask, diagnostics.requested_entry_mask);
    EXPECT_EQ(selected_mask, diagnostics.proven_entry_mask);
    EXPECT_EQ(1U, diagnostics.physical_target_count);
    EXPECT_TRUE(diagnostics.evidence_mask & DARTPLANT_RELATION_DIRECT_TARGET);
    DartPlantHookPlan* selected = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_build_site_hook_plan(fixture.runtime, fixture.plan,
                                                                   &site, &selected));
    EXPECT_TRUE(selected != nullptr);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_diagnose_call_relation(fixture.runtime, selected,
                                                                     nullptr, &diagnostics));
    EXPECT_EQ(selected_mask, diagnostics.requested_entry_mask);
    EXPECT_EQ(selected_mask, diagnostics.proven_entry_mask);
    EXPECT_EQ(1U, diagnostics.physical_target_count);
    DartPlantHookCoverageReceipt coverage{};
    coverage.struct_size = sizeof(coverage);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_plan_get_coverage(selected, &coverage));
    EXPECT_EQ(selected_mask, coverage.requested_entry_mask);
    EXPECT_EQ(selected_mask, coverage.proven_entry_mask);
    EXPECT_EQ(0U, coverage.installed_entry_mask);
    EXPECT_EQ(1U, coverage.physical_target_count);
    EXPECT_TRUE(coverage.requested_coverage_complete);
    EXPECT_FALSE(coverage.all_entries_covered);
    EXPECT_EQ(DARTPLANT_COVERAGE_PROVEN, coverage.direct_callsite_coverage);
    EXPECT_EQ(DARTPLANT_COVERAGE_UNSUPPORTED, coverage.inline_coverage);
    for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
        EXPECT_EQ(parent.entry_status[kind], coverage.entry_status[kind]);
        if (selected_mask & (1u << kind)) {
            EXPECT_TRUE(selected->entries[kind] != nullptr);
            EXPECT_EQ(kind, static_cast<uint32_t>(selected->entries[kind]->record.entry_kind));
            EXPECT_EQ(kind, static_cast<uint32_t>(
                                selected->entries[kind]->function->identity.entry_kind));
            EXPECT_EQ(fixture.plan->entries[kind], selected->entries[kind]);
            EXPECT_EQ(0U, coverage.target_indices[kind]);
            EXPECT_EQ(DARTPLANT_COVERAGE_PROVEN, coverage.entries[kind]);
        } else {
            EXPECT_EQ(nullptr, selected->entries[kind]);
            EXPECT_EQ(UINT32_MAX, coverage.target_indices[kind]);
            EXPECT_EQ(DARTPLANT_COVERAGE_UNKNOWN, coverage.entries[kind]);
        }
    }
    fixture.ExistingTargets();
    unsigned enters = 0;
    fixture.options.user_data = &enters;
    fixture.options.on_enter = [](DartPlantInvocation*, void* data) {
        ++*static_cast<unsigned*>(data);
    };
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_install_hook_plan(fixture.runtime, selected, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(1U, handle->listeners.size());
    const auto parent_index = parent.target_indices[target_kind];
    auto* hook = fixture.hooks[parent_index];
    if (!all_alias) EXPECT_EQ(0U, PlanSnapshot(fixture.hooks[1 - parent_index]));
    DartPlantArm64Context context{};
    for (const auto offset : {8, 9}) {
        context.x[30] = reinterpret_cast<uintptr_t>(code.data() + offset);
        EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, hook).original != nullptr);
        dartplant_arm64_dispatch_leave_from_tls(9, 0, 0);
        EXPECT_EQ(offset == 8 ? 0U : 1U, enters);
    }
    DartPlantSemanticCoverageReceipt semantic{};
    semantic.struct_size = sizeof(semantic);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_semantic_coverage(handle, &semantic));
    EXPECT_EQ(selected_mask, semantic.installed_entry_mask);
    EXPECT_EQ(1U, semantic.site_hits);
    EXPECT_EQ(1U, semantic.target_hits[0]);
    EXPECT_EQ(0U, semantic.target_hits[1]);
    EXPECT_TRUE(semantic.site_installed);
    DartPlantTargetReceipt target{};
    target.struct_size = sizeof(target);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_target_receipt(handle, 0, &target));
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT,
              dartplant_hook_handle_get_target_receipt(handle, 1, &target));
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_coverage(handle, &coverage));
    EXPECT_EQ(selected_mask, coverage.installed_entry_mask);
    EXPECT_TRUE(coverage.requested_coverage_complete);
    EXPECT_FALSE(coverage.all_entries_covered);
    EXPECT_EQ(DARTPLANT_COVERAGE_HOOKED, coverage.direct_callsite_coverage);
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_semantic_coverage(handle, &semantic));
    EXPECT_EQ(0U, semantic.installed_entry_mask);
    EXPECT_FALSE(semantic.site_installed);
    EXPECT_EQ(1U, semantic.site_hits);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_coverage(handle, &coverage));
    EXPECT_EQ(0U, coverage.installed_entry_mask);
    EXPECT_FALSE(coverage.all_entries_covered);
    EXPECT_EQ(DARTPLANT_COVERAGE_PROVEN, coverage.direct_callsite_coverage);
    EXPECT_EQ(parent.requested_entry_mask, fixture.Receipt().requested_entry_mask);
    EXPECT_EQ(entry_mask, fixture.Receipt().proven_entry_mask);
    EXPECT_EQ(all_alias ? 1U : 2U, fixture.Receipt().physical_target_count);
    EXPECT_EQ(0U, fixture.Receipt().installed_entry_mask);
    EXPECT_FALSE(fixture.plan->site);
    dartplant_release_hook_handle(handle);
    dartplant_release_hook_plan(selected);
}

TEST_CASE(HookPlanDirectSiteSelectsDefaultOrUncheckedAndReindexesPhysicalTarget) {
    CheckDirectSiteTarget(DARTPLANT_ENTRY_DEFAULT, 3);
    CheckDirectSiteTarget(DARTPLANT_ENTRY_UNCHECKED, 3);
}

TEST_CASE(HookPlanDirectSiteRetainsOnlyAliasesOfSelectedPhysicalEntry) {
    CheckDirectSiteTarget(DARTPLANT_ENTRY_DEFAULT, 15);
    CheckDirectSiteTarget(DARTPLANT_ENTRY_UNCHECKED, 15);
}

TEST_CASE(HookPlanDirectSiteDoesNotClaimFunctionCoverageWhenAllEntriesAlias) {
    CheckDirectSiteTarget(DARTPLANT_ENTRY_DEFAULT, 15, true);
}

TEST_CASE(HookPlanDirectSiteRejectsUnmatchedTargetStaleOwnerAndInlineExpansion) {
    std::array<uint32_t, 9> code{};
    code[8] = 0x97fffff9;  // BL to 0x1004, neither proven entry.
    PlanFixture fixture({0, 8, 0, 8}, 3, code);
    fixture.Build();
    const auto& image = *dartplant::RuntimeIsolateGroup(fixture.runtime).image_set.Root();
    auto fingerprint = dartplant::FingerprintCode(code.data() + 8, 4);
    DartPlantCallSite site{sizeof(site),
                           DARTPLANT_SITE_DIRECT,
                           image.snapshot.module_build_id.c_str(),
                           image.snapshot.snapshot_hash.c_str(),
                           "caller",
                           0x1020,
                           4,
                           fingerprint.c_str(),
                           0,
                           0x1004};
    DartPlantCallRelationDiagnostics diagnostics{};
    diagnostics.struct_size = sizeof(diagnostics);
    const auto reject = [&](DartPlantStatus expected) {
        EXPECT_EQ(expected, dartplant_runtime_diagnose_call_relation(fixture.runtime, fixture.plan,
                                                                     &site, &diagnostics));
        DartPlantHookPlan* selected = nullptr;
        EXPECT_EQ(expected, dartplant_runtime_build_site_hook_plan(fixture.runtime, fixture.plan,
                                                                   &site, &selected));
        EXPECT_EQ(nullptr, selected);
        EXPECT_EQ(0U, fixture.Receipt().installed_entry_mask);
        EXPECT_FALSE(fixture.plan->site);
    };
    reject(DARTPLANT_PROFILE_MISMATCH);
    EXPECT_EQ(DARTPLANT_REJECT_STRUCTURAL_CONFLICT, diagnostics.reject_reason);
    // A claimed target cannot override the actual BL instruction.
    site.target_va = 0x1000;
    reject(DARTPLANT_PROFILE_MISMATCH);
    code[8] = 0x97fffffa;
    fingerprint = dartplant::FingerprintCode(code.data() + 8, 4);
    site.fingerprint = fingerprint.c_str();
    // Both entries are proven, but only the actual unchecked target may match.
    reject(DARTPLANT_PROFILE_MISMATCH);
    site.target_va = 0x1008;
    site.kind = DARTPLANT_SITE_INLINE_LEAF;
    reject(DARTPLANT_UNSUPPORTED_ABI);
    site.kind = DARTPLANT_SITE_DIRECT;
    DartPlantHookPlan* selected = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_build_site_hook_plan(fixture.runtime, fixture.plan,
                                                                   &site, &selected));
    ++*fixture.runtime->generation;
    reject(DARTPLANT_RUNTIME_NOT_READY);
    EXPECT_EQ(DARTPLANT_REJECT_STALE_GENERATION, diagnostics.reject_reason);
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant_runtime_install_hook_plan(fixture.runtime, selected, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
    dartplant_release_hook_plan(selected);
}

TEST_CASE(HookPlanDirectSiteRejectsDistinctUnprovenMonomorphicEntry) {
    std::array<uint32_t, 9> code{};
    code[8] = 0x97fffffc;  // BL to the unsupported distinct monomorphic entry.
    PlanFixture fixture({0, 8, 16, 24}, 15, code);
    fixture.Build();
    EXPECT_EQ(3U, fixture.Receipt().proven_entry_mask);
    EXPECT_EQ(DARTPLANT_COVERAGE_UNSUPPORTED,
              fixture.Receipt().entries[DARTPLANT_ENTRY_MONOMORPHIC]);
    const auto& image = *dartplant::RuntimeIsolateGroup(fixture.runtime).image_set.Root();
    const auto fingerprint = dartplant::FingerprintCode(code.data() + 8, 4);
    const DartPlantCallSite site{sizeof(site),
                                 DARTPLANT_SITE_DIRECT,
                                 image.snapshot.module_build_id.c_str(),
                                 image.snapshot.snapshot_hash.c_str(),
                                 "caller",
                                 0x1020,
                                 4,
                                 fingerprint.c_str(),
                                 0,
                                 0x1010};
    DartPlantCallRelationDiagnostics diagnostics{};
    diagnostics.struct_size = sizeof(diagnostics);
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, dartplant_runtime_diagnose_call_relation(
                                              fixture.runtime, fixture.plan, &site, &diagnostics));
    EXPECT_EQ(DARTPLANT_REJECT_STRUCTURAL_CONFLICT, diagnostics.reject_reason);
    DartPlantHookPlan* selected = nullptr;
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, dartplant_runtime_build_site_hook_plan(
                                              fixture.runtime, fixture.plan, &site, &selected));
    EXPECT_EQ(nullptr, selected);
    EXPECT_EQ(0U, fixture.Receipt().installed_entry_mask);
}

TEST_CASE(HookPlanDirectSiteFailedInstallDoesNotPublishSelectedOrSiblingCoverage) {
    std::array<uint32_t, 9> code{};
    code[8] = 0x97fffffa;
    PlanFixture fixture({0, 8, 0, 8}, 3, code);
    fixture.Build();
    const auto& image = *dartplant::RuntimeIsolateGroup(fixture.runtime).image_set.Root();
    const auto fingerprint = dartplant::FingerprintCode(code.data() + 8, 4);
    const DartPlantCallSite site{sizeof(site),
                                 DARTPLANT_SITE_DIRECT,
                                 image.snapshot.module_build_id.c_str(),
                                 image.snapshot.snapshot_hash.c_str(),
                                 "caller",
                                 0x1020,
                                 4,
                                 fingerprint.c_str(),
                                 0,
                                 0x1008};
    DartPlantHookPlan* selected = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_build_site_hook_plan(fixture.runtime, fixture.plan,
                                                                   &site, &selected));
    // Use the same synthetic callback path as ExistingTargets(), without
    // preinstalling a hook. ARM64 reaches the failing backend; other hosts
    // reject callback-stub creation before the backend. Neither may publish
    // selected coverage. Multi-target rollback remains covered separately.
    selected->entries[DARTPLANT_ENTRY_UNCHECKED]->function->source =
        dartplant::DartFunctionSource::kSynthetic;
    static unsigned backend_calls = 0;
    backend_calls = 0;
    InstallTestHost(
        [](void*, void*, void**) {
            ++backend_calls;
            return -1;
        },
        FakeFailUnhook);
    g_fake_unhook_calls = 0;
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_HOOK_FAILED,
              dartplant_runtime_install_hook_plan(fixture.runtime, selected, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
#if defined(__aarch64__)
    EXPECT_EQ(1U, backend_calls);
#else
    EXPECT_EQ(0U, backend_calls);
#endif
    EXPECT_EQ(0, g_fake_unhook_calls);
    DartPlantHookCoverageReceipt coverage{};
    coverage.struct_size = sizeof(coverage);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_plan_get_coverage(selected, &coverage));
    EXPECT_EQ(2U, coverage.requested_entry_mask);
    EXPECT_EQ(0U, coverage.installed_entry_mask);
    EXPECT_EQ(DARTPLANT_COVERAGE_PROVEN, coverage.direct_callsite_coverage);
    EXPECT_EQ(0U, fixture.Receipt().installed_entry_mask);
    EXPECT_EQ(2U, fixture.Receipt().physical_target_count);
    dartplant_release_hook_plan(selected);
}

TEST_CASE(HookPlanRelationRejectsLateSharedUncheckedTargetBeforeBindingCaller) {
    std::array<uint32_t, 9> code{};
    code[8] = 0xd63f0000;  // BLR x0.
    PlanFixture fixture({0, 8, 0, 8}, 3, code);
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_build_hook_plan(fixture.runtime, fixture.method,
                                                1u << DARTPLANT_ENTRY_UNCHECKED, &fixture.plan));
    const auto& image = *dartplant::RuntimeIsolateGroup(fixture.runtime).image_set.Root();
    const auto fingerprint = dartplant::FingerprintCode(code.data() + 8, 4);
    const DartPlantCallSite site{sizeof(site),
                                 DARTPLANT_SITE_DISPATCH,
                                 image.snapshot.module_build_id.c_str(),
                                 image.snapshot.snapshot_hash.c_str(),
                                 "caller",
                                 0x1020,
                                 4,
                                 fingerprint.c_str(),
                                 0,
                                 0};
    DartPlantCallRelationDiagnostics d{};
    d.struct_size = sizeof(d);
    const auto check = [&] {
        return dartplant_runtime_diagnose_call_relation(fixture.runtime, fixture.plan, &site, &d);
    };
    EXPECT_EQ(DARTPLANT_OK, check());
    fixture.plan->entries[DARTPLANT_ENTRY_UNCHECKED]->function->code_target->AddAlias(
        {"other.dart", "Other", "other", "", DARTPLANT_ENTRY_DEFAULT});
    EXPECT_FALSE(fixture.method->function->code_target->IsShared());
    EXPECT_EQ(DARTPLANT_SHARED_CODE_ENTRY, check());
    EXPECT_EQ(2U, d.ambiguous_entry_mask);
    EXPECT_EQ(0U, d.proven_entry_mask);
    EXPECT_EQ(DARTPLANT_RELATION_CURRENT_OWNER, d.evidence_mask);
    DartPlantHookPlan* selected = nullptr;
    EXPECT_EQ(DARTPLANT_SHARED_CODE_ENTRY, dartplant_runtime_build_site_hook_plan(
                                               fixture.runtime, fixture.plan, &site, &selected));
    EXPECT_EQ(nullptr, selected);
}

TEST_CASE(HookPlanRelationDistinguishesDirectInlineAndDispatchProof) {
    std::array<uint32_t, 10> code{};
    code[8] = 0x97fffff8;  // BL back to the synthetic entry at VA 0x1000.
    code[9] = 0xd63f0000;  // BLR x0.
    PlanFixture fixture({0, 0, 0, 0}, 15, code);
    fixture.Build();
    const auto& image = *dartplant::RuntimeIsolateGroup(fixture.runtime).image_set.Root();
    const auto fingerprint = dartplant::FingerprintCode(code.data() + 8, 8);
    DartPlantCallSite site{sizeof(site),
                           DARTPLANT_SITE_DIRECT,
                           image.snapshot.module_build_id.c_str(),
                           image.snapshot.snapshot_hash.c_str(),
                           "caller",
                           0x1020,
                           8,
                           fingerprint.c_str(),
                           0,
                           0x1000};
    DartPlantCallRelationDiagnostics d{};
    d.struct_size = sizeof(d);
    constexpr uint32_t entry = DARTPLANT_RELATION_CURRENT_OWNER | DARTPLANT_RELATION_LIVE_ENTRY;
    constexpr uint32_t caller =
        entry | DARTPLANT_RELATION_CALLER_IMAGE | DARTPLANT_RELATION_CALLER_RANGE;
    constexpr uint32_t call =
        caller | DARTPLANT_RELATION_CALLER_FINGERPRINT | DARTPLANT_RELATION_CALL_INSTRUCTION;
    const auto check = [&](DartPlantStatus expected, uint32_t mask) {
        EXPECT_EQ(expected, dartplant_runtime_diagnose_call_relation(fixture.runtime, fixture.plan,
                                                                     &site, &d));
        EXPECT_EQ(expected, d.status);
        EXPECT_EQ(mask, d.evidence_mask);
        DartPlantHookPlan* selected = nullptr;
        EXPECT_EQ(expected, dartplant_runtime_build_site_hook_plan(fixture.runtime, fixture.plan,
                                                                   &site, &selected));
        if (expected != DARTPLANT_OK) {
            EXPECT_EQ(nullptr, selected);
            return;
        }
        EXPECT_TRUE(selected != nullptr);
        EXPECT_EQ(DARTPLANT_OK,
                  dartplant_runtime_diagnose_call_relation(fixture.runtime, selected, nullptr, &d));
        EXPECT_TRUE(d.has_site);
        EXPECT_EQ(site.kind, d.site_kind);
        EXPECT_EQ(mask, d.evidence_mask);
        EXPECT_EQ(DARTPLANT_COVERAGE_UNSUPPORTED, d.eliminated_boundary_coverage);
        code[9] ^= 1;
        EXPECT_EQ(DARTPLANT_FINGERPRINT_MISMATCH,
                  dartplant_runtime_diagnose_call_relation(fixture.runtime, selected, nullptr, &d));
        EXPECT_EQ(DARTPLANT_REJECT_ARTIFACT_MISMATCH, d.reject_reason);
        EXPECT_EQ(entry, d.evidence_mask);
        code[9] ^= 1;
        dartplant_release_hook_plan(selected);
    };
    check(DARTPLANT_OK, call | DARTPLANT_RELATION_DIRECT_TARGET);
    site.kind = DARTPLANT_SITE_INLINE_LEAF;
    check(DARTPLANT_OK,
          call | DARTPLANT_RELATION_DIRECT_TARGET | DARTPLANT_RELATION_INLINE_ATTRIBUTION);
    site.target_va += 4;
    check(DARTPLANT_PROFILE_MISMATCH, call);
    EXPECT_EQ(DARTPLANT_REJECT_STRUCTURAL_CONFLICT, d.reject_reason);
    site.kind = DARTPLANT_SITE_DISPATCH;
    site.target_va = 0;
    check(DARTPLANT_PROFILE_MISMATCH, caller | DARTPLANT_RELATION_CALLER_FINGERPRINT);
    site.offset = 4;
    check(DARTPLANT_OK, call | DARTPLANT_RELATION_DISPATCH_FILTER);
    site.kind = DARTPLANT_SITE_DYNAMIC;
    check(DARTPLANT_OK, call | DARTPLANT_RELATION_DISPATCH_FILTER);
    site.fingerprint = "stale";
    check(DARTPLANT_FINGERPRINT_MISMATCH, caller);
    site.caller_va += 4;
    check(DARTPLANT_ADDRESS_OUTSIDE_EXECUTABLE, entry | DARTPLANT_RELATION_CALLER_IMAGE);
    site.build_id = "stale";
    check(DARTPLANT_BUILD_ID_MISMATCH, entry);
    EXPECT_EQ(DARTPLANT_REJECT_SNAPSHOT_MISMATCH, d.reject_reason);
    site.offset = 8;
    check(DARTPLANT_INVALID_ARGUMENT, 0);
    EXPECT_EQ(DARTPLANT_REJECT_INVALID_ARGUMENT, d.reject_reason);
    EXPECT_FALSE(fixture.plan->site);
}

TEST_CASE(HookPlanHandlerProofRequiresExactOwnerEntryAndPrivateOffsets) {
    PlanFixture fixture({0, 0, 0, 0}, 1);
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_build_hook_plan(fixture.runtime, fixture.method, 1, &fixture.plan));
    const auto& image = *dartplant::RuntimeIsolateGroup(fixture.runtime).image_set.Root();
    auto entry = dartplant::MethodTarget(fixture.method);
    const auto fingerprint =
        dartplant::FingerprintCodeWithManagedPatches(reinterpret_cast<const void*>(entry), 32);
    uint32_t offset = 4;
    DartPlantExceptionHandlerEvidence proof{sizeof(proof),
                                            image.snapshot.module_build_id.c_str(),
                                            image.snapshot.snapshot_hash.c_str(),
                                            "package:fixture/main.dart",
                                            "Fixture",
                                            "add",
                                            0x1000,
                                            32,
                                            fingerprint.c_str(),
                                            &offset,
                                            1};
    const auto bind = [&] {
        return dartplant_runtime_bind_hook_plan_exception_handlers(fixture.runtime, fixture.plan,
                                                                   &proof);
    };
    proof.snapshot_hash = "stale";
    EXPECT_EQ(DARTPLANT_BUILD_ID_MISMATCH, bind());
    proof.snapshot_hash = image.snapshot.snapshot_hash.c_str();
    proof.entry_va += 4;
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, bind());
    proof.entry_va -= 4;
    proof.fingerprint = "stale";
    EXPECT_EQ(DARTPLANT_FINGERPRINT_MISMATCH, bind());
    proof.fingerprint = fingerprint.c_str();
    offset = 32;
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT, bind());
    offset = 4;
    EXPECT_EQ(DARTPLANT_OK, bind());
    offset = 16;
    EXPECT_EQ(4U, fixture.plan->entries[0]->handler_offsets.front());
    EXPECT_TRUE(fixture.method->handler_offsets.empty());
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, bind());
    ++*fixture.runtime->generation;
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
}

TEST_CASE(HookPlanSemanticReceiptTracksAdmittedHitsAndLossOfIdentity) {
    PlanFixture fixture({0, 0, 0, 0});
    fixture.Build();
    fixture.ExistingTargets();
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    DartPlantSemanticCoverageReceipt receipt{};
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT,
              dartplant_hook_handle_get_semantic_coverage(handle, &receipt));
    receipt.struct_size = sizeof(receipt);
    const auto query = [&] {
        EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_semantic_coverage(handle, &receipt));
    };
    query();
    EXPECT_EQ(15U, receipt.installed_entry_mask);
    EXPECT_EQ(0U, receipt.target_hits[0]);
    EXPECT_EQ(0U, receipt.typed_layout_target_mask);
    EXPECT_EQ(DARTPLANT_COVERAGE_PROVEN, receipt.entry_evidence[1]);
    EXPECT_EQ(DARTPLANT_COVERAGE_UNKNOWN, receipt.site_evidence);
    EXPECT_EQ(DARTPLANT_COVERAGE_UNSUPPORTED, receipt.eliminated_boundary_coverage);
    DartPlantArm64Context context{};
    const auto call = [&] {
        EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, fixture.hooks[0]).original != nullptr);
        dartplant_arm64_dispatch_leave_from_tls(9, 0, 0);
        query();
    };
    call();
    EXPECT_EQ(1U, receipt.target_hits[0]);
    EXPECT_EQ(0U, receipt.target_hits[1]);
    EXPECT_EQ(1U, receipt.leave_count);
    EXPECT_EQ(0U, receipt.site_hits);
    fixture.method->function->code_target->AddAlias(
        {"other.dart", "Other", "other", "", DARTPLANT_ENTRY_DEFAULT});
    call();
    EXPECT_EQ(0U, receipt.installed_entry_mask);
    EXPECT_EQ(DARTPLANT_COVERAGE_AMBIGUOUS, receipt.entry_evidence[0]);
    EXPECT_EQ(1U, receipt.target_hits[0]);
    EXPECT_EQ(1U, receipt.leave_count);
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    query();
    EXPECT_EQ(0U, receipt.installed_entry_mask);
    EXPECT_EQ(1U, receipt.target_hits[0]);
    dartplant_release_hook_handle(handle);
}

TEST_CASE(HookPlanSemanticReceiptFiltersCallerAndRetainsHistoryOnInvalidation) {
    PlanFixture fixture({0, 0, 0, 0});
    fixture.Build();
    fixture.ExistingTargets();
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    // Synthetic dispatch only. The Flutter test builds an actual compiler-bound site.
    auto site = std::make_shared<dartplant::BoundCallSite>();
    site->kind = DARTPLANT_SITE_INLINE_LEAF;
    site->return_pc = 0x1500;
    handle->site = site;
    handle->coverage.inline_coverage = DARTPLANT_COVERAGE_PROVEN;
    handle->listeners.front()->record->required_return_pc = site->return_pc;
    DartPlantSemanticCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    const auto query = [&] {
        EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_semantic_coverage(handle, &receipt));
    };
    DartPlantArm64Context context{};
    for (const auto pc : {0x1400u, 0x1500u}) {
        context.x[30] = pc;
        EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, fixture.hooks[0]).original != nullptr);
        dartplant_arm64_dispatch_leave_from_tls(9, 0, 0);
        query();
        EXPECT_TRUE(receipt.site_installed);
        EXPECT_EQ(pc == site->return_pc ? 1U : 0U, receipt.site_hits);
        EXPECT_EQ(DARTPLANT_COVERAGE_PROVEN, receipt.inline_attribution);
        EXPECT_EQ(DARTPLANT_COVERAGE_UNSUPPORTED, receipt.eliminated_boundary_coverage);
    }
    ++*fixture.runtime->generation;
    query();
    EXPECT_EQ(0U, receipt.installed_entry_mask);
    EXPECT_FALSE(receipt.site_installed);
    EXPECT_EQ(1U, receipt.site_hits);
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    dartplant_release_hook_handle(handle);
}

TEST_CASE(HookPlanRejectsDistinctMonomorphicGuardsBeforeAnyPublication) {
    PlanFixture fixture({0, 8, 16, 24});
    fixture.Build();
    const auto receipt = fixture.Receipt();
    EXPECT_EQ(3U, receipt.proven_entry_mask);
    EXPECT_EQ(2U, receipt.physical_target_count);
    EXPECT_EQ(DARTPLANT_COVERAGE_UNSUPPORTED, receipt.entries[2]);
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
    fixture.ExistingTargets();
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE, &handle));
    EXPECT_EQ(2U, handle->listeners.size());
    EXPECT_EQ(1U, PlanSnapshot(fixture.hooks[0]));
    EXPECT_EQ(1U, PlanSnapshot(fixture.hooks[1]));
    handle->admission->store(false);
    EXPECT_EQ(0U, PlanSnapshot(fixture.hooks[0]));
    EXPECT_EQ(0U, PlanSnapshot(fixture.hooks[1]));
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    dartplant_release_hook_handle(handle);
}

TEST_CASE(HookPlanSuspendableFunctionRejectsSynchronousReturnContract) {
    PlanFixture fixture({0, 8, 0, 8});
    auto& index = *dartplant::RuntimeIsolateGroup(fixture.runtime).live_snapshot_index;
    for (auto& entry : index.functions) entry.is_suspendable = true;
    fixture.method->function->is_suspendable = true;
    fixture.Build();
    const auto receipt = fixture.Receipt();
    EXPECT_EQ(2U, receipt.physical_target_count);
    EXPECT_EQ(15U, receipt.proven_entry_mask);
    EXPECT_TRUE(receipt.requested_coverage_complete);
    for (auto policy : {DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE}) {
        DartPlantHookHandle* handle = nullptr;
        EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
                  dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan,
                                                      &fixture.options, policy, &handle));
        EXPECT_EQ(nullptr, handle);
    }
}

TEST_CASE(HookPlanContinuationTicketsRejectInvalidTransitionsAndForeignHandles) {
    PlanFixture fixture({0, 0, 0, 0});
    fixture.Build();
    unsigned calls = 0;
    const auto callback = [](uint64_t, DartPlantContinuationEvent, void* data) {
        ++*static_cast<unsigned*>(data);
    };
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_hook_plan_observe_continuations(fixture.plan, callback, &calls));
    auto record = std::make_shared<dartplant::DartPlantListenerRecord>();
    record->requested_method = fixture.plan->method;
    record->runtime_generation = fixture.runtime->generation;
    record->expected_runtime_generation = record->runtime_generation->load();
    DartPlantListener listener{nullptr, record};
    DartPlantHookHandle first, second;
    for (auto* h : {&first, &second}) {
        h->listeners.push_back(&listener);
        h->continuation = callback;
        h->continuation_data = &calls;
    }
    uint64_t ticket = 0, other = 0;
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_begin_continuation(&first, &ticket));
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_begin_continuation(&second, &other));
    auto report = [&](DartPlantContinuationEvent e) {
        return dartplant_hook_handle_report_continuation(&first, ticket, e);
    };
    EXPECT_EQ(
        DARTPLANT_INVALID_INVOCATION_PHASE,
        dartplant_hook_handle_report_continuation(&second, ticket, DARTPLANT_CONTINUATION_CANCEL));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, report(DARTPLANT_CONTINUATION_RESUME));
    EXPECT_EQ(DARTPLANT_OK, report(DARTPLANT_CONTINUATION_SUSPEND));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, report(DARTPLANT_CONTINUATION_SUSPEND));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, report(DARTPLANT_CONTINUATION_COMPLETE));
    EXPECT_EQ(DARTPLANT_OK, report(DARTPLANT_CONTINUATION_RESUME));
    EXPECT_EQ(DARTPLANT_OK, report(DARTPLANT_CONTINUATION_ERROR));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, report(DARTPLANT_CONTINUATION_COMPLETE));
    EXPECT_EQ(3U, calls);
    first.transform_int64 = [](uint64_t, DartPlantContinuationEvent, int64_t input,
                               void*) -> int64_t { return input - 7; };
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_begin_continuation(&first, &ticket));
    int64_t value = 5;
    auto emit = [&](uint64_t id, DartPlantContinuationEvent event) {
        return dartplant_hook_handle_report_continuation_int64(&first, id, event, &value);
    };
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, emit(other, DARTPLANT_CONTINUATION_COMPLETE));
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT, emit(ticket, DARTPLANT_CONTINUATION_ERROR));
    EXPECT_EQ(5, value);
    EXPECT_EQ(DARTPLANT_OK, emit(ticket, DARTPLANT_CONTINUATION_SUSPEND));
    EXPECT_EQ(-2, value);
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, emit(ticket, DARTPLANT_CONTINUATION_SUSPEND));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, emit(ticket, DARTPLANT_CONTINUATION_COMPLETE));
    EXPECT_EQ(-2, value);
    EXPECT_EQ(DARTPLANT_OK, report(DARTPLANT_CONTINUATION_RESUME));
    EXPECT_EQ(DARTPLANT_OK, emit(ticket, DARTPLANT_CONTINUATION_COMPLETE));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, emit(ticket, DARTPLANT_CONTINUATION_COMPLETE));
    EXPECT_EQ(-9, value);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_begin_continuation(&first, &ticket));
    ++*record->runtime_generation;
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, emit(ticket, DARTPLANT_CONTINUATION_COMPLETE));
    EXPECT_EQ(-9, value);
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, dartplant_hook_handle_report_continuation(
                                               &second, other, DARTPLANT_CONTINUATION_CANCEL));
    EXPECT_EQ(6U, calls);
}

TEST_CASE(HookPlanContinuationTicketsRemainScopedToSameAddressIsolateGroupOwners) {
    PlanFixture fixture({0, 0, 0, 0}, 1);
    auto* runtime = fixture.runtime;
    auto& a = dartplant::RuntimeIsolateGroup(runtime);
    a.isolate_group_identity = a.live_vm_context->isolate_group = 0xaaaa;
    runtime->process.next_isolate_group_incarnation_epoch = a.incarnation_epoch + 1;
    const auto context_a = *a.live_vm_context;
    const auto snapshot = *a.snapshot;
    const auto address = dartplant::MethodTarget(fixture.method);

    // Synthetic producer handles use the real group's generation and entry registry.
    struct Producer {
        DartPlantListener listener{nullptr, std::make_shared<dartplant::DartPlantListenerRecord>()};
        DartPlantHookHandle handle;
        uint64_t ticket = 0;
        unsigned calls = 0;
        unsigned transforms = 0;
    } first, second;
    const auto begin = [&](Producer& p) {
        auto& group = dartplant::RuntimeIsolateGroup(runtime);
        const auto owner = group.image_set.Root()->OwnerIdentity();
        auto& record = *p.listener.record;
        record.runtime_generation = group.generation;
        record.expected_runtime_generation = group.generation->load();
        record.requested_method = std::make_shared<DartPlantMethod>();
        auto& method = *record.requested_method;
        method.runtime_generation = group.generation;
        method.expected_runtime_generation = record.expected_runtime_generation;
        method.module = *group.app_module;
        method.function = std::make_shared<dartplant::DartFunctionHandle>();
        method.function->owner = owner;
        method.function->image_id = owner.image_id;
        method.function->isolate_group_identity = group.isolate_group_identity;
        method.function->code_target = group.entry_targets.GetOrCreate(
            address, 32, 0, 1, DARTPLANT_CODE_IDENTITY_UNKNOWN, address, 32, owner.image_id, owner);
        EXPECT_TRUE(method.function->code_target != nullptr);
        EXPECT_TRUE(dartplant::IsCurrentRuntimeMethod(runtime, &method));
        p.handle.listeners.push_back(&p.listener);
        p.handle.continuation_data = &p;
        p.handle.continuation = [](uint64_t, DartPlantContinuationEvent, void* data) {
            ++static_cast<Producer*>(data)->calls;
        };
        p.handle.transform_int64 = [](uint64_t, DartPlantContinuationEvent, int64_t n,
                                      void* data) -> int64_t {
            ++static_cast<Producer*>(data)->transforms;
            return n + 1;
        };
        EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_begin_continuation(&p.handle, &p.ticket));
    };
    begin(first);
    auto context_b = context_a;
    context_b.isolate_group = 0xbbbb;
    EXPECT_EQ(DARTPLANT_OK, dartplant::ActivateRuntimeIsolateGroupOwnerForContextLocked(
                                runtime, context_b, snapshot));
    auto& b = dartplant::RuntimeIsolateGroup(runtime);
    b.live_vm_context = context_b;
    begin(second);
    EXPECT_TRUE(a.incarnation_epoch != b.incarnation_epoch);
    EXPECT_TRUE(a.generation != b.generation);
    EXPECT_TRUE(first.ticket != second.ticket);
    int64_t value = 41;
    const auto complete = [&](Producer& p, uint64_t ticket) {
        return dartplant_hook_handle_report_continuation_int64(
            &p.handle, ticket, DARTPLANT_CONTINUATION_COMPLETE, &value);
    };
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, complete(second, first.ticket));
    EXPECT_EQ(DARTPLANT_OK, dartplant::ActivateRuntimeIsolateGroupOwnerForContextLocked(
                                runtime, context_a, snapshot));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, complete(first, second.ticket));
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_retire_isolate_group(
                                runtime, dartplant::RuntimeEngine(runtime).incarnation_epoch,
                                b.incarnation_epoch));
    EXPECT_TRUE(b.retired);
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, complete(second, second.ticket));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, complete(first, second.ticket));
    EXPECT_EQ(41, value);
    EXPECT_EQ(0U, first.calls + second.calls);
    EXPECT_EQ(0U, first.transforms + second.transforms);
    EXPECT_EQ(DARTPLANT_OK, complete(first, first.ticket));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, complete(first, first.ticket));
    EXPECT_EQ(42, value);
    EXPECT_EQ(1U, first.calls);
    EXPECT_EQ(1U, first.transforms);
    EXPECT_EQ(0U, second.calls + second.transforms);
}

TEST_CASE(HookPlanContinuationReceiptCountsAcceptedEventsAcrossInterleavedTickets) {
    PlanFixture fixture({0, 0, 0, 0});
    fixture.Build();
    fixture.ExistingTargets();
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    // The synthetic host exercises only the producer API and handle lifetime.
    // The live suspendable ABI and callback phases run in hook_plan_async.
    using Event = std::pair<uint64_t, DartPlantContinuationEvent>;
    std::vector<Event> trace;
    handle->continuation_data = &trace;
    handle->continuation = [](uint64_t ticket, DartPlantContinuationEvent event, void* data) {
        static_cast<std::vector<Event>*>(data)->emplace_back(ticket, event);
    };
    handle->transform_int64 = [](uint64_t, DartPlantContinuationEvent, int64_t n,
                                 void*) -> int64_t { return n + 10; };
    uint64_t first = 0, second = 0, pending = 0;
    for (auto* ticket : {&first, &second, &pending}) {
        EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_begin_continuation(handle, ticket));
        EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_report_continuation(
                                    handle, *ticket, DARTPLANT_CONTINUATION_SUSPEND));
    }
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_report_continuation(
                                handle, second, DARTPLANT_CONTINUATION_RESUME));
    int64_t result = -100;
    auto complete = [&](uint64_t id) {
        return dartplant_hook_handle_report_continuation_int64(
            handle, id, DARTPLANT_CONTINUATION_COMPLETE, &result);
    };
    EXPECT_EQ(DARTPLANT_OK, complete(second));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, complete(second));
    EXPECT_EQ(DARTPLANT_INVALID_INVOCATION_PHASE, complete(first));
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_report_continuation(
                                handle, first, DARTPLANT_CONTINUATION_CANCEL));
    EXPECT_EQ(
        DARTPLANT_INVALID_INVOCATION_PHASE,
        dartplant_hook_handle_report_continuation(handle, first, DARTPLANT_CONTINUATION_RESUME));
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, complete(pending));
    DartPlantContinuationReceipt event{};
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_continuation_receipt(handle, second, &event));
    EXPECT_EQ(1U, event.events[DARTPLANT_CONTINUATION_COMPLETE]);
    EXPECT_EQ(1U, event.transformed);
    EXPECT_TRUE(event.terminal);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_continuation_receipt(handle, first, &event));
    EXPECT_EQ(1U, event.events[DARTPLANT_CONTINUATION_CANCEL]);
    EXPECT_EQ(0U, event.transformed);
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_hook_handle_get_continuation_receipt(handle, pending, &event));
    EXPECT_TRUE(event.suspended && !event.terminal);
    uint64_t retired = 1;
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant_hook_handle_begin_continuation(handle, &retired));
    EXPECT_EQ(0U, retired);
    EXPECT_EQ(-90, result);
    const std::vector<Event> expected{
        {first, DARTPLANT_CONTINUATION_SUSPEND},   {second, DARTPLANT_CONTINUATION_SUSPEND},
        {pending, DARTPLANT_CONTINUATION_SUSPEND}, {second, DARTPLANT_CONTINUATION_RESUME},
        {second, DARTPLANT_CONTINUATION_COMPLETE}, {first, DARTPLANT_CONTINUATION_CANCEL}};
    EXPECT_TRUE(trace == expected);
    DartPlantSemanticCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_semantic_coverage(handle, &receipt));
    EXPECT_EQ(0U, receipt.installed_entry_mask);
    EXPECT_EQ(0U, receipt.target_hits[0]);
    EXPECT_EQ(3U, receipt.continuation_events[DARTPLANT_CONTINUATION_SUSPEND]);
    EXPECT_EQ(1U, receipt.continuation_events[DARTPLANT_CONTINUATION_RESUME]);
    EXPECT_EQ(1U, receipt.continuation_events[DARTPLANT_CONTINUATION_COMPLETE]);
    EXPECT_EQ(0U, receipt.continuation_events[DARTPLANT_CONTINUATION_ERROR]);
    EXPECT_EQ(1U, receipt.continuation_events[DARTPLANT_CONTINUATION_CANCEL]);
    EXPECT_EQ(1U, receipt.transformed_values);
    dartplant_release_hook_handle(handle);
}

TEST_CASE(HookPlanJitRejectsForeignOwnersAndRollsBackReplacement) {
    dartplant::JitPublication pub{{1, 2, 3, 0, 0}, {"package:fixture", "Pair", "take", ""}, 10, 1};
    struct State {
        unsigned entries = 0;
        unsigned events = 0;
        bool fail = false;
    } state;
    dartplant::JitPlanSubscription sub(
        pub,
        {&state,
         [](void* p, uint64_t, DartPlantEntryKind kind) {
             auto& s = *static_cast<State*>(p);
             if (s.fail && kind == DARTPLANT_ENTRY_UNCHECKED) return false;
             ++s.entries;
             return true;
         },
         [](void* p, uint64_t, DartPlantEntryKind) { --static_cast<State*>(p)->entries; }},
        [](uint64_t, DartPlantEntryKind, void* p) { ++static_cast<State*>(p)->events; }, &state);
    EXPECT_EQ(DARTPLANT_OK, sub.Publish(pub));
    EXPECT_EQ(DARTPLANT_OK, sub.Publish(pub));
    EXPECT_EQ(2U, state.entries);
    EXPECT_TRUE(sub.Enter(1, DARTPLANT_ENTRY_DEFAULT));
    auto next = pub;
    next.epoch = 2;
    next.code_id = 11;
    next.owner.isolate_group_incarnation_epoch = 4;
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, sub.Publish(next));
    next.owner = pub.owner;
    state.fail = true;
    EXPECT_EQ(DARTPLANT_HOOK_FAILED, sub.Publish(next));
    EXPECT_FALSE(sub.Enter(1, DARTPLANT_ENTRY_DEFAULT));
    EXPECT_FALSE(sub.Enter(2, DARTPLANT_ENTRY_UNCHECKED));
    EXPECT_EQ(0U, state.entries);
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, sub.Publish(pub));
    state.fail = false;
    next.epoch = 3;
    EXPECT_EQ(DARTPLANT_OK, sub.Publish(next));
    EXPECT_TRUE(sub.Enter(3, DARTPLANT_ENTRY_UNCHECKED));
    sub.Retire();
    EXPECT_EQ(0U, state.entries);
    EXPECT_FALSE(sub.Enter(3, DARTPLANT_ENTRY_UNCHECKED));
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, sub.Publish(next));
    EXPECT_EQ(2U, state.events);
}

TEST_CASE(HookPlanSecondPhysicalInstallFailureRollsBackFirstTarget) {
    PlanFixture fixture({0, 8, 0, 8});
    fixture.Build();
    // Only the first entry exists. The second must enter InstallCallbackHook:
    // non-ARM hosts cannot create its stub, and ARM hosts reject it at the backend.
    InstallTestHost(
        [](void* target, void* replacement, void** backup) {
            return replacement == reinterpret_cast<void*>(Replacement)
                       ? FakeHook(target, replacement, backup)
                       : -1;
        },
        FakeFailUnhook);
    fixture.ExistingTargets(1);
    auto* first = fixture.hooks[0];
    EXPECT_EQ(nullptr, fixture.hooks[1]);
    const auto next_id = first->next_listener_id;
    g_fake_unhook_calls = 0;
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_HOOK_FAILED,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
    EXPECT_EQ(next_id + 1, first->next_listener_id);
    EXPECT_EQ(1, g_fake_unhook_calls);
    EXPECT_FALSE(first->backend_installed);
}

TEST_CASE(HookPlanRejectsHostChangeBeforeAttachingFirstListener) {
    PlanFixture fixture({0, 8, 0, 8});
    fixture.Build();
    fixture.ExistingTargets();
    const auto next_id = fixture.hooks[0]->next_listener_id;
    InstallTestHost(FakeHook, FakeUnhook);
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
    EXPECT_EQ(next_id, fixture.hooks[0]->next_listener_id);
    EXPECT_TRUE(fixture.hooks[0]->backend_installed);
    EXPECT_TRUE(fixture.hooks[1]->backend_installed);
}

TEST_CASE(HookPlanDistinguishesProvenAbsenceFromIncompleteDirectory) {
    PlanFixture fixture({0, 0, 0, 0}, 1);
    fixture.Build();
    EXPECT_EQ(DARTPLANT_COVERAGE_ABSENT, fixture.Receipt().entries[1]);
    EXPECT_TRUE(fixture.Receipt().all_entries_covered);
    dartplant_release_hook_plan(fixture.plan);
    fixture.plan = nullptr;
    dartplant::RuntimeIsolateGroup(fixture.runtime)
        .live_snapshot_index->live_function_infos.clear();
    fixture.Build();
    EXPECT_EQ(DARTPLANT_COVERAGE_UNKNOWN, fixture.Receipt().entries[1]);
    EXPECT_FALSE(fixture.Receipt().requested_coverage_complete);
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_METHOD_NOT_FOUND,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
}

TEST_CASE(HookPlanRejectsSharedCodeAndStaleOwner) {
    PlanFixture fixture({0, 0, 0, 0});
    fixture.method->function->code_target->AddAlias(
        {"other.dart", "Other", "other", "", DARTPLANT_ENTRY_DEFAULT});
    fixture.Build();
    EXPECT_EQ(0U, fixture.Receipt().proven_entry_mask);
    EXPECT_EQ(DARTPLANT_COVERAGE_AMBIGUOUS, fixture.Receipt().entries[0]);
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_METHOD_NOT_FOUND,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE, &handle));
    ++*fixture.runtime->generation;
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE, &handle));
    EXPECT_EQ(nullptr, handle);
}

TEST_CASE(HookPlanRollbackRetainsAnInactiveRetryHandleWhenUnhookFails) {
    PlanFixture fixture({0, 8, 0, 8});
    fixture.Build();
    fixture.ExistingTargets();
    fixture.hooks[1]->state = dartplant::HookRecordState::kFailed;
    g_fake_fail_unhook_enabled = true;
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_UNHOOK_FAILED,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_TRUE(handle != nullptr);
    EXPECT_FALSE(dartplant_hook_handle_is_active(handle));
    // A failed synthetic hook has no physical publication gate and rejects
    // invocation completely while the backend remains owned for retry.
    std::vector<std::shared_ptr<dartplant::DartPlantListenerRecord>> listeners;
    EXPECT_FALSE(dartplant::BeginInvocation(fixture.hooks[0], &listeners));
    EXPECT_TRUE(listeners.empty());
    EXPECT_EQ(0U, fixture.hooks[0]->in_flight);
    EXPECT_TRUE(fixture.hooks[0]->backend_installed);
    DartPlantHookCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_coverage(handle, &receipt));
    EXPECT_EQ(0U, receipt.installed_entry_mask);
    g_fake_fail_unhook_enabled = false;
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    EXPECT_FALSE(fixture.hooks[0]->backend_installed);
    dartplant_release_hook_handle(handle);
}

TEST_CASE(HookPlanRollbackPreservesAnExistingUnrelatedSubscription) {
    PlanFixture fixture({0, 8, 0, 8});
    fixture.Build();
    fixture.ExistingTargets();
    DartPlantListener* prior = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(fixture.hooks[0], fixture.plan->entries[0].get(),
                                             fixture.options, 0, &prior));
    fixture.hooks[1]->state = dartplant::HookRecordState::kFailed;
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_UNHOOK_FAILED,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
    EXPECT_TRUE(dartplant_listener_is_active(prior));
    EXPECT_EQ(1U, PlanSnapshot(fixture.hooks[0]));
    EXPECT_TRUE(fixture.hooks[0]->backend_installed);
    dartplant_release_listener(prior);
}

TEST_CASE(HookPlanSiblingTraversalPairsOnceAcrossReturnSkipAndException) {
    PlanFixture fixture({0, 8, 0, 8});
    fixture.Build();
    fixture.ExistingTargets();
    struct Counts {
        int enters = 0;
        int leaves = 0;
        int exceptions = 0;
    } counts;
    fixture.options.user_data = &counts;
    fixture.options.on_enter = [](DartPlantInvocation*, void* data) {
        ++static_cast<Counts*>(data)->enters;
    };
    fixture.options.on_leave = [](DartPlantInvocation*, void* data) {
        ++static_cast<Counts*>(data)->leaves;
    };
    fixture.hooks[0]->payload_return_sites = {0x2100, 0x2104};
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_set_exception_callback(
                                handle,
                                [](DartPlantInvocation*, void* data) {
                                    ++static_cast<Counts*>(data)->exceptions;
                                },
                                &counts));
    DartPlantArm64Context context{};
    context.x[15] = 0x1000;
    context.x[29] = 0x1200;
    context.x[30] = 0x1400;
    const auto enter = [&](unsigned target) {
        return dartplant_arm64_dispatch_enter(&context, fixture.hooks[target]);
    };
    auto* payload = fixture.hooks[0]->code_target->payload.get();
    dartplant::DartCodePayload::ReturnSite site{payload, 0x2100, nullptr};
    const auto leave = [&] {
        return dartplant_arm64_dispatch_return_from_site(&site, 13, 0, 0, context.x[30],
                                                         context.x[15], context.x[29]);
    };
    EXPECT_TRUE(enter(0).original != nullptr);
    EXPECT_TRUE(enter(1).original != nullptr);
    EXPECT_EQ(1, counts.enters);
    EXPECT_FALSE(dartplant_hook_handle_is_idle(handle));
    EXPECT_TRUE(leave().context != nullptr);
    EXPECT_EQ(1, counts.leaves);
    EXPECT_TRUE(dartplant_hook_handle_is_idle(handle));
    EXPECT_EQ(0U, fixture.hooks[0]->in_flight);
    EXPECT_EQ(0U, fixture.hooks[1]->in_flight);

    EXPECT_TRUE(enter(0).original != nullptr);
    EXPECT_TRUE(enter(1).original != nullptr);
    dartplant_arm64_dispatch_exception_unwind(0, context.x[29]);
    EXPECT_EQ(2, counts.enters);
    EXPECT_EQ(1, counts.exceptions);
    EXPECT_EQ(1, counts.leaves);
    EXPECT_TRUE(dartplant_hook_handle_is_idle(handle));

    const DartPlantHookOptions skip = {sizeof(skip),
                                       0,
                                       [](DartPlantInvocation* invocation, void*) {
                                           dartplant_invocation_set_gp_register(invocation, 0, 77);
                                           dartplant_invocation_skip_original(invocation);
                                       },
                                       nullptr,
                                       nullptr,
                                       nullptr};
    DartPlantListener* single = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(fixture.hooks[1], fixture.plan->entries[1].get(), skip,
                                             0, &single));
    EXPECT_TRUE(enter(0).original != nullptr);
    const auto skipped = enter(1);
    EXPECT_TRUE(skipped.original == nullptr);
    EXPECT_EQ(77U, skipped.context->x[0]);
    EXPECT_EQ(3, counts.enters);
    EXPECT_EQ(2, counts.leaves);
    EXPECT_TRUE(dartplant_hook_handle_is_idle(handle));

    EXPECT_TRUE(enter(0).original != nullptr);
    EXPECT_TRUE(dartplant_arm64_prepare_invoke_original_frame(0x5000));
    uintptr_t resume_sp = 0;
    const auto resumed = dartplant_arm64_dispatch_enter(&context, fixture.hooks[1], &resume_sp);
    EXPECT_TRUE(resumed.original == nullptr);
    EXPECT_EQ(0x5000U, resume_sp);
    EXPECT_EQ(77U, resumed.context->x[0]);
    EXPECT_FALSE(dartplant_hook_handle_is_idle(handle));
    site.pc = 0x2104;
    EXPECT_TRUE(leave().context != nullptr);
    EXPECT_EQ(4, counts.enters);
    EXPECT_EQ(3, counts.leaves);
    DartPlantSemanticCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_semantic_coverage(handle, &receipt));
    EXPECT_EQ(4U, receipt.target_hits[0]);
    EXPECT_EQ(0U, receipt.target_hits[1]);
    EXPECT_EQ(3U, receipt.leave_count);
    EXPECT_EQ(1U, receipt.exception_count);
    DartPlantTargetReceipt detail{};
    detail.struct_size = sizeof(detail);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_target_receipt(handle, 0, &detail));
    EXPECT_TRUE(detail.exits_accounted && detail.all_known_returns_observed);
    EXPECT_EQ(2U, detail.physical_returns);
    EXPECT_EQ(1U, detail.unwinds);
    DartPlantSiteHits hits{};
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_return_site(handle, 0, 1, &hits));
    EXPECT_EQ(0x2104U, hits.pc);
    EXPECT_EQ(1U, hits.hits);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_observed_caller(handle, 0, 0, &hits));
    EXPECT_EQ(4U, hits.hits);
    dartplant_release_listener(single);
    EXPECT_TRUE(enter(1).original != nullptr);
    EXPECT_TRUE(leave().context != nullptr);
    EXPECT_EQ(DARTPLANT_OK, dartplant_hook_handle_get_semantic_coverage(handle, &receipt));
    EXPECT_EQ(1U, receipt.target_hits[1]);
    EXPECT_EQ(4U, receipt.leave_count);
    EXPECT_TRUE(dartplant_hook_handle_is_idle(handle));
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    dartplant_release_hook_handle(handle);
}

TEST_CASE(HookPlanRejectsIncompatibleExecutionBindingWithoutSilentlyDroppingCallbacks) {
    PlanFixture fixture({0, 0, 0, 0});
    fixture.Build();
    fixture.ExistingTargets();
    DartPlantListener* prior = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(fixture.hooks[0], fixture.plan->entries[0].get(),
                                             fixture.options, 0, &prior, {}, 0, 1234));
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
    EXPECT_EQ(1U, PlanSnapshot(fixture.hooks[0]));
    dartplant_release_listener(prior);
}

TEST_CASE(SuspendableArtifactRequiresMatchingLiveFunction) {
    PlanFixture fixture({0, 0, 0, 0}, 1);
    auto& group = dartplant::RuntimeIsolateGroup(fixture.runtime);
    group.artifact_snapshot_index = group.live_snapshot_index;
    auto& artifact = group.artifact_snapshot_index->functions.front();
    artifact.live = false;
    artifact.is_suspendable = true;
    artifact.code_identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    DartPlantMethodQuery query{
        sizeof(query), "package:fixture/main.dart", "Fixture", "add", "", DARTPLANT_ENTRY_DEFAULT};
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant_runtime_find_method(fixture.runtime, &query, &method));
    EXPECT_EQ(nullptr, method);
    group.live_snapshot_index->functions.front().is_suspendable = true;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(fixture.runtime, &query, &method));
    EXPECT_TRUE(method->function->is_suspendable);
    EXPECT_TRUE(method->function->code_target->HasProvenUniqueIdentity());
    dartplant_release_method(method);
    method = nullptr;
    group.live_snapshot_index.reset();
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant_runtime_find_method(fixture.runtime, &query, &method));
    EXPECT_EQ(nullptr, method);
}

TEST_CASE(HookPlanLiveAliasesPreserveUniqueArtifactEvidenceUntilAnotherFunctionAppears) {
    PlanFixture fixture({0, 0, 0, 0});
    auto& group = dartplant::RuntimeIsolateGroup(fixture.runtime);
    group.artifact_snapshot_index = group.live_snapshot_index;
    for (auto& entry : group.artifact_snapshot_index->functions) {
        entry.live = false;
        entry.code_identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
        entry.entry_alias_count = 1;
    }
    fixture.Build();
    const auto target = fixture.method->function->code_target;
    EXPECT_TRUE(target->HasProvenUniqueIdentity());
    EXPECT_EQ(4U, target->KnownAliasCount());
    EXPECT_EQ(1U, fixture.Receipt().physical_target_count);
    target->AddAlias({"other.dart", "Other", "other", "", DARTPLANT_ENTRY_DEFAULT});
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_SHARED_CODE_ENTRY,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
}

TEST_CASE(HookPlanRejectsWrongEntryAndReusedAddressWithAnotherOwnerEpoch) {
    PlanFixture fixture({0, 8, 0, 8});
    auto& group = dartplant::RuntimeIsolateGroup(fixture.runtime);
    auto& records = group.live_snapshot_index->functions;
    const auto original = records[0];
    records[0].runtime_entry = records[1].runtime_entry;
    records[0].code_entry = records[1].code_entry;
    records[0].code_size = records[1].code_size;
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH,
              dartplant_runtime_build_hook_plan(fixture.runtime, fixture.method, 1, &fixture.plan));
    EXPECT_EQ(nullptr, fixture.plan);
    records[0] = original;
    fixture.Build();
    const auto owner = fixture.method->function->owner;
    group.image_set.BindOwnerEpochs(owner.engine_incarnation_epoch,
                                    owner.isolate_group_incarnation_epoch + 1);
    EXPECT_EQ(owner.runtime_generation, fixture.runtime->generation->load());
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    EXPECT_EQ(nullptr, handle);
}

namespace {

struct FakeReceiverTypeVmState : FakeVmState {
    void (*before_capability_proof)(void*, const DartPlantVmCapabilityEvidence*) = nullptr;
    void* capability_observer = nullptr;
    int receiver_subtype_proofs = 0;
    DartPlantStatus receiver_subtype_status = DARTPLANT_OK;
    DartPlantReceiverSubtypeInfo receiver_subtype_info{sizeof(DartPlantReceiverSubtypeInfo), 521, 1,
                                                       1};
    int receiver_type_proofs = 0;
    DartPlantStatus receiver_type_status = DARTPLANT_OK;
    DartPlantReceiverTypeInfo receiver_type_info{sizeof(DartPlantReceiverTypeInfo), 513, 2, 1};
    void* observed_receiver_roots = nullptr;
    uint32_t observed_receiver_root_index = UINT32_MAX;
    uint64_t observed_receiver_raw = 0;
    uint64_t observed_expected_type_raw = 0;
};

DartPlantStatus FakeProveReceiverType(void* user_data, const DartPlantIsolateIdentity*,
                                      void* receiver_roots, uint32_t receiver_root_index,
                                      void* expected_type_handle,
                                      DartPlantReceiverTypeInfo* out_info) {
    auto* state = static_cast<FakeReceiverTypeVmState*>(static_cast<FakeVmState*>(user_data));
    auto* roots = static_cast<FakeGeneratedRootLease*>(receiver_roots);
    if (roots == nullptr || expected_type_handle == nullptr || out_info == nullptr ||
        receiver_root_index >= roots->values.size()) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    ++state->receiver_type_proofs;
    state->observed_receiver_roots = receiver_roots;
    state->observed_receiver_root_index = receiver_root_index;
    state->observed_receiver_raw = roots->values[receiver_root_index];
    state->observed_expected_type_raw = static_cast<FakeVmObject*>(expected_type_handle)->raw;
    // A failing backend may already have written part of its output. Neither
    // bridge may publish that evidence to its caller.
    *out_info = state->receiver_type_info;
    return state->receiver_type_status;
}

DartPlantStatus FakeProveReceiverSubtype(void* user_data, const DartPlantIsolateIdentity*,
                                         void* receiver_roots, uint32_t receiver_root_index,
                                         void* expected_type_handle,
                                         DartPlantReceiverSubtypeInfo* out_info) {
    auto* state = static_cast<FakeReceiverTypeVmState*>(static_cast<FakeVmState*>(user_data));
    auto* roots = static_cast<FakeGeneratedRootLease*>(receiver_roots);
    if (roots == nullptr || expected_type_handle == nullptr || out_info == nullptr ||
        receiver_root_index >= roots->values.size())
        return DARTPLANT_INVALID_ARGUMENT;
    ++state->receiver_subtype_proofs;
    state->observed_receiver_roots = receiver_roots;
    state->observed_receiver_root_index = receiver_root_index;
    state->observed_receiver_raw = roots->values[receiver_root_index];
    state->observed_expected_type_raw = static_cast<FakeVmObject*>(expected_type_handle)->raw;
    *out_info = state->receiver_subtype_info;
    return state->receiver_subtype_status;
}

DartPlantVmAdapterCallbacks ReceiverTypeCallbacks() {
    return {
        .struct_size = sizeof(DartPlantVmAdapterCallbacks),
        .adapter_version = 5,
        .enter_isolate = FakeEnter,
        .leave_isolate = FakeLeave,
        .enter_scope = FakeEnterScope,
        .leave_scope = FakeLeaveScope,
        .retain_object = FakeRetain,
        .release_object = FakeRelease,
        .object_kind = FakeKind,
        .object_to_raw = FakeRaw,
        .object_is_alive = FakeAlive,
        .pin_generated_roots = FakePinGeneratedRoots,
        .generated_root_get = FakeGeneratedRootGet,
        .generated_root_set = FakeGeneratedRootSet,
        .unpin_generated_roots = FakeUnpinGeneratedRoots,
        .enter_generated_to_native = FakeEnterGeneratedToNative,
        .leave_native_to_generated = FakeLeaveNativeToGenerated,
        .read_active_exception = nullptr,
        .read_active_stacktrace = nullptr,
        .read_type_arguments_element = nullptr,
        .prove_capability = FakeProveCapability,
        .begin_live_heap_observation = FakeBeginLiveHeapObservation,
        .end_live_heap_observation = FakeEndLiveHeapObservation,
        .prove_receiver_type = FakeProveReceiverType,
        .prove_receiver_subtype = FakeProveReceiverSubtype,
    };
}

DartPlantReceiverTypeInfo DirtyReceiverTypeInfo() {
    return {sizeof(DartPlantReceiverTypeInfo), 0xf00d, 0xbeef, 1};
}

void ExpectReceiverTypeInfoCleared(const DartPlantReceiverTypeInfo& info) {
    EXPECT_EQ(sizeof(info), info.struct_size);
    EXPECT_EQ(0U, info.class_id);
    EXPECT_EQ(0U, info.type_parameter_count);
    EXPECT_EQ(0U, info.exact_match);
}

DartPlantReceiverTypeProof DirtyReceiverTypeProof() {
    return {sizeof(DartPlantReceiverTypeProof), 11, 12, 13, 14, 15, 513, 2, 1};
}

void ExpectReceiverTypeProofCleared(const DartPlantReceiverTypeProof& proof) {
    EXPECT_EQ(sizeof(proof), proof.struct_size);
    EXPECT_EQ(0ULL, proof.runtime_generation);
    EXPECT_EQ(0ULL, proof.engine_incarnation_epoch);
    EXPECT_EQ(0ULL, proof.isolate_group_incarnation_epoch);
    EXPECT_EQ(0ULL, proof.image_id);
    EXPECT_EQ(0ULL, proof.image_incarnation_epoch);
    EXPECT_EQ(0U, proof.class_id);
    EXPECT_EQ(0U, proof.type_parameter_count);
    EXPECT_EQ(0U, proof.exact_match);
}

struct ReceiverTypeBridgeFixture {
    FakeReceiverTypeVmState state;
    DartPlantVmAdapter* adapter = nullptr;
    DartPlantIsolateIdentity isolate{41, 42, 43};
    DartPlantObjectHandle* expected_type = nullptr;
    void* roots = nullptr;
    void* observation = nullptr;
    bool scope_entered = false;
    bool transition_active = false;
    DartPlantGeneratedTransitionFrame frame{
        .struct_size = sizeof(DartPlantGeneratedTransitionFrame),
        .flags = DARTPLANT_GENERATED_TRANSITION_SYNTHETIC_EXIT_FRAME,
        .thread = 0x1000,
        .dart_sp = 0x2000,
        .exit_frame = 0x1ff0,
        .caller_fp = 0x3000,
        .caller_lr = 0x4000,
    };

    explicit ReceiverTypeBridgeFixture(
        DartPlantVmAdapterCallbacks callbacks = ReceiverTypeCallbacks()) {
        EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(
                                    &callbacks, static_cast<FakeVmState*>(&state), &adapter));
        EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));
        const uint64_t values[] = {0x701, 0x101};
        EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterPinGeneratedRoots(adapter, values, 2, &roots));
        EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterEnterGeneratedToNative(adapter, &frame, roots));
        transition_active = true;
        EnterScope();
        EXPECT_EQ(DARTPLANT_OK,
                  dartplant_object_retain(adapter, 0x901, DARTPLANT_OBJECT_STRONG, &expected_type));
    }

    void EnterScope() {
        EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(adapter));
        scope_entered = true;
    }

    void LeaveScope() {
        EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(adapter));
        scope_entered = false;
    }

    void LeaveTransition() {
        EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterLeaveNativeToGenerated(adapter, &frame, roots));
        transition_active = false;
    }

    DartPlantStatus Prove(DartPlantReceiverTypeInfo* info,
                          const DartPlantObjectHandle* type = nullptr) {
        return dartplant::VmAdapterProveReceiverType(adapter, roots, 1,
                                                     type == nullptr ? expected_type : type, info);
    }

    ~ReceiverTypeBridgeFixture() {
        if (observation != nullptr) {
            (void) dartplant::VmAdapterEndLiveHeapObservation(adapter, observation);
        }
        if (expected_type != nullptr && !expected_type->released) {
            (void) dartplant_object_release(expected_type);
        }
        if (scope_entered) (void) dartplant_vm_leave_scope(adapter);
        if (transition_active) {
            (void) dartplant::VmAdapterLeaveNativeToGenerated(adapter, &frame, roots);
        }
        std::array<uint64_t, 2> refreshed{};
        if (roots != nullptr) {
            (void) dartplant::VmAdapterUnpinGeneratedRoots(adapter, roots, refreshed.data(),
                                                           refreshed.size());
        }
        (void) dartplant_vm_adapter_detach_isolate(adapter, &isolate);
        (void) dartplant_vm_adapter_destroy(adapter);
    }
};

struct ReceiverTypeInvocationFixture {
    PlanFixture resident{{0, 0, 0, 0}, 1};
    ReceiverTypeBridgeFixture vm;
    DartPlantHook hook;
    dartplant::abi::DartCallLayout layout;
    DartPlantArm64Context context{};
    DartPlantInvocation invocation;

    ReceiverTypeInvocationFixture() {
        resident.method->function->isolate_group_identity = vm.isolate.isolate_group;
        layout.parameters.resize(1);
        auto& parameter = layout.parameters[0];
        parameter.representation = dartplant::abi::DartAbiRepresentation::kTagged;
        parameter.location.count = 1;
        parameter.location.locations[0] = {
            .kind = dartplant::abi::DartAbiLocationKind::kGpRegister,
            .register_index = 3,
        };
        context.x[3] = 0x101;
        invocation.hook = &hook;
        invocation.requested_method = resident.method;
        invocation.code_target = resident.method->function->code_target;
        invocation.profile = &resident.runtime->profile.profile;
        invocation.call_layout = &layout;
        invocation.context = &context;
        invocation.runtime_generation = resident.runtime->generation;
        invocation.expected_runtime_generation = resident.method->expected_runtime_generation;
        invocation.vm_adapter = vm.adapter;
        invocation.vm_scope_entered = true;
        invocation.generated_vm_bridge_active = true;
        invocation.generated_root_lease = vm.roots;
        invocation.generated_root_accesses.push_back({parameter.location.locations[0], 1, false});
    }

    DartPlantStatus Prove(DartPlantReceiverTypeProof* proof, uint32_t argument_index = 0) {
        return dartplant_runtime_prove_receiver_type(resident.runtime, &invocation, argument_index,
                                                     vm.expected_type, proof);
    }

    void ExpectRejected(DartPlantStatus expected, uint32_t argument_index = 0) {
        const auto before = vm.state.receiver_type_proofs;
        auto proof = DirtyReceiverTypeProof();
        EXPECT_EQ(expected, Prove(&proof, argument_index));
        ExpectReceiverTypeProofCleared(proof);
        EXPECT_EQ(before, vm.state.receiver_type_proofs);
    }
};

}  // namespace

TEST_CASE(VmReceiverTypeProofUsesCurrentRootSlotsAndPreservesNativeComparison) {
    ReceiverTypeBridgeFixture fixture;
    // Model relocation of both operands after the invocation context was
    // captured. The backend must observe the lease and strong handle targets.
    static_cast<FakeGeneratedRootLease*>(fixture.roots)->values[1] = 0x301;
    static_cast<FakeVmObject*>(fixture.expected_type->backend_handle)->raw = 0xa01;
    auto info = DirtyReceiverTypeInfo();
    EXPECT_EQ(DARTPLANT_OK, fixture.Prove(&info));
    EXPECT_EQ(513U, info.class_id);
    EXPECT_EQ(2U, info.type_parameter_count);
    EXPECT_EQ(1U, info.exact_match);
    EXPECT_EQ(fixture.roots, fixture.state.observed_receiver_roots);
    EXPECT_EQ(1U, fixture.state.observed_receiver_root_index);
    EXPECT_EQ(0x301ULL, fixture.state.observed_receiver_raw);
    EXPECT_EQ(0xa01ULL, fixture.state.observed_expected_type_raw);

    fixture.state.receiver_type_info = {sizeof(info), 517, 3, 0};
    EXPECT_EQ(DARTPLANT_OK, fixture.Prove(&info));
    EXPECT_EQ(517U, info.class_id);
    EXPECT_EQ(3U, info.type_parameter_count);
    EXPECT_EQ(0U, info.exact_match);
    EXPECT_EQ(2, fixture.state.receiver_type_proofs);
    EXPECT_EQ(1, fixture.state.retains);
}

TEST_CASE(VmReceiverTypeProofRejectsMissingScopeWrongThreadAndActiveObservation) {
    ReceiverTypeBridgeFixture fixture;
    auto info = DirtyReceiverTypeInfo();
    fixture.LeaveScope();
    EXPECT_EQ(DARTPLANT_VM_SCOPE_REQUIRED, fixture.Prove(&info));
    ExpectReceiverTypeInfoCleared(info);
    fixture.EnterScope();

    DartPlantStatus foreign_status = DARTPLANT_OK;
    info = DirtyReceiverTypeInfo();
    std::thread foreign([&] { foreign_status = fixture.Prove(&info); });
    foreign.join();
    EXPECT_EQ(DARTPLANT_VM_THREAD_MISMATCH, foreign_status);
    ExpectReceiverTypeInfoCleared(info);

    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterBeginLiveHeapObservation(
                                fixture.adapter, fixture.frame.thread, &fixture.observation));
    info = DirtyReceiverTypeInfo();
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, fixture.Prove(&info));
    ExpectReceiverTypeInfoCleared(info);
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::VmAdapterEndLiveHeapObservation(fixture.adapter, fixture.observation));
    fixture.observation = nullptr;

    fixture.LeaveScope();
    fixture.LeaveTransition();
    fixture.EnterScope();
    info = DirtyReceiverTypeInfo();
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, fixture.Prove(&info));
    ExpectReceiverTypeInfoCleared(info);
    EXPECT_EQ(0, fixture.state.receiver_type_proofs);
}

TEST_CASE(VmReceiverTypeProofRejectsForeignWeakReleasedAndStaleTypeHandles) {
    ReceiverTypeBridgeFixture fixture;
    ReceiverTypeBridgeFixture foreign;
    auto info = DirtyReceiverTypeInfo();
    EXPECT_EQ(DARTPLANT_OBJECT_HANDLE_INVALID, fixture.Prove(&info, foreign.expected_type));
    ExpectReceiverTypeInfoCleared(info);

    DartPlantObjectHandle* weak = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_object_retain(fixture.adapter, 0x901, DARTPLANT_OBJECT_WEAK, &weak));
    info = DirtyReceiverTypeInfo();
    EXPECT_EQ(DARTPLANT_OBJECT_HANDLE_INVALID, fixture.Prove(&info, weak));
    ExpectReceiverTypeInfoCleared(info);
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(weak));

    auto stale = *fixture.expected_type;
    ++stale.isolate.generation;
    info = DirtyReceiverTypeInfo();
    EXPECT_EQ(DARTPLANT_VM_ISOLATE_MISMATCH, fixture.Prove(&info, &stale));
    ExpectReceiverTypeInfoCleared(info);
    stale = *fixture.expected_type;
    ++stale.adapter_version;
    info = DirtyReceiverTypeInfo();
    EXPECT_EQ(DARTPLANT_OBJECT_HANDLE_INVALID, fixture.Prove(&info, &stale));
    ExpectReceiverTypeInfoCleared(info);

    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(fixture.expected_type));
    info = DirtyReceiverTypeInfo();
    EXPECT_EQ(DARTPLANT_OBJECT_HANDLE_INVALID, fixture.Prove(&info));
    ExpectReceiverTypeInfoCleared(info);
    EXPECT_EQ(0, fixture.state.receiver_type_proofs);
}

TEST_CASE(VmReceiverTypeProofClearsBackendErrorsAndMalformedEvidence) {
    ReceiverTypeBridgeFixture fixture;
    fixture.state.receiver_type_status = DARTPLANT_UNSUPPORTED_ABI;
    auto info = DirtyReceiverTypeInfo();
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, fixture.Prove(&info));
    ExpectReceiverTypeInfoCleared(info);
    fixture.state.receiver_type_status = DARTPLANT_OK;
    const DartPlantReceiverTypeInfo malformed[] = {
        {sizeof(info) - 1, 513, 2, 1},
        {sizeof(info), 0, 2, 1},
        {sizeof(info), 513, 2, 2},
    };
    for (const auto& result : malformed) {
        fixture.state.receiver_type_info = result;
        info = DirtyReceiverTypeInfo();
        EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, fixture.Prove(&info));
        ExpectReceiverTypeInfoCleared(info);
    }
    EXPECT_EQ(4, fixture.state.receiver_type_proofs);
}

TEST_CASE(VmReceiverTypeProofDoesNotReadBeyondOldV5CallbackPrefix) {
    for (const bool old_prefix : {false, true}) {
        auto callbacks = ReceiverTypeCallbacks();
        if (old_prefix) {
            callbacks.struct_size = offsetof(DartPlantVmAdapterCallbacks, prove_receiver_type);
        } else {
            callbacks.prove_receiver_type = nullptr;
        }
        ReceiverTypeBridgeFixture fixture(callbacks);
        auto info = DirtyReceiverTypeInfo();
        EXPECT_EQ(DARTPLANT_VM_BRIDGE_UNAVAILABLE, fixture.Prove(&info));
        ExpectReceiverTypeInfoCleared(info);
        EXPECT_EQ(0, fixture.state.receiver_type_proofs);
    }
}

TEST_CASE(RuntimeReceiverTypeProofBindsCompleteOwnerAndReadsRelocatedRoot) {
    ReceiverTypeInvocationFixture fixture;
    static_cast<FakeGeneratedRootLease*>(fixture.vm.roots)->values[1] = 0x501;
    auto proof = DirtyReceiverTypeProof();
    EXPECT_EQ(DARTPLANT_OK, fixture.Prove(&proof));
    const auto owner = fixture.resident.method->function->owner;
    EXPECT_EQ(owner.runtime_generation, proof.runtime_generation);
    EXPECT_EQ(owner.engine_incarnation_epoch, proof.engine_incarnation_epoch);
    EXPECT_EQ(owner.isolate_group_incarnation_epoch, proof.isolate_group_incarnation_epoch);
    EXPECT_EQ(owner.image_id, proof.image_id);
    EXPECT_EQ(owner.image_incarnation_epoch, proof.image_incarnation_epoch);
    EXPECT_TRUE(proof.engine_incarnation_epoch != 0);
    EXPECT_TRUE(proof.isolate_group_incarnation_epoch != 0);
    EXPECT_TRUE(proof.image_incarnation_epoch != 0);
    EXPECT_EQ(513U, proof.class_id);
    EXPECT_EQ(2U, proof.type_parameter_count);
    EXPECT_EQ(1U, proof.exact_match);
    EXPECT_EQ(1U, fixture.vm.state.observed_receiver_root_index);
    EXPECT_EQ(0x501ULL, fixture.vm.state.observed_receiver_raw);
    EXPECT_EQ(0x101ULL, fixture.context.x[3]);

    fixture.vm.state.receiver_type_info = {sizeof(DartPlantReceiverTypeInfo), 519, 1, 0};
    EXPECT_EQ(DARTPLANT_OK, fixture.Prove(&proof));
    EXPECT_EQ(519U, proof.class_id);
    EXPECT_EQ(1U, proof.type_parameter_count);
    EXPECT_EQ(0U, proof.exact_match);
    EXPECT_FALSE(fixture.invocation.skip_original);
    EXPECT_FALSE(fixture.invocation.call_original);
    EXPECT_FALSE(fixture.invocation.original_called);
}

TEST_CASE(RuntimeReceiverTypeProofRejectsStaleImageAtTheSameVirtualAddress) {
    ReceiverTypeInvocationFixture fixture;
    auto& images = dartplant::RuntimeIsolateGroup(fixture.resident.runtime).image_set;
    const auto original = *images.Root();
    auto snapshot = original.snapshot;
    snapshot.snapshot_hash += "-replacement";
    dartplant::RuntimeImageSet replacement;
    EXPECT_TRUE(replacement.SetRoot(original.module, snapshot, original.runtime_generation));
    replacement.BindOwnerEpochs(original.engine_incarnation_epoch,
                                original.isolate_group_incarnation_epoch);
    EXPECT_TRUE(replacement.ReconcileOwnershipFrom(images));
    replacement.ActivateAll();
    EXPECT_EQ(original.id, replacement.Root()->id);
    EXPECT_EQ(original.snapshot.isolate_instructions_runtime,
              replacement.Root()->snapshot.isolate_instructions_runtime);
    EXPECT_TRUE(original.incarnation_epoch != replacement.Root()->incarnation_epoch);
    images = std::move(replacement);
    fixture.ExpectRejected(DARTPLANT_RUNTIME_NOT_READY);
}

TEST_CASE(RuntimeReceiverTypeProofRejectsDrainingIncompleteAndForeignOwners) {
    ReceiverTypeInvocationFixture fixture;
    auto& images = dartplant::RuntimeIsolateGroup(fixture.resident.runtime).image_set;
    auto& function = *fixture.resident.method->function;
    const auto owner = function.owner;
    EXPECT_TRUE(images.BeginDrain(owner.image_id, owner.image_incarnation_epoch));
    fixture.ExpectRejected(DARTPLANT_RUNTIME_NOT_READY);
    images.ActivateAll();

    images.BindOwnerEpochs(0, 0);
    function.owner = images.Root()->OwnerIdentity();
    function.code_target->owner = function.owner;
    fixture.ExpectRejected(DARTPLANT_RUNTIME_NOT_READY);
    images.BindOwnerEpochs(owner.engine_incarnation_epoch, owner.isolate_group_incarnation_epoch);
    function.owner = owner;
    function.code_target->owner = owner;

    ++function.isolate_group_identity;
    fixture.ExpectRejected(DARTPLANT_VM_ISOLATE_MISMATCH);
    --function.isolate_group_identity;
    ++function.code_target->owner.image_incarnation_epoch;
    fixture.ExpectRejected(DARTPLANT_RUNTIME_NOT_READY);
    function.code_target->owner = owner;

    fixture.invocation.runtime_generation =
        std::make_shared<std::atomic_uint64_t>(owner.runtime_generation);
    fixture.ExpectRejected(DARTPLANT_RUNTIME_NOT_READY);
    fixture.invocation.runtime_generation = fixture.resident.runtime->generation;
    fixture.resident.runtime->generation->fetch_add(1, std::memory_order_acq_rel);
    fixture.ExpectRejected(DARTPLANT_RUNTIME_NOT_READY);
}

TEST_CASE(RuntimeReceiverTypeProofRequiresEnterVerifiedTaggedAbiAndArgumentRoot) {
    ReceiverTypeInvocationFixture fixture;
    for (const auto phase : {DARTPLANT_INVOCATION_LEAVE, DARTPLANT_INVOCATION_EXCEPTION}) {
        fixture.invocation.phase = phase;
        fixture.ExpectRejected(DARTPLANT_INVALID_INVOCATION_PHASE);
    }
    fixture.invocation.phase = DARTPLANT_INVOCATION_ENTER;
    fixture.invocation.call_layout = nullptr;
    fixture.ExpectRejected(DARTPLANT_UNSUPPORTED_ABI);
    fixture.invocation.call_layout = &fixture.layout;
    fixture.layout.parameters[0].representation =
        dartplant::abi::DartAbiRepresentation::kUnboxedInt64;
    fixture.ExpectRejected(DARTPLANT_UNSUPPORTED_ABI);
    fixture.layout.parameters[0].representation = dartplant::abi::DartAbiRepresentation::kTagged;
    fixture.ExpectRejected(DARTPLANT_UNSUPPORTED_ABI, 1);

    fixture.invocation.vm_scope_entered = false;
    fixture.ExpectRejected(DARTPLANT_VM_BRIDGE_UNAVAILABLE);
    fixture.invocation.vm_scope_entered = true;
    fixture.invocation.generated_vm_bridge_active = false;
    fixture.ExpectRejected(DARTPLANT_VM_BRIDGE_UNAVAILABLE);
    fixture.invocation.generated_vm_bridge_active = true;
    fixture.invocation.generated_root_accesses[0].is_result = true;
    fixture.ExpectRejected(DARTPLANT_VM_BRIDGE_UNAVAILABLE);
    fixture.invocation.generated_root_accesses.clear();
    fixture.ExpectRejected(DARTPLANT_VM_BRIDGE_UNAVAILABLE);
}

TEST_CASE(RuntimeReceiverTypeProofSuppressesAmbiguousCodeAndClearsNativeFailure) {
    ReceiverTypeInvocationFixture fixture;
    fixture.invocation.identity_ambiguous = true;
    fixture.ExpectRejected(DARTPLANT_SHARED_CODE_ENTRY);
    fixture.invocation.identity_ambiguous = false;
    fixture.vm.state.receiver_type_status = DARTPLANT_UNSUPPORTED_ABI;
    auto proof = DirtyReceiverTypeProof();
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, fixture.Prove(&proof));
    ExpectReceiverTypeProofCleared(proof);
    EXPECT_EQ(1, fixture.vm.state.receiver_type_proofs);
    fixture.vm.state.receiver_type_status = DARTPLANT_OK;
    fixture.invocation.code_target->AddAlias(
        {"package:fixture/main.dart", "Other", "shared", "", DARTPLANT_ENTRY_DEFAULT});
    fixture.ExpectRejected(DARTPLANT_SHARED_CODE_ENTRY);
}

namespace {
DartPlantReceiverSubtypeInfo DirtyReceiverSubtypeInfo() {
    return {sizeof(DartPlantReceiverSubtypeInfo), 0xf00d, 0xbeef, 1};
}

DartPlantReceiverSubtypeProof DirtyReceiverSubtypeProof() {
    return {sizeof(DartPlantReceiverSubtypeProof), 11, 12, 13, 14, 15, 521, 1, 1};
}

void ExpectReceiverSubtypeProofCleared(const DartPlantReceiverSubtypeProof& proof) {
    EXPECT_EQ(sizeof(proof), proof.struct_size);
    EXPECT_EQ(0ULL, proof.runtime_generation);
    EXPECT_EQ(0ULL, proof.engine_incarnation_epoch);
    EXPECT_EQ(0ULL, proof.isolate_group_incarnation_epoch);
    EXPECT_EQ(0ULL, proof.image_id);
    EXPECT_EQ(0ULL, proof.image_incarnation_epoch);
    EXPECT_EQ(0U, proof.class_id);
    EXPECT_EQ(0U, proof.type_parameter_count);
    EXPECT_EQ(0U, proof.is_subtype);
}
}  // namespace

TEST_CASE(VmReceiverSubtypeUsesRelocatedRootsAndAnIndependentComparison) {
    ReceiverTypeBridgeFixture fixture;
    static_cast<FakeGeneratedRootLease*>(fixture.roots)->values[1] = 0x501;
    static_cast<FakeVmObject*>(fixture.expected_type->backend_handle)->raw = 0xb01;
    auto info = DirtyReceiverSubtypeInfo();
    const auto prove = [&] {
        return dartplant::VmAdapterProveReceiverSubtype(fixture.adapter, fixture.roots, 1,
                                                        fixture.expected_type, &info);
    };
    EXPECT_EQ(DARTPLANT_OK, prove());
    EXPECT_EQ(521U, info.class_id);
    EXPECT_EQ(1U, info.is_subtype);
    EXPECT_EQ(0x501ULL, fixture.state.observed_receiver_raw);
    EXPECT_EQ(0xb01ULL, fixture.state.observed_expected_type_raw);
    EXPECT_EQ(1U, fixture.state.observed_receiver_root_index);
    fixture.state.receiver_subtype_info.is_subtype = 0;
    EXPECT_EQ(DARTPLANT_OK, prove());
    EXPECT_EQ(0U, info.is_subtype);
    EXPECT_EQ(2, fixture.state.receiver_subtype_proofs);
    EXPECT_EQ(0, fixture.state.receiver_type_proofs);
}

TEST_CASE(VmReceiverSubtypeClearsUnsupportedMalformedAndBusyEvidence) {
    ReceiverTypeBridgeFixture fixture;
    auto info = DirtyReceiverSubtypeInfo();
    const auto prove = [&] {
        info = DirtyReceiverSubtypeInfo();
        const auto status = dartplant::VmAdapterProveReceiverSubtype(
            fixture.adapter, fixture.roots, 1, fixture.expected_type, &info);
        EXPECT_EQ(sizeof(info), info.struct_size);
        EXPECT_EQ(0U, info.class_id);
        EXPECT_EQ(0U, info.type_parameter_count);
        EXPECT_EQ(0U, info.is_subtype);
        return status;
    };
    fixture.state.receiver_subtype_status = DARTPLANT_UNSUPPORTED_ABI;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, prove());
    fixture.state.receiver_subtype_status = DARTPLANT_OK;
    for (const DartPlantReceiverSubtypeInfo malformed :
         {DartPlantReceiverSubtypeInfo{0, 521, 1, 1},
          DartPlantReceiverSubtypeInfo{sizeof(info), 0, 1, 1},
          DartPlantReceiverSubtypeInfo{sizeof(info), 521, 1, 2}}) {
        fixture.state.receiver_subtype_info = malformed;
        EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, prove());
    }
    fixture.expected_type->strength = DARTPLANT_OBJECT_WEAK;
    EXPECT_EQ(DARTPLANT_OBJECT_HANDLE_INVALID, prove());
    fixture.expected_type->strength = DARTPLANT_OBJECT_STRONG;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterBeginLiveHeapObservation(fixture.adapter, 0x1000,
                                                                         &fixture.observation));
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, prove());
    EXPECT_EQ(4, fixture.state.receiver_subtype_proofs);
}

TEST_CASE(VmReceiverSubtypeKeepsExactOnlyAdapterPrefixCompatible) {
    auto callbacks = ReceiverTypeCallbacks();
    callbacks.struct_size = offsetof(DartPlantVmAdapterCallbacks, prove_receiver_subtype);
    ReceiverTypeBridgeFixture fixture(callbacks);
    auto info = DirtyReceiverSubtypeInfo();
    EXPECT_EQ(DARTPLANT_VM_BRIDGE_UNAVAILABLE,
              dartplant::VmAdapterProveReceiverSubtype(fixture.adapter, fixture.roots, 1,
                                                       fixture.expected_type, &info));
    EXPECT_EQ(0U, info.class_id);
    EXPECT_EQ(0U, info.is_subtype);
    auto exact = DirtyReceiverTypeInfo();
    EXPECT_EQ(DARTPLANT_OK, fixture.Prove(&exact));
    EXPECT_EQ(1U, exact.exact_match);
    EXPECT_EQ(0, fixture.state.receiver_subtype_proofs);
}

TEST_CASE(RuntimeReceiverSubtypePublishesFullOwnerAndDoesNotAuthorizeDispatch) {
    ReceiverTypeInvocationFixture fixture;
    auto proof = DirtyReceiverSubtypeProof();
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_prove_receiver_subtype(
                                fixture.resident.runtime, &fixture.invocation, 0,
                                fixture.vm.expected_type, &proof));
    const auto& owner = fixture.resident.method->function->owner;
    EXPECT_EQ(owner.runtime_generation, proof.runtime_generation);
    EXPECT_EQ(owner.engine_incarnation_epoch, proof.engine_incarnation_epoch);
    EXPECT_EQ(owner.isolate_group_incarnation_epoch, proof.isolate_group_incarnation_epoch);
    EXPECT_EQ(owner.image_id, proof.image_id);
    EXPECT_EQ(owner.image_incarnation_epoch, proof.image_incarnation_epoch);
    EXPECT_EQ(521U, proof.class_id);
    EXPECT_EQ(1U, proof.type_parameter_count);
    EXPECT_EQ(1U, proof.is_subtype);
    EXPECT_FALSE(fixture.invocation.skip_original);
    EXPECT_FALSE(fixture.invocation.call_original);
    EXPECT_FALSE(fixture.invocation.original_called);
    EXPECT_EQ(0, fixture.vm.state.receiver_type_proofs);
}

TEST_CASE(RuntimeReceiverSubtypeRejectsStaleOwnersAmbiguousAndMissingRootEvidence) {
    ReceiverTypeInvocationFixture fixture;
    const auto rejected = [&](DartPlantStatus expected) {
        const auto before = fixture.vm.state.receiver_subtype_proofs;
        auto proof = DirtyReceiverSubtypeProof();
        EXPECT_EQ(expected, dartplant_runtime_prove_receiver_subtype(
                                fixture.resident.runtime, &fixture.invocation, 0,
                                fixture.vm.expected_type, &proof));
        ExpectReceiverSubtypeProofCleared(proof);
        EXPECT_EQ(before, fixture.vm.state.receiver_subtype_proofs);
    };
    fixture.invocation.phase = DARTPLANT_INVOCATION_LEAVE;
    rejected(DARTPLANT_INVALID_INVOCATION_PHASE);
    fixture.invocation.phase = DARTPLANT_INVOCATION_ENTER;
    fixture.invocation.identity_ambiguous = true;
    rejected(DARTPLANT_SHARED_CODE_ENTRY);
    fixture.invocation.identity_ambiguous = false;
    fixture.invocation.generated_root_accesses[0].is_result = true;
    rejected(DARTPLANT_VM_BRIDGE_UNAVAILABLE);
    fixture.invocation.generated_root_accesses[0].is_result = false;
    ++fixture.resident.method->function->isolate_group_identity;
    rejected(DARTPLANT_VM_ISOLATE_MISMATCH);
    --fixture.resident.method->function->isolate_group_identity;
    fixture.resident.runtime->generation->fetch_add(1, std::memory_order_acq_rel);
    rejected(DARTPLANT_RUNTIME_NOT_READY);
}

namespace {

struct DispatchRelationFixture {
    using Proof = std::unique_ptr<DartPlantDispatchRelationProof,
                                  decltype(&dartplant_release_dispatch_relation_proof)>;
    DirectCallerDiscoveryFixture directory{true, 3};
    ReceiverTypeBridgeFixture vm{Callbacks()};
    std::array<DartPlantMethod*, 3> methods{};
    DartPlantHook hook;
    dartplant::abi::DartCallLayout layout;
    DartPlantArm64Context context{};
    DartPlantInvocation invocation;
    std::vector<Proof> proofs;
    DartPlantHookPlan* target_set = nullptr;
    std::vector<DartPlantHook*> physical_hooks;
    std::vector<DartPlantHookHandle*> installed_handles;
    DartPlantHookOptions options{
        sizeof(DartPlantHookOptions), 0, PlanCallback, nullptr, nullptr, nullptr};
    size_t override_index = 0;
    size_t caller_index = 0;
    size_t other_caller_index = 0;

    DispatchRelationFixture() {
        auto& index = Index();
        const auto& profile = Profile();
        index.vm_profile_version = profile.live_vm.profile_version;
        index.live_index_abi_key = dartplant::vm_abi::BuildCapabilityAbiKey(
            profile, dartplant::vm_abi::kCapabilityLiveFunctionIndexLayout);
        index.function_type_abi_key = dartplant::vm_abi::BuildCapabilityAbiKey(
            profile, dartplant::vm_abi::kCapabilityFunctionTypeLayout);
        override_index = directory.AddCaller(8, 8, "override");
        auto unchecked_override = index.functions[override_index];
        unchecked_override.entry_kind = DARTPLANT_ENTRY_UNCHECKED;
        index.functions.push_back(std::move(unchecked_override));
        caller_index = directory.AddCaller(16, 4, "invoke");
        other_caller_index = directory.AddCaller(24, 4, "otherInvoke");
        directory.code[16] = 0xd63f00e0;  // BLR x7.
        directory.code[17] = 0xd63f0100;  // A second observed site, BLR x8.
        directory.code[24] = 0xd63f0000;  // BLR x0.
        for (auto& function : index.functions) {
            function.function_kind = profile.function_kind.regular;
            function.code_identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
        }
        AddSemantic(index.functions[0]);
        AddSemantic(index.functions[override_index]);
        directory.RefreshFingerprints();
        auto& group = dartplant::RuntimeIsolateGroup(Runtime());
        group.isolate_group_identity = vm.isolate.isolate_group;
        group.live_vm_context->isolate_group = vm.isolate.isolate_group;
        for (size_t i = 0; i < methods.size(); ++i) {
            const DartPlantMethodQuery query{
                sizeof(query),
                "package:fixture/main.dart",
                "Fixture",
                i == 1 ? "override" : "add",
                "",
                i == 2 ? DARTPLANT_ENTRY_UNCHECKED : DARTPLANT_ENTRY_DEFAULT};
            EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_find_method(Runtime(), &query, &methods[i]));
        }
        layout.dart_sp_register = 15;
        layout.vm_call_profile = layout.vm_object_profile = &profile;
        layout.vm_semantic_observation_receipt = true;
        layout.parameters.resize(1);
        auto& parameter = layout.parameters[0];
        parameter.representation = dartplant::abi::DartAbiRepresentation::kTagged;
        parameter.location.count = 1;
        parameter.location.locations[0] = {
            .kind = dartplant::abi::DartAbiLocationKind::kGpRegister,
            .register_index = 3,
        };
        context.x[3] = 0x101;
        context.x[profile.live_vm.thr_register] = vm.frame.thread;
        invocation.hook = &hook;
        invocation.profile = &Runtime()->profile.profile;
        invocation.call_layout = &layout;
        invocation.context = &context;
        invocation.runtime_generation = Runtime()->generation;
        invocation.expected_runtime_generation = methods[0]->expected_runtime_generation;
        invocation.vm_adapter = vm.adapter;
        invocation.vm_scope_entered = true;
        invocation.generated_vm_bridge_active = true;
        invocation.generated_root_lease = vm.roots;
        invocation.generated_root_accesses.push_back({parameter.location.locations[0], 1, false});
        Select();
    }

    ~DispatchRelationFixture() {
        vm.state.before_capability_proof = nullptr;
        g_fake_fail_unhook_enabled = false;
        // A failed assertion must not leave a TLS frame or a recovery handle
        // borrowing this fixture's VM callback state in the following test.
        dartplant_arm64_dispatch_exception_unwind(UINTPTR_MAX, UINTPTR_MAX);
        for (auto* handle : installed_handles) {
            (void) dartplant_unhook_handle(handle);
            dartplant_release_hook_handle(handle);
        }
        for (auto* physical : physical_hooks) {
            if (physical != nullptr) {
                (void) dartplant_unhook(physical);
                dartplant_release_hook(physical);
            }
        }
        dartplant_release_hook_plan(target_set);
        proofs.clear();
        for (auto* method : methods) dartplant_release_method(method);
    }

    DartPlantRuntime* Runtime() { return directory.fixture.runtime; }

    dartplant::SnapshotIndex& Index() {
        return *dartplant::RuntimeIsolateGroup(Runtime()).live_snapshot_index;
    }

    static const dartplant::RuntimeProfileRecord& Profile() {
        return *dartplant::FindRuntimeProfileByVersion(1);
    }

    static DartPlantVmAdapterCallbacks Callbacks() {
        auto callbacks = ReceiverTypeCallbacks();
        callbacks.prove_capability = [](void* data, const DartPlantIsolateIdentity* isolate,
                                        const DartPlantVmCapabilityEvidence* evidence,
                                        DartPlantVmCapabilityProof* proof) {
            auto* state = static_cast<FakeReceiverTypeVmState*>(static_cast<FakeVmState*>(data));
            if (state->before_capability_proof != nullptr)
                state->before_capability_proof(state->capability_observer, evidence);
            return FakeProveCapability(data, isolate, evidence, proof);
        };
        return callbacks;
    }

    void AddSemantic(const dartplant::SnapshotFunction& function) {
        dartplant::LiveFunctionSemanticSnapshot semantic;
        semantic.runtime_image_id = function.runtime_image_id;
        semantic.runtime_image_incarnation_epoch = function.runtime_image_incarnation_epoch;
        semantic.engine_incarnation_epoch = function.engine_incarnation_epoch;
        semantic.isolate_group_incarnation_epoch = function.isolate_group_incarnation_epoch;
        semantic.runtime_generation = function.runtime_generation;
        semantic.owner_class_id = function.owner_class_id;
        semantic.owner_function_index = function.owner_function_index;
        semantic.library_uri = function.library_uri;
        semantic.class_name = function.class_name;
        semantic.function_name = function.function_name;
        semantic.function_type_profile_version = Profile().live_vm.profile_version;
        semantic.function_type_abi_key = dartplant::vm_abi::BuildCapabilityAbiKey(
            Profile(), dartplant::vm_abi::kCapabilityFunctionTypeLayout);
        semantic.signature.struct_size = sizeof(semantic.signature);
        semantic.signature.parameter_count = 1;
        semantic.signature.implicit_parameter_count = 1;
        semantic.signature.fixed_parameter_count = 1;
        DartPlantDartParameterInfo receiver{};
        receiver.struct_size = sizeof(receiver);
        receiver.kind = DARTPLANT_DART_PARAMETER_IMPLICIT;
        receiver.type.struct_size = sizeof(receiver.type);
        receiver.type.kind = DARTPLANT_DART_TYPE_INTERFACE;
        semantic.parameters.push_back(receiver);
        Index().live_function_semantics.push_back(std::move(semantic));
    }

    void Select(size_t method = 0, size_t site = 16) {
        invocation.requested_method = methods[method];
        invocation.code_target = methods[method]->function->code_target;
        invocation.code_alias_snapshot = invocation.code_target->AliasSnapshot();
        invocation.entry_return_pc = reinterpret_cast<uintptr_t>(directory.code.data() + site + 1);
        invocation.entry_thread = vm.frame.thread;
        invocation.entry_context_tainted = false;
        invocation.phase = DARTPLANT_INVOCATION_ENTER;
        context.x[30] = invocation.entry_return_pc;
    }

    DartPlantStatus CaptureStatus(DartPlantDispatchRelationProof** proof, uint32_t receiver = 0,
                                  const DartPlantObjectHandle* type = nullptr) {
        return dartplant_runtime_capture_dispatch_relation(Runtime(), &invocation, receiver,
                                                           type ? type : vm.expected_type, proof);
    }

    DartPlantDispatchRelationProof* Capture(size_t method = 0, size_t site = 16) {
        Select(method, site);
        DartPlantDispatchRelationProof* proof = nullptr;
        EXPECT_EQ(DARTPLANT_OK, CaptureStatus(&proof));
        EXPECT_TRUE(proof != nullptr);
        proofs.emplace_back(proof, dartplant_release_dispatch_relation_proof);
        return proof;
    }

    void RejectCapture(uint32_t receiver = 0) {
        auto* proof = reinterpret_cast<DartPlantDispatchRelationProof*>(uintptr_t{1});
        EXPECT_TRUE(CaptureStatus(&proof, receiver) != DARTPLANT_OK);
        EXPECT_EQ(nullptr, proof);
        EXPECT_FALSE(invocation.skip_original);
        EXPECT_FALSE(invocation.original_called);
    }

    static DartPlantDispatchRelationInfo Info(const DartPlantDispatchRelationProof* proof) {
        DartPlantDispatchRelationInfo info{};
        info.struct_size = sizeof(info);
        EXPECT_EQ(DARTPLANT_OK, dartplant_dispatch_relation_proof_get_info(proof, &info));
        return info;
    }

    DartPlantStatus BuildStatus(DartPlantHookPlan** plan) {
        std::vector<const DartPlantDispatchRelationProof*> inputs;
        for (const auto& proof : proofs) inputs.push_back(proof.get());
        return dartplant_runtime_build_dispatch_target_set(Runtime(), inputs.data(), inputs.size(),
                                                           plan);
    }

    void Build() {
        EXPECT_EQ(nullptr, target_set);
        EXPECT_EQ(DARTPLANT_OK, BuildStatus(&target_set));
        EXPECT_TRUE(target_set != nullptr);
    }

    void ExistingTargets(size_t count = SIZE_MAX) {
        // Only the backend is synthetic. Members keep their retained live
        // Function/Code, immutable this semantics and normal VM capabilities.
        // No executable code is written or executed by these host fixtures.
        auto* host = new StrictPublicationHostState;
        const DartPlantHostApi api{
            .struct_size = sizeof(DartPlantHostApi),
            .version = DARTPLANT_HOST_API_VERSION,
            .user_data = host,
            .hook = [](void*, void* target, void* replacement,
                       void** backup) { return FakeHook(target, replacement, backup); },
            .unhook = [](void*, void* target) { return FakeFailUnhook(target); },
            .hook_with_publication = StrictSuccessfulPublicationHook,
        };
        dartplant::InstallHostApi(&api);
        vm.state.proof_capability_from_evidence = true;
        options.vm_adapter = vm.adapter;
        physical_hooks.resize(target_set->dispatch_physical_target_count);
        for (const auto& member : target_set->dispatch_members) {
            const auto& method = member->method;
            auto target = method->function->code_target;
            // Supply the compiler/VM uniqueness and transport observations
            // that a real adapter registers independently of the TargetSet.
            EXPECT_TRUE(
                target->MergeEvidence(target->code_size, 0, 1, DARTPLANT_CODE_IDENTITY_UNIQUE));
            dartplant::RuntimeAbiEvidenceEntry evidence;
            evidence.identity = method->function->identity;
            evidence.image_id = method->function->image_id;
            evidence.owner = method->function->owner;
            evidence.code_target = target->entry;
            evidence.generation = method->expected_runtime_generation;
            evidence.formal_parameter_count = 1;
            evidence.layout_status = dartplant::abi::DartCallLayoutStatus::kOk;
            evidence.call_layout = std::make_shared<dartplant::abi::DartCallLayout>(layout);
            dartplant::RuntimeIsolateGroup(Runtime()).abi_evidence.push_back(std::move(evidence));
            const auto index = member->physical_target_index;
            if (index >= count || physical_hooks[index] != nullptr) continue;
            void* backup = nullptr;
            EXPECT_EQ(DARTPLANT_OK,
                      dartplant::InstallHook(target, reinterpret_cast<void*>(Replacement), &backup,
                                             &physical_hooks[index]));
            auto* physical = physical_hooks[index];
            physical->has_method = true;
            physical->method_storage = std::make_unique<DartPlantMethod>(*method);
            physical->profile = Runtime()->profile.profile;
            physical->runtime_generation = Runtime()->generation;
            physical->expected_runtime_generation = method->expected_runtime_generation;
        }
    }

    DartPlantStatus Install(DartPlantHookHandle** handle) {
        const auto status = dartplant_runtime_install_hook_plan(
            Runtime(), target_set, &options, DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, handle);
        if (*handle != nullptr) installed_handles.push_back(*handle);
        return status;
    }

    void ReleaseHandle(DartPlantHookHandle* handle) {
        std::erase(installed_handles, handle);
        dartplant_release_hook_handle(handle);
    }

    DartPlantDispatchTargetSetReceipt Receipt() const {
        DartPlantDispatchTargetSetReceipt receipt{};
        receipt.struct_size = sizeof(receipt);
        EXPECT_EQ(DARTPLANT_OK,
                  dartplant_hook_plan_get_dispatch_target_set_receipt(target_set, &receipt));
        return receipt;
    }

    static DartPlantDispatchTargetSetReceipt Receipt(const DartPlantHookHandle* handle) {
        DartPlantDispatchTargetSetReceipt receipt{};
        receipt.struct_size = sizeof(receipt);
        EXPECT_EQ(DARTPLANT_OK,
                  dartplant_hook_handle_get_dispatch_target_set_receipt(handle, &receipt));
        return receipt;
    }

    static DartPlantDispatchTargetMember Member(const DartPlantHookHandle* handle, size_t index) {
        DartPlantDispatchTargetMember member{};
        member.struct_size = sizeof(member);
        EXPECT_EQ(DARTPLANT_OK,
                  dartplant_hook_handle_get_dispatch_target_member(handle, index, &member));
        return member;
    }
};

}  // namespace

TEST_CASE(DispatchRelationCapturesOwnedPhysicalEdgesAcrossFunctionsAndSites) {
    DispatchRelationFixture test;
    const auto first = test.Info(test.Capture());
    const auto second_site = test.Info(test.Capture(2, 17));
    const auto other = test.Info(test.Capture(1, 24));
    const auto& owner = test.methods[0]->function->owner;
    EXPECT_EQ(owner.runtime_generation, first.receiver.runtime_generation);
    EXPECT_EQ(owner.engine_incarnation_epoch, first.receiver.engine_incarnation_epoch);
    EXPECT_EQ(owner.isolate_group_incarnation_epoch,
              first.receiver.isolate_group_incarnation_epoch);
    EXPECT_EQ(owner.image_id, first.receiver.image_id);
    EXPECT_EQ(owner.image_incarnation_epoch, first.receiver.image_incarnation_epoch);
    EXPECT_EQ(owner.image_incarnation_epoch, first.caller.image_incarnation_epoch);
    EXPECT_EQ(1U, first.receiver.exact_match);
    EXPECT_EQ(2U, first.receiver.type_parameter_count);
    EXPECT_EQ(std::string("invoke"), std::string(first.caller.function_name));
    EXPECT_EQ(0U, first.caller.call_offset);
    EXPECT_EQ(4U, second_site.caller.call_offset);
    EXPECT_EQ(std::string("otherInvoke"), std::string(other.caller.function_name));
    EXPECT_EQ(std::string("add"), std::string(first.target_function_name));
    EXPECT_EQ(std::string("override"), std::string(other.target_function_name));
    EXPECT_EQ(DARTPLANT_ENTRY_DEFAULT, first.entry_kind);
    EXPECT_EQ(DARTPLANT_ENTRY_UNCHECKED, second_site.entry_kind);
    EXPECT_EQ(first.target_entry, second_site.target_entry);
    EXPECT_TRUE(first.target_entry != other.target_entry);
    EXPECT_EQ(0xd63f00e0U, first.call_instruction);
    EXPECT_EQ(0xd63f0100U, second_site.call_instruction);
    EXPECT_EQ(reinterpret_cast<uintptr_t>(test.directory.code.data() + 16),
              first.caller_payload_start);
    EXPECT_EQ(16U, first.caller_payload_size);
    EXPECT_EQ(32U, first.target_payload_size);
    EXPECT_TRUE(first.evidence_mask != 0);
    EXPECT_EQ(3, test.vm.state.receiver_type_proofs);
}

TEST_CASE(DispatchTargetSetDeduplicatesPhysicalEntriesAndRetainsEveryObservedMember) {
    DispatchRelationFixture test;
    test.Capture();
    test.Capture(2, 17);
    test.Capture(1, 24);
    test.Build();
    const auto receipt = test.Receipt();
    EXPECT_EQ(3U, receipt.member_count);
    EXPECT_EQ(2U, receipt.physical_target_count);
    EXPECT_EQ(0U, receipt.installed_members);
    EXPECT_FALSE(receipt.admission_open);
    EXPECT_FALSE(receipt.complete_target_set);
    for (size_t i = 0; i < receipt.member_count; ++i) {
        DartPlantDispatchTargetMember member{};
        member.struct_size = sizeof(member);
        EXPECT_EQ(DARTPLANT_OK,
                  dartplant_hook_plan_get_dispatch_target_member(test.target_set, i, &member));
        EXPECT_EQ(i == 2 ? 1U : 0U, member.physical_target_index);
        EXPECT_EQ(DARTPLANT_COVERAGE_PROVEN, member.coverage);
        EXPECT_EQ(0U, member.entries);
        EXPECT_EQ(0U, member.leaves);
        EXPECT_EQ(0U, member.unwinds);
    }
    DartPlantHookCoverageReceipt single{};
    single.struct_size = sizeof(single);
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_hook_plan_get_coverage(test.target_set, &single));
}

TEST_CASE(DispatchRelationOwnsAnIndependentStrongTypeRoot) {
    DispatchRelationFixture test;
    auto* proof = test.Capture();
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(test.vm.expected_type));
    test.vm.expected_type = nullptr;
    test.Build();
    EXPECT_EQ(1U, test.Receipt().member_count);
    EXPECT_EQ(1U, test.Info(proof).receiver.exact_match);
    static_cast<FakeGeneratedRootLease*>(test.vm.roots)->values[1] = 0x501;
    EXPECT_TRUE(dartplant::InvocationMatchesDispatchMember(
        &test.invocation, *test.target_set->dispatch_members.front()));
    EXPECT_EQ(0x501ULL, test.vm.state.observed_receiver_raw);
    EXPECT_EQ(0x901ULL, test.vm.state.observed_expected_type_raw);
    EXPECT_EQ(0, test.vm.state.releases);
    dartplant_release_hook_plan(test.target_set);
    test.target_set = nullptr;
    test.proofs.clear();
    EXPECT_EQ(1, test.vm.state.releases);
}

TEST_CASE(DispatchRelationFinalOwnerReleaseFailureCanRecoverThroughPublicDetach) {
    for (const bool retain_plan : {false, true}) {
        DispatchRelationFixture test;
        test.Capture();
        if (retain_plan) test.Build();
        EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(test.vm.expected_type));
        test.vm.expected_type = nullptr;
        const auto release = test.vm.adapter->callbacks.release_object;
        test.vm.adapter->callbacks.release_object = [](void*, const DartPlantIsolateIdentity*,
                                                       void*, DartPlantObjectStrength) {
            return DARTPLANT_VM_ADAPTER_BUSY;
        };
        test.proofs.clear();
        if (retain_plan) {
            EXPECT_EQ(nullptr, test.vm.adapter->pending_owned_releases);
            dartplant_release_hook_plan(test.target_set);
            test.target_set = nullptr;
        }
        EXPECT_EQ(1ULL, test.vm.adapter->live_handles);
        EXPECT_TRUE(test.vm.adapter->pending_owned_releases != nullptr);
        test.vm.LeaveScope();
        test.vm.LeaveTransition();
        std::array<uint64_t, 2> refreshed{};
        EXPECT_EQ(DARTPLANT_OK,
                  dartplant::VmAdapterUnpinGeneratedRoots(test.vm.adapter, test.vm.roots,
                                                          refreshed.data(), refreshed.size()));
        test.vm.roots = nullptr;
        EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY,
                  dartplant_vm_adapter_detach_isolate(test.vm.adapter, &test.vm.isolate));
        EXPECT_EQ(1ULL, test.vm.adapter->live_handles);
        test.vm.adapter->callbacks.release_object = release;
        // Recovery uses only the public adapter/isolate API. The proof and
        // plan are gone, and no private clone pointer is available to retry.
        EXPECT_EQ(DARTPLANT_OK,
                  dartplant_vm_adapter_detach_isolate(test.vm.adapter, &test.vm.isolate));
        EXPECT_EQ(0ULL, test.vm.adapter->live_handles);
        EXPECT_EQ(1, test.vm.state.releases);
        EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterCheckQuiescent(test.vm.adapter));
        EXPECT_EQ(DARTPLANT_OK,
                  dartplant_vm_adapter_attach_isolate(test.vm.adapter, &test.vm.isolate));
    }
}

TEST_CASE(DispatchRelationRejectsNonReceiverStaticClosureAndMissingThisEvidence) {
    DispatchRelationFixture test;
    test.RejectCapture(1);
    auto& semantic = test.Index().live_function_semantics.front();
    semantic.signature.implicit_parameter_count = 0;
    test.RejectCapture();
    semantic.signature.implicit_parameter_count = 1;
    semantic.parameters[0].kind = DARTPLANT_DART_PARAMETER_REQUIRED_POSITIONAL;
    test.RejectCapture();
    semantic.parameters[0].kind = DARTPLANT_DART_PARAMETER_IMPLICIT;
    semantic.owner_function_index++;
    test.RejectCapture();
    semantic.owner_function_index--;
    const auto regular = test.methods[0]->function->function_kind;
    for (const auto kind :
         {test.Profile().function_kind.closure, test.Profile().function_kind.implicit_closure}) {
        test.methods[0]->function->function_kind = kind;
        test.RejectCapture();
    }
    test.methods[0]->function->function_kind = regular;
    test.methods[0]->function->closure_call_entry_only = true;
    test.RejectCapture();
    test.methods[0]->function->closure_call_entry_only = false;
    test.methods[0]->function->is_suspendable = true;
    test.RejectCapture();
    test.methods[0]->function->is_suspendable = false;
    test.Index().live_function_semantics.clear();
    test.RejectCapture();
    EXPECT_EQ(0, test.vm.state.receiver_type_proofs);
}

TEST_CASE(DispatchRelationRequiresAnExactNativeReceiverAndEnterPhase) {
    DispatchRelationFixture test;
    for (auto phase : {DARTPLANT_INVOCATION_LEAVE, DARTPLANT_INVOCATION_EXCEPTION,
                       DARTPLANT_INVOCATION_OBSERVE_ENTRY}) {
        test.invocation.phase = phase;
        test.RejectCapture();
    }
    test.invocation.phase = DARTPLANT_INVOCATION_ENTER;
    test.vm.state.receiver_type_info.exact_match = 0;
    test.RejectCapture();
    test.vm.state.receiver_type_info.exact_match = 1;
    test.vm.state.receiver_type_status = DARTPLANT_UNSUPPORTED_ABI;
    test.RejectCapture();
    test.vm.state.receiver_type_status = DARTPLANT_OK;
    DartPlantObjectHandle* weak = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_object_retain(test.vm.adapter, 0x901, DARTPLANT_OBJECT_WEAK, &weak));
    DartPlantDispatchRelationProof* proof = nullptr;
    EXPECT_TRUE(test.CaptureStatus(&proof, 0, weak) != DARTPLANT_OK);
    EXPECT_EQ(nullptr, proof);
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(weak));
    EXPECT_FALSE(test.invocation.skip_original);
}

TEST_CASE(DispatchRelationRejectsUnknownCallerNonBlrAndConflictingCallerIdentity) {
    DispatchRelationFixture test;
    const auto lr = test.invocation.entry_return_pc;
    for (const auto bad_lr :
         {uintptr_t{0}, lr + 1, reinterpret_cast<uintptr_t>(test.directory.code.data() + 40)}) {
        test.invocation.entry_return_pc = bad_lr;
        test.RejectCapture();
    }
    test.invocation.entry_return_pc = lr;
    for (const auto instruction : {DirectCallerDiscoveryFixture::kNop,
                                   DirectCallerDiscoveryFixture::Bl(16, 0), 0xd61f00e0U}) {
        test.directory.code[16] = instruction;
        test.directory.RefreshFingerprints();
        test.RejectCapture();
    }
    test.directory.code[16] = 0xd63f00e0;
    test.directory.RefreshFingerprints();
    auto conflicting = test.Index().functions[test.caller_index];
    // Same names and bytes do not merge independently owned retained Functions.
    ++conflicting.owner_function_index;
    test.Index().functions.push_back(std::move(conflicting));
    test.RejectCapture();
    test.Index().functions.pop_back();
    auto overlap = test.Index().functions[test.other_caller_index];
    overlap.runtime_entry = overlap.code_entry = overlap.code_payload_start =
        reinterpret_cast<uintptr_t>(test.directory.code.data() + 16);
    test.Index().functions.push_back(std::move(overlap));
    test.RejectCapture();
}

TEST_CASE(DispatchRelationRejectsSharedTargetAndAmbiguousSameNameFunction) {
    DispatchRelationFixture test;
    test.invocation.identity_ambiguous = true;
    test.RejectCapture();
    test.invocation.identity_ambiguous = false;
    auto same_name = test.Index().functions[0];
    ++same_name.owner_function_index;
    test.Index().functions.push_back(std::move(same_name));
    test.RejectCapture();
    test.Index().functions.pop_back();
    test.invocation.code_target->AddAlias(
        {"package:fixture/main.dart", "Other", "add", "", DARTPLANT_ENTRY_DEFAULT});
    test.RejectCapture();
}

TEST_CASE(DispatchRelationPublicMutationsTaintTheOriginalEntryEvidence) {
    for (const auto mutation : {0, 1, 2}) {
        DispatchRelationFixture test;
        const auto lr = test.invocation.entry_return_pc;
        const auto thread = test.invocation.entry_thread;
        if (mutation == 0) {
            EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_set_gp_register(&test.invocation, 30, lr));
        } else if (mutation == 1) {
            EXPECT_EQ(DARTPLANT_OK,
                      dartplant_invocation_set_gp_register(
                          &test.invocation, test.Profile().live_vm.thr_register, thread));
        } else {
            const DartPlantValue receiver{DARTPLANT_VALUE_HEAP_OBJECT, 0, 0x101};
            EXPECT_EQ(DARTPLANT_OK,
                      dartplant_invocation_set_argument(&test.invocation, 0, &receiver));
        }
        EXPECT_TRUE(test.invocation.entry_context_tainted);
        EXPECT_EQ(lr, test.invocation.entry_return_pc);
        EXPECT_EQ(thread, test.invocation.entry_thread);
        test.RejectCapture();
    }
}

TEST_CASE(DispatchRelationAndTargetSetRejectEveryStaleOwnerComponent) {
    for (size_t component = 0; component < 5; ++component) {
        DispatchRelationFixture test;
        test.Capture();
        auto& images = dartplant::RuntimeIsolateGroup(test.Runtime()).image_set;
        const auto owner = test.methods[0]->function->owner;
        if (component == 0) {
            ++*test.Runtime()->generation;
        } else if (component == 1 || component == 2) {
            images.BindOwnerEpochs(owner.engine_incarnation_epoch + (component == 1),
                                   owner.isolate_group_incarnation_epoch + (component == 2));
        } else if (component == 3) {
            EXPECT_TRUE(images.BeginDrain(owner.image_id, owner.image_incarnation_epoch));
        } else {
            const auto old = *images.Root();
            auto snapshot = old.snapshot;
            snapshot.snapshot_hash += "-same-address-remap";
            dartplant::RuntimeImageSet replacement;
            EXPECT_TRUE(replacement.SetRoot(old.module, snapshot, old.runtime_generation));
            replacement.BindOwnerEpochs(owner.engine_incarnation_epoch,
                                        owner.isolate_group_incarnation_epoch);
            EXPECT_TRUE(replacement.ReconcileOwnershipFrom(images));
            replacement.ActivateAll();
            images = std::move(replacement);
        }
        test.RejectCapture();
        DartPlantHookPlan* plan = nullptr;
        EXPECT_TRUE(test.BuildStatus(&plan) != DARTPLANT_OK);
        EXPECT_EQ(nullptr, plan);
        EXPECT_EQ(owner.image_incarnation_epoch,
                  test.Info(test.proofs.front().get()).receiver.image_incarnation_epoch);
    }
}

TEST_CASE(DispatchTargetSetRevalidatesCallerTargetIdentityAndFingerprints) {
    for (size_t change = 0; change < 5; ++change) {
        DispatchRelationFixture test;
        test.Capture();
        if (change == 0) {
            test.directory.code[16] = 0xd63f0100;  // Still BLR, but a different observed edge.
        } else if (change == 1) {
            ++test.Index().functions[test.caller_index].owner_function_index;
        } else if (change == 2) {
            test.directory.code[1] = DirectCallerDiscoveryFixture::kRet;
        } else if (change == 3) {
            ++test.Index().functions[0].owner_function_index;
        } else {
            test.Index().functions[test.caller_index].code_owner_matches_function = false;
        }
        DartPlantHookPlan* plan = nullptr;
        EXPECT_TRUE(test.BuildStatus(&plan) != DARTPLANT_OK);
        EXPECT_EQ(nullptr, plan);
    }
}

TEST_CASE(DispatchTargetSetDoesNotAcceptEmptyProofsOrCopiedPublicReceipts) {
    DispatchRelationFixture test;
    auto info = test.Info(test.Capture());
    info.receiver.exact_match = 1;
    info.target_entry = reinterpret_cast<uintptr_t>(test.directory.code.data() + 8);
    DartPlantDispatchRelationProof empty;
    const DartPlantDispatchRelationProof* inputs[] = {&empty};
    DartPlantHookPlan* plan = nullptr;
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT,
              dartplant_runtime_build_dispatch_target_set(test.Runtime(), inputs, 1, &plan));
    EXPECT_EQ(nullptr, plan);
    inputs[0] = nullptr;
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT,
              dartplant_runtime_build_dispatch_target_set(test.Runtime(), inputs, 1, &plan));
    EXPECT_EQ(nullptr, plan);
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT,
              dartplant_runtime_build_dispatch_target_set(test.Runtime(), inputs, 0, &plan));
    EXPECT_EQ(nullptr, plan);
    // A diagnostic copy never changes the opaque observation or its target.
    const auto original = test.Info(test.proofs.front().get());
    EXPECT_TRUE(info.target_entry != original.target_entry);
    test.Build();
    EXPECT_EQ(1U, test.Receipt().member_count);
}

TEST_CASE(DispatchTargetMemberGatePreservesOriginalOnNegativeAndUnsupportedGenericProofs) {
    DispatchRelationFixture test;
    test.Capture();
    test.Build();
    const auto& member = *test.target_set->dispatch_members.front();
    static_cast<FakeGeneratedRootLease*>(test.vm.roots)->values[1] = 0x501;
    EXPECT_TRUE(dartplant::InvocationMatchesDispatchMember(&test.invocation, member));
    EXPECT_EQ(2U, test.vm.state.receiver_type_info.type_parameter_count);
    test.vm.state.receiver_type_info.exact_match = 0;
    EXPECT_FALSE(dartplant::InvocationMatchesDispatchMember(&test.invocation, member));
    test.vm.state.receiver_type_info.exact_match = 1;
    test.vm.state.receiver_type_status = DARTPLANT_UNSUPPORTED_ABI;
    EXPECT_FALSE(dartplant::InvocationMatchesDispatchMember(&test.invocation, member));
    test.vm.state.receiver_type_status = DARTPLANT_OK;
    test.invocation.generated_root_accesses.clear();
    EXPECT_FALSE(dartplant::InvocationMatchesDispatchMember(&test.invocation, member));
    EXPECT_FALSE(test.invocation.skip_original);
    EXPECT_FALSE(test.invocation.call_original);
    EXPECT_FALSE(test.invocation.original_called);
    uint64_t raw = 0;
    EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_get_gp_register(&test.invocation, 3, &raw));
    EXPECT_EQ(0x101ULL, raw);
}

TEST_CASE(DispatchTargetSetBuildsAndInstallsOutsideTheCaptureVmScope) {
    DispatchRelationFixture test;
    test.Capture();
    test.Capture(1, 24);
    test.vm.LeaveScope();
    test.vm.LeaveTransition();
    test.Build();
    test.ExistingTargets();
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK, test.Install(&handle));
    EXPECT_TRUE(handle != nullptr);
    const auto installed = test.Receipt(handle);
    EXPECT_EQ(2U, installed.member_count);
    EXPECT_EQ(2U, installed.physical_target_count);
    EXPECT_EQ(2U, installed.installed_members);
    EXPECT_TRUE(installed.admission_open);
    EXPECT_FALSE(installed.complete_target_set);
    for (const auto* listener : handle->listeners) {
        EXPECT_TRUE(listener->record->admission == handle->admission);
        EXPECT_TRUE(listener->record->dispatch_member != nullptr);
        EXPECT_EQ(static_cast<unsigned>(dartplant::DartFunctionSource::kLiveVm),
                  static_cast<unsigned>(listener->record->requested_method->function->source));
    }
    DartPlantHookCoverageReceipt coverage{};
    coverage.struct_size = sizeof(coverage);
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, dartplant_hook_handle_get_coverage(handle, &coverage));
    DartPlantSemanticCoverageReceipt semantics{};
    semantics.struct_size = sizeof(semantics);
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_hook_handle_get_semantic_coverage(handle, &semantics));
    DartPlantTargetReceipt target{};
    target.struct_size = sizeof(target);
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_hook_handle_get_target_receipt(handle, 0, &target));
    DartPlantSiteHits site{};
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_hook_handle_get_return_site(handle, 0, 0, &site));
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_hook_handle_get_observed_caller(handle, 0, 0, &site));
    DartPlantCallerIdentity caller{};
    caller.struct_size = sizeof(caller);
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
              dartplant_runtime_resolve_observed_caller(test.Runtime(), handle, 0, 0, &caller));
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    const auto retired = test.Receipt(handle);
    EXPECT_EQ(2U, retired.member_count);
    EXPECT_EQ(0U, retired.installed_members);
    EXPECT_FALSE(retired.admission_open);
    EXPECT_FALSE(retired.complete_target_set);
    EXPECT_TRUE(dartplant_hook_handle_is_idle(handle));
    EXPECT_FALSE(dartplant_hook_handle_is_active(handle));
    test.ReleaseHandle(handle);
}

TEST_CASE(DispatchTargetSetPreparesEveryMemberBeforeAttachingAnyListener) {
    DispatchRelationFixture test;
    test.Capture();
    test.Capture(1, 24);
    test.Build();
    test.ExistingTargets();
    const auto first_id = test.physical_hooks[0]->next_listener_id;
    const auto second_id = test.physical_hooks[1]->next_listener_id;
    auto& evidence = dartplant::RuntimeIsolateGroup(test.Runtime()).abi_evidence;
    std::erase_if(evidence,
                  [&](const auto& entry) { return entry.identity.function_name == "override"; });
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, test.Install(&handle));
    EXPECT_EQ(nullptr, handle);
    EXPECT_EQ(first_id, test.physical_hooks[0]->next_listener_id);
    EXPECT_EQ(second_id, test.physical_hooks[1]->next_listener_id);
    EXPECT_TRUE(test.physical_hooks[0]->backend_installed);
    EXPECT_TRUE(test.physical_hooks[1]->backend_installed);
    EXPECT_EQ(0U, test.Receipt().installed_members);
}

TEST_CASE(DispatchTargetSetKeepsAllExistingTargetsClosedUntilUnifiedPublication) {
    DispatchRelationFixture test;
    test.Capture();
    test.Capture(2, 17);
    test.Capture(1, 24);
    test.Build();
    test.ExistingTargets();
    struct Observation {
        DispatchRelationFixture* test;
        unsigned staged = 0;
    } observation{&test};
    test.vm.state.capability_observer = &observation;
    test.vm.state.before_capability_proof = [](void* data, const DartPlantVmCapabilityEvidence*) {
        auto& observed = *static_cast<Observation*>(data);
        auto* first = observed.test->physical_hooks[0];
        if (first->listeners.empty()) return;
        ++observed.staged;
        for (const auto* hook : observed.test->physical_hooks) {
            for (const auto& listener : hook->listeners) {
                EXPECT_TRUE(listener->admission != nullptr);
                EXPECT_FALSE(listener->admission->load(std::memory_order_acquire));
            }
        }
        EXPECT_EQ(0U, PlanSnapshot(first));
    };
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK, test.Install(&handle));
    test.vm.state.before_capability_proof = nullptr;
    EXPECT_TRUE(observation.staged != 0);
    EXPECT_EQ(3U, handle->listeners.size());
    EXPECT_EQ(3U, test.Receipt(handle).installed_members);
    EXPECT_TRUE(test.Receipt(handle).admission_open);
    EXPECT_EQ(2U, PlanSnapshot(test.physical_hooks[0]));
    EXPECT_EQ(1U, PlanSnapshot(test.physical_hooks[1]));
    handle->admission->store(false, std::memory_order_release);
    EXPECT_EQ(0U, test.Receipt(handle).installed_members);
    EXPECT_EQ(0U, PlanSnapshot(test.physical_hooks[0]));
    EXPECT_EQ(0U, PlanSnapshot(test.physical_hooks[1]));
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    test.ReleaseHandle(handle);
}

TEST_CASE(DispatchTargetSetRechecksEvidenceAfterStagingAndRollsBackEveryMember) {
    DispatchRelationFixture test;
    test.Capture();
    test.Capture(1, 24);
    test.Build();
    test.ExistingTargets();
    bool changed = false;
    struct Mutation {
        DispatchRelationFixture* test;
        bool* changed;
    } mutation{&test, &changed};
    test.vm.state.capability_observer = &mutation;
    test.vm.state.before_capability_proof = [](void* data, const DartPlantVmCapabilityEvidence*) {
        auto& mutation = *static_cast<Mutation*>(data);
        auto& test = *mutation.test;
        if (!test.physical_hooks[0]->listeners.empty() && !*mutation.changed) {
            EXPECT_EQ(0U, PlanSnapshot(test.physical_hooks[0]));
            test.directory.code[16] = 0xd63f0100;
            *mutation.changed = true;
        }
    };
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, test.Install(&handle));
    test.vm.state.before_capability_proof = nullptr;
    EXPECT_TRUE(changed);
    EXPECT_EQ(nullptr, handle);
    for (const auto* physical : test.physical_hooks) {
        EXPECT_FALSE(physical->backend_installed);
        EXPECT_TRUE(physical->listeners.empty());
    }
    EXPECT_EQ(0U, test.Receipt().installed_members);
}

TEST_CASE(DispatchTargetSetRollbackFailureRetainsOneClosedRecoveryHandle) {
    DispatchRelationFixture test;
    test.Capture();
    test.Capture(1, 24);
    test.Build();
    test.ExistingTargets();
    test.physical_hooks[1]->state = dartplant::HookRecordState::kFailed;
    g_fake_fail_unhook_enabled = true;
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_UNHOOK_FAILED, test.Install(&handle));
    EXPECT_TRUE(handle != nullptr);
    EXPECT_FALSE(dartplant_hook_handle_is_active(handle));
    EXPECT_FALSE(test.Receipt(handle).admission_open);
    EXPECT_EQ(2U, test.Receipt(handle).member_count);
    EXPECT_EQ(0U, test.Receipt(handle).installed_members);
    EXPECT_TRUE(test.physical_hooks[0]->backend_installed);
    EXPECT_EQ(0U, test.Member(handle, 0).entries);
    std::vector<std::shared_ptr<dartplant::DartPlantListenerRecord>> listeners;
    EXPECT_FALSE(dartplant::BeginInvocation(test.physical_hooks[0], &listeners));
    EXPECT_TRUE(listeners.empty());
    g_fake_fail_unhook_enabled = false;
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    EXPECT_FALSE(test.physical_hooks[0]->backend_installed);
    test.ReleaseHandle(handle);
}

#if !defined(__aarch64__)

TEST_CASE(DispatchTargetSetSecondNewPhysicalFailureCannotPublishAnExistingTarget) {
    for (const bool fail_rollback : {false, true}) {
        DispatchRelationFixture test;
        test.Capture();
        test.Capture(1, 24);
        test.Build();
        // Host has no ARM64 callback stub. The later, new physical target
        // fails normally after staging the listener on the existing target.
        test.ExistingTargets(1);
        const auto first_id = test.physical_hooks[0]->next_listener_id;
        unsigned closed_observations = 0;
        struct Observation {
            DartPlantHook* hook;
            unsigned* count;
        } observation{test.physical_hooks[0], &closed_observations};
        test.vm.state.capability_observer = &observation;
        test.vm.state.before_capability_proof = [](void* data,
                                                   const DartPlantVmCapabilityEvidence*) {
            const auto& observed = *static_cast<Observation*>(data);
            if (observed.hook->listeners.empty()) return;
            ++*observed.count;
            EXPECT_FALSE(observed.hook->listeners.front()->admission->load());
            EXPECT_EQ(0U, PlanSnapshot(observed.hook));
        };
        g_fake_fail_unhook_enabled = fail_rollback;
        DartPlantHookHandle* handle = nullptr;
        // Preserve the original install error; a non-null inactive handle
        // separately reports physical rollback ownership that needs retry.
        EXPECT_EQ(DARTPLANT_HOOK_FAILED, test.Install(&handle));
        test.vm.state.before_capability_proof = nullptr;
        EXPECT_EQ(first_id + 1, test.physical_hooks[0]->next_listener_id);
        EXPECT_TRUE(closed_observations != 0);
        EXPECT_EQ(0U, test.Receipt().installed_members);
        if (fail_rollback) {
            EXPECT_TRUE(handle != nullptr);
            EXPECT_FALSE(test.Receipt(handle).admission_open);
            EXPECT_EQ(0U, test.Receipt(handle).installed_members);
            EXPECT_TRUE(test.physical_hooks[0]->backend_installed);
            g_fake_fail_unhook_enabled = false;
            EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
            test.ReleaseHandle(handle);
        } else {
            EXPECT_EQ(nullptr, handle);
            EXPECT_FALSE(test.physical_hooks[0]->backend_installed);
        }
    }
}

TEST_CASE(DispatchTargetSetUnavailableHostExceptionBridgeKeepsOriginalAndRootsQuiescent) {
    DispatchRelationFixture test;
    test.Capture();
    test.Capture(2, 17);
    test.Capture(1, 24);
    test.Build();
    test.ExistingTargets();
    struct Counts {
        unsigned enters = 0;
        unsigned leaves = 0;
    } counts;
    test.options.user_data = &counts;
    test.options.on_enter = [](DartPlantInvocation*, void* data) {
        ++static_cast<Counts*>(data)->enters;
    };
    test.options.on_leave = [](DartPlantInvocation*, void* data) {
        ++static_cast<Counts*>(data)->leaves;
    };
    test.vm.LeaveScope();
    test.vm.LeaveTransition();
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK, test.Install(&handle));
    std::vector<uint8_t> thread(test.Profile().live_vm.thread_isolate_group_offset + 8);
    std::memcpy(thread.data() + test.Profile().live_vm.thread_isolate_group_offset,
                &test.vm.isolate.isolate_group, sizeof(test.vm.isolate.isolate_group));
    std::array<uint64_t, 16> stack{};
    DartPlantArm64Context context{};
    context.x[3] = 0x501;
    context.x[test.Profile().live_vm.thr_register] = reinterpret_cast<uintptr_t>(thread.data());
    context.x[15] = reinterpret_cast<uintptr_t>(stack.data() + 8);
    context.x[29] = reinterpret_cast<uintptr_t>(stack.data() + 12);
    const auto enter = [&](size_t physical, size_t site) {
        context.x[30] = reinterpret_cast<uintptr_t>(test.directory.code.data() + site + 1);
        const auto pins = test.vm.state.generated_pins;
        const auto unpins = test.vm.state.generated_unpins;
        const auto result = dartplant_arm64_dispatch_enter(&context, test.physical_hooks[physical]);
        EXPECT_EQ(test.physical_hooks[physical]->backup.load(), result.original);
        EXPECT_EQ(0x501ULL, result.context->x[3]);
        EXPECT_EQ(context.x[30], result.context->x[30]);
        EXPECT_EQ(pins + 1, test.vm.state.generated_pins);
        EXPECT_EQ(unpins + 1, test.vm.state.generated_unpins);
        EXPECT_EQ(0U, test.physical_hooks[physical]->in_flight);
        EXPECT_TRUE(dartplant_hook_handle_is_idle(handle));
    };
    for (const auto site : {16U, 17U, 24U}) {
        enter(site == 24 ? 1 : 0, site);
    }
    // Non-ARM64 hosts have no JumpToFrame exception bridge. They must finish
    // the generated/native transition and preserve original execution before
    // admitting any user callback, even for a proven TargetSet.
    EXPECT_EQ(0U, counts.enters);
    EXPECT_EQ(0U, counts.leaves);
    EXPECT_EQ(3, test.vm.state.receiver_type_proofs);  // Capture only.
    for (size_t i = 0; i < 3; ++i) {
        const auto member = test.Member(handle, i);
        EXPECT_EQ(DARTPLANT_COVERAGE_HOOKED, member.coverage);
        EXPECT_EQ(0U, member.entries);
        EXPECT_EQ(0U, member.leaves);
        EXPECT_EQ(0U, member.unwinds);
    }
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    EXPECT_EQ(0U, test.Receipt(handle).installed_members);
    EXPECT_EQ(0U, test.Member(handle, 2).entries);
    EXPECT_EQ(0U, test.Member(handle, 2).unwinds);
    EXPECT_TRUE(dartplant_hook_handle_is_idle(handle));
    EXPECT_EQ(test.vm.state.generated_pins - 1, test.vm.state.generated_unpins);
    EXPECT_EQ(test.vm.state.generated_enters, test.vm.state.generated_leaves);
    EXPECT_EQ(test.vm.state.scope_enters, test.vm.state.scope_leaves);
    test.ReleaseHandle(handle);
}

TEST_CASE(DispatchSyntheticEnterFreezesLrAndThreadBeforePublicMutation) {
    DispatchRelationFixture test;
    auto method = *test.methods[0];
    method.function = std::make_shared<dartplant::DartFunctionHandle>(*method.function);
    method.function->source = dartplant::DartFunctionSource::kSynthetic;
    DartPlantHook physical;
    physical.active = true;
    physical.has_method = true;
    physical.state = dartplant::HookRecordState::kInstalled;
    physical.code_target = method.function->code_target;
    physical.method_storage = std::make_unique<DartPlantMethod>(method);
    physical.profile = test.Runtime()->profile.profile;
    physical.backup = reinterpret_cast<void*>(Replacement);
    struct Observation {
        DispatchRelationFixture* test;
        unsigned callbacks = 0;
        bool frozen = false;
        bool tainted = false;
        DartPlantStatus capture_before = DARTPLANT_OK;
        DartPlantStatus capture_after = DARTPLANT_OK;
    } observed{&test};
    DartPlantHookOptions options{sizeof(options), 0, nullptr, nullptr, &observed, nullptr};
    options.on_enter = [](DartPlantInvocation* invocation, void* data) {
        auto& observed = *static_cast<Observation*>(data);
        auto& test = *observed.test;
        ++observed.callbacks;
        const auto lr = invocation->entry_return_pc;
        const auto thread = invocation->entry_thread;
        observed.frozen = invocation->context->x[30] == lr &&
                          invocation->context->x[test.Profile().live_vm.thr_register] == thread;
        DartPlantDispatchRelationProof* captured = nullptr;
        observed.capture_before = dartplant_runtime_capture_dispatch_relation(
            test.Runtime(), invocation, 0, test.vm.expected_type, &captured);
        dartplant_release_dispatch_relation_proof(captured);
        const auto changed = dartplant_invocation_set_gp_register(invocation, 30, lr + 4);
        observed.tainted = changed == DARTPLANT_OK && invocation->entry_context_tainted &&
                           invocation->entry_return_pc == lr && invocation->entry_thread == thread;
        observed.capture_after = dartplant_runtime_capture_dispatch_relation(
            test.Runtime(), invocation, 0, test.vm.expected_type, &captured);
        dartplant_release_dispatch_relation_proof(captured);
    };
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&physical, &method, options, 0,
                                                           &listener, test.Runtime()->generation,
                                                           method.expected_runtime_generation));
    DartPlantArm64Context context{};
    context.x[3] = 0x101;
    context.x[15] = 0x1000;
    context.x[29] = 0x1200;
    context.x[30] = reinterpret_cast<uintptr_t>(test.directory.code.data() + 17);
    context.x[test.Profile().live_vm.thr_register] = test.vm.frame.thread;
    const auto result = dartplant_arm64_dispatch_enter(&context, &physical);
    EXPECT_EQ(reinterpret_cast<void*>(Replacement), result.original);
    dartplant_arm64_dispatch_leave_from_tls(28, 0, 0);
    EXPECT_EQ(1U, observed.callbacks);
    EXPECT_TRUE(observed.frozen);
    EXPECT_TRUE(observed.tainted);
    EXPECT_TRUE(observed.capture_before != DARTPLANT_OK);
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, observed.capture_after);
    EXPECT_EQ(0U, physical.in_flight);
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

#endif

TEST_CASE(HookPlanUsesNativeHandlerRootsWithoutCompilerMaterials) {
    for (const bool empty : {false, true}) {
        // Entry branches over a handler-only RET to the ordinary RET. The
        // live metadata, not a compiler descriptor, must add the skipped root.
        std::array<uint32_t, 8> code{0x14000002U, 0xd65f03c0U, 0xd65f03c0U, 0xd503201fU,
                                     0xd503201fU, 0xd503201fU, 0xd503201fU, 0xd503201fU};
        PlanFixture fixture({0, 0, 0, 0}, 1, code);
        auto& group = dartplant::RuntimeIsolateGroup(fixture.runtime);
        EXPECT_TRUE(group.abi_evidence.empty());
        EXPECT_FALSE(group.artifact_snapshot_index.has_value());
        const dartplant::RuntimeProfileRecord* profile = nullptr;
        for (size_t i = 0; i < dartplant::RuntimeProfileCount(); ++i) {
            const auto& candidate = dartplant::RuntimeProfiles()[i];
            if (candidate.exception_metadata.encoding) profile = &candidate;
        }
        EXPECT_TRUE(profile != nullptr);
        dartplant::vm_abi::AbiCandidateSet candidates{};
        candidates.profiles = {profile};
        candidates.representative = profile;
        const auto selection = dartplant::vm_abi::SelectCapabilityAbiSet(
            candidates, dartplant::vm_abi::kCapabilityExceptionMetadataLayout, {true});
        EXPECT_TRUE(group.capability_bindings.Bind(
            dartplant::vm_abi::kCapabilityExceptionMetadataLayout, selection));
        const auto& owner = fixture.method->function->owner;
        group.capability_bindings.StampOwner({owner.runtime_generation,
                                              owner.engine_incarnation_epoch,
                                              owner.isolate_group_incarnation_epoch});
        dartplant::LiveFunctionExceptionSnapshot native{};
        native.runtime_generation = owner.runtime_generation;
        native.engine_incarnation_epoch = owner.engine_incarnation_epoch;
        native.isolate_group_incarnation_epoch = owner.isolate_group_incarnation_epoch;
        native.runtime_image_id = owner.image_id;
        native.runtime_image_incarnation_epoch = owner.image_incarnation_epoch;
        native.library_uri = fixture.method->record.library_uri;
        native.class_name = fixture.method->record.class_name;
        native.function_name = fixture.method->record.function_name;
        native.payload_start = dartplant::MethodTarget(fixture.method);
        native.payload_size = sizeof(code);
        native.abi_key = dartplant::vm_abi::BuildCapabilityAbiKey(
            *profile, dartplant::vm_abi::kCapabilityExceptionMetadataLayout);
        native.metadata.state = empty ? dartplant::ExceptionMetadataState::kValidEmpty
                                      : dartplant::ExceptionMetadataState::kValid;
        native.metadata.synchronous_roots_supported = true;
        if (!empty) native.metadata.handler_roots = {4};
        auto& snapshots = group.live_snapshot_index->live_function_exceptions;
        snapshots.push_back(native);
        EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_build_hook_plan(fixture.runtime, fixture.method,
                                                                  1, &fixture.plan));
        const auto& entry = fixture.plan->entries[0];
        EXPECT_TRUE(entry->native_exception_metadata != nullptr);
        EXPECT_TRUE(entry->handler_offsets == native.metadata.handler_roots);
        EXPECT_TRUE(fixture.method->handler_offsets.empty());
        auto payload = entry->function->code_target->Payload();
        payload->pristine_bytes.resize(sizeof(code));
        std::memcpy(payload->pristine_bytes.data(), code.data(), sizeof(code));
        DartPlantHook physical;
        physical.code_target = entry->function->code_target;
        physical.method_storage = std::make_unique<DartPlantMethod>(*entry);
        std::vector<dartplant::Arm64ReturnPatch> returns;
        {
            std::lock_guard lock(dartplant::State().mutex);
            EXPECT_TRUE(dartplant::PrepareArm64ReturnGraph(&physical, &returns));
        }
        EXPECT_EQ(empty ? 1U : 2U, returns.size());
        EXPECT_EQ(empty ? 1U : 2U, physical.exit_inventory.root_count);
        const auto& image = *group.image_set.Root();
        const auto fingerprint = dartplant::FingerprintCode(code.data(), sizeof(code));
        const uint32_t offset = 4;
        const DartPlantExceptionHandlerEvidence overlay{sizeof(overlay),
                                                        image.snapshot.module_build_id.c_str(),
                                                        image.snapshot.snapshot_hash.c_str(),
                                                        native.library_uri.c_str(),
                                                        native.class_name.c_str(),
                                                        native.function_name.c_str(),
                                                        0x1000,
                                                        sizeof(code),
                                                        fingerprint.c_str(),
                                                        &offset,
                                                        1};
        // Even a verified-empty native table must not accept a compiler
        // overlay that silently creates an additional handler root.
        EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, dartplant_runtime_bind_hook_plan_exception_handlers(
                                                 fixture.runtime, fixture.plan, &overlay));
        EXPECT_TRUE(entry->handler_offsets == native.metadata.handler_roots);
        dartplant_release_hook_plan(fixture.plan);
        fixture.plan = nullptr;
        snapshots.front().metadata.state = dartplant::ExceptionMetadataState::kMalformed;
        EXPECT_EQ(
            DARTPLANT_PROFILE_MISMATCH,
            dartplant_runtime_build_hook_plan(fixture.runtime, fixture.method, 1, &fixture.plan));
        EXPECT_EQ(nullptr, fixture.plan);
        snapshots.front() = native;
        snapshots.push_back(native);
        EXPECT_EQ(
            DARTPLANT_AMBIGUOUS_METHOD,
            dartplant_runtime_build_hook_plan(fixture.runtime, fixture.method, 1, &fixture.plan));
        EXPECT_EQ(nullptr, fixture.plan);
    }
}

TEST_CASE(FunctionCompletenessKeepsStaticObligationsSeparateFromCounts) {
    EXPECT_EQ(81u, offsetof(DartPlantFunctionCompletenessReceipt, complete));
    EXPECT_EQ(82u, offsetof(DartPlantFunctionCompletenessReceipt, sample_quiescent));
    EXPECT_EQ(88u, sizeof(DartPlantFunctionCompletenessReceipt));
    PlanFixture fixture({0, 0, 0, 0});
    fixture.Build();
    fixture.ExistingTargets();
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    DartPlantFunctionCompletenessRequest request{sizeof(request), DARTPLANT_FUNCTION_OBSERVE};
    DartPlantFunctionCompletenessReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    EXPECT_FALSE(receipt.complete);
    EXPECT_TRUE(receipt.proven_proofs & DARTPLANT_FUNCTION_PROOF_OWNER);
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_RETAINED_IDENTITY);
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_HANDLER_ROOTS);
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_EXIT_INVENTORY);
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_INVOCATION_PAIRING);
    EXPECT_TRUE(receipt.not_applicable_proofs & DARTPLANT_FUNCTION_PROOF_CONTINUATION);
    auto& listener = *handle->listeners.front()->record;
    listener.entry_hits = 1;
    listener.leave_count = 1;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_INVOCATION_PAIRING);
    listener.entry_hits = 0;
    listener.leave_count = 0;
    DartPlantArm64Context context{};
    context.x[15] = 0x1000;
    context.x[29] = 0x1200;
    context.x[30] = 0x1400;
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, fixture.hooks.front()).original !=
                nullptr);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    EXPECT_FALSE(receipt.sample_quiescent);
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_INVOCATION_PAIRING);
    EXPECT_TRUE(dartplant_arm64_dispatch_leave_from_tls(9, 0, 0).context != nullptr);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    EXPECT_TRUE(receipt.sample_quiescent);
    EXPECT_TRUE(receipt.proven_proofs & DARTPLANT_FUNCTION_PROOF_INVOCATION_PAIRING);
    EXPECT_FALSE(receipt.complete);
    request.operations |= DARTPLANT_FUNCTION_TYPED_READ;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_OPERATION_ABI);
    request.operations = 0;
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT, dartplant_runtime_get_function_completeness(
                                              fixture.runtime, handle, &request, &receipt));
    request.operations = DARTPLANT_FUNCTION_OBSERVE;
    request.struct_size = 0;
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT, dartplant_runtime_get_function_completeness(
                                              fixture.runtime, handle, &request, &receipt));
    request.struct_size = sizeof(request);
    auto& owner = handle->listeners.front()->record->requested_method->function->owner;
    ++owner.image_incarnation_epoch;
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, dartplant_runtime_get_function_completeness(
                                              fixture.runtime, handle, &request, &receipt));
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    dartplant_release_hook_handle(handle);
}

TEST_CASE(FunctionCompletenessRequiresNativeRootsToMatchTheInstalledGraph) {
    PlanFixture fixture({0, 0, 0, 0});
    fixture.Build();
    fixture.ExistingTargets();
    DartPlantHookHandle* handle = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_runtime_install_hook_plan(fixture.runtime, fixture.plan, &fixture.options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle));
    auto& method = *handle->listeners.front()->record->requested_method;
    auto& function = *method.function;
    function.source = dartplant::DartFunctionSource::kLiveVm;
    function.live_observation_receipt = true;
    const auto& owner = function.owner;
    const dartplant::RuntimeProfileRecord* profile = nullptr;
    for (size_t i = 0; i < dartplant::RuntimeProfileCount(); ++i) {
        const auto& candidate = dartplant::RuntimeProfiles()[i];
        if (candidate.exception_metadata.encoding != 0) profile = &candidate;
    }
    EXPECT_TRUE(profile != nullptr);
    dartplant::vm_abi::AbiCandidateSet candidates{};
    candidates.profiles = {profile};
    candidates.representative = profile;
    const auto selection = dartplant::vm_abi::SelectCapabilityAbiSet(
        candidates, dartplant::vm_abi::kCapabilityExceptionMetadataLayout, {true});
    auto& bindings = dartplant::RuntimeIsolateGroup(fixture.runtime).capability_bindings;
    EXPECT_TRUE(bindings.Bind(dartplant::vm_abi::kCapabilityExceptionMetadataLayout, selection));
    bindings.StampOwner({owner.runtime_generation, owner.engine_incarnation_epoch,
                         owner.isolate_group_incarnation_epoch});
    auto native = std::make_shared<dartplant::LiveFunctionExceptionSnapshot>();
    native->runtime_generation = owner.runtime_generation;
    native->engine_incarnation_epoch = owner.engine_incarnation_epoch;
    native->isolate_group_incarnation_epoch = owner.isolate_group_incarnation_epoch;
    native->runtime_image_id = owner.image_id;
    native->runtime_image_incarnation_epoch = owner.image_incarnation_epoch;
    native->library_uri = method.record.library_uri;
    native->class_name = method.record.class_name;
    native->function_name = method.record.function_name;
    native->payload_start = function.code_target->Payload()->start;
    native->payload_size = function.code_target->Payload()->instructions_length;
    native->abi_key = dartplant::vm_abi::BuildCapabilityAbiKey(
        *profile, dartplant::vm_abi::kCapabilityExceptionMetadataLayout);
    native->metadata.state = dartplant::ExceptionMetadataState::kValid;
    native->metadata.synchronous_roots_supported = true;
    native->metadata.handler_roots = {4};
    method.native_exception_metadata = native;
    auto& graph = handle->listeners.front()->hook->exit_inventory;
    graph.graph_closed = true;
    graph.code_start = dartplant::MethodTarget(&method);
    graph.code_size = dartplant::MethodCodeSize(&method);
    graph.root_offsets = {0};
    DartPlantFunctionCompletenessRequest request{sizeof(request), DARTPLANT_FUNCTION_OBSERVE};
    DartPlantFunctionCompletenessReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_HANDLER_ROOTS);
    EXPECT_EQ(DARTPLANT_EXCEPTION_METADATA_UNAVAILABLE, receipt.exception_metadata);
    auto& snapshots = dartplant::RuntimeIsolateGroup(fixture.runtime)
                          .live_snapshot_index->live_function_exceptions;
    snapshots.push_back(*native);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    EXPECT_EQ(DARTPLANT_EXCEPTION_METADATA_VALID, receipt.exception_metadata);
    EXPECT_TRUE(receipt.proven_proofs & DARTPLANT_FUNCTION_PROOF_HANDLER_ROOTS);
    snapshots.push_back(*native);
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    EXPECT_EQ(DARTPLANT_EXCEPTION_METADATA_AMBIGUOUS, receipt.exception_metadata);
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_HANDLER_ROOTS);
    snapshots.pop_back();
    snapshots.front().metadata.state = dartplant::ExceptionMetadataState::kUnsupported;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    EXPECT_EQ(DARTPLANT_EXCEPTION_METADATA_UNSUPPORTED, receipt.exception_metadata);
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_HANDLER_ROOTS);
    snapshots.front().metadata.state = dartplant::ExceptionMetadataState::kValidEmpty;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    EXPECT_EQ(DARTPLANT_EXCEPTION_METADATA_VALID_EMPTY, receipt.exception_metadata);
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_EXCEPTION_UNWIND);
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_EXIT_INVENTORY);
    EXPECT_TRUE(receipt.supplied_root_graph_closed);
    graph.root_offsets = {0, 4};
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    // A current verified-empty table cannot justify an installation's older
    // nonempty handler roots, even when that old graph is internally closed.
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_HANDLER_ROOTS);
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_EXIT_INVENTORY);
    snapshots.front() = *native;
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    EXPECT_TRUE(receipt.proven_proofs & DARTPLANT_FUNCTION_PROOF_EXIT_INVENTORY);
    EXPECT_FALSE(receipt.complete);
    const auto expect_changed_snapshot_blocked = [&] {
        EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                            &request, &receipt));
        EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_HANDLER_ROOTS);
        EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_EXIT_INVENTORY);
        snapshots.front() = *native;
    };
    ++snapshots.front().owner_class_id;
    expect_changed_snapshot_blocked();
    --snapshots.front().owner_function_index;
    expect_changed_snapshot_blocked();
    ++snapshots.front().profile_version;
    expect_changed_snapshot_blocked();
    snapshots.front().abi_key = "different-current-abi";
    expect_changed_snapshot_blocked();
    ++snapshots.front().payload_start;
    expect_changed_snapshot_blocked();
    --snapshots.front().payload_size;
    expect_changed_snapshot_blocked();
    snapshots.front().metadata.has_async_handler = true;
    expect_changed_snapshot_blocked();
    snapshots.front().metadata.synchronous_roots_supported = false;
    expect_changed_snapshot_blocked();
    snapshots.front().metadata.handler_roots = {8};
    expect_changed_snapshot_blocked();
    snapshots.front().metadata.pc_relations.push_back({4, 0, -1, 1});
    expect_changed_snapshot_blocked();
    // Same count with changed PC / try / yield / kind must also revoke proof.
    native->metadata.pc_relations.push_back({4, 0, -1, 1});
    snapshots.front() = *native;
    for (const unsigned field : {0u, 1u, 2u, 3u}) {
        auto& relation = snapshots.front().metadata.pc_relations.front();
        if (field == 0) ++relation.pc_offset;
        if (field == 1) ++relation.try_index;
        if (field == 2) ++relation.yield_index;
        if (field == 3) ++relation.kind;
        expect_changed_snapshot_blocked();
    }
    snapshots.clear();
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    EXPECT_EQ(DARTPLANT_EXCEPTION_METADATA_UNAVAILABLE, receipt.exception_metadata);
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_HANDLER_ROOTS);
    snapshots.push_back(*native);
    native->abi_key = "stale-capability";
    EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_get_function_completeness(fixture.runtime, handle,
                                                                        &request, &receipt));
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_HANDLER_ROOTS);
    EXPECT_TRUE(receipt.blocked_proofs & DARTPLANT_FUNCTION_PROOF_EXIT_INVENTORY);
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handle));
    dartplant_release_hook_handle(handle);
}

TEST_CASE(PreparedReturnGraphReuseRequiresExactOwnerAndHandlerRoots) {
    // Synthetic backend coverage: the helper validates installed graph identity;
    // this test does not claim a live VM metadata capture or native capability.
    PlanFixture fixture({0, 0, 0, 0}, 1);
    fixture.Build();
    fixture.ExistingTargets();
    auto& method = *fixture.plan->entries[0];
    auto& hook = *fixture.hooks.front();
    method.native_exception_metadata =
        std::make_shared<const dartplant::LiveFunctionExceptionSnapshot>();
    method.handler_offsets = {4};
    hook.method_storage->handler_offsets = {4};
    hook.exit_inventory.graph_closed = true;
    hook.exit_inventory.code_start = dartplant::MethodTarget(&method);
    hook.exit_inventory.code_size = dartplant::MethodCodeSize(&method);
    hook.exit_inventory.root_offsets = {0, 4};
    EXPECT_EQ(DARTPLANT_OK, dartplant::CheckPlanReturnRoots(&method));
    hook.exit_inventory.root_offsets = {0};
    EXPECT_EQ(DARTPLANT_ALREADY_HOOKED, dartplant::CheckPlanReturnRoots(&method));
    hook.exit_inventory.root_offsets = {0, 4};
    method.handler_offsets = {8};
    EXPECT_EQ(DARTPLANT_ALREADY_HOOKED, dartplant::CheckPlanReturnRoots(&method));
    method.handler_offsets = {4};
    auto previous = *hook.method_storage;
    hook.method_storage->function =
        std::make_shared<dartplant::DartFunctionHandle>(*method.function);
    ++hook.method_storage->function->owner.image_incarnation_epoch;
    EXPECT_EQ(DARTPLANT_ALREADY_HOOKED, dartplant::CheckPlanReturnRoots(&method));
    hook.method_storage = std::make_unique<DartPlantMethod>(previous);
    EXPECT_EQ(DARTPLANT_OK, dartplant::CheckPlanReturnRoots(&method));
    // Actual subscription publication / partial removal runs on the same
    // physical synthetic target, separately from the native proof above.
    method.native_exception_metadata.reset();
    method.handler_offsets.clear();
    hook.method_storage->handler_offsets.clear();
    DartPlantHookHandle* handles[2]{};
    uint64_t counts[2]{};
    for (size_t i = 0; i < 2; ++i) {
        auto options = fixture.options;
        options.user_data = &counts[i];
        options.on_enter = [](DartPlantInvocation*, void* data) {
            ++*static_cast<uint64_t*>(data);
        };
        EXPECT_EQ(DARTPLANT_OK, dartplant_runtime_install_hook_plan(
                                    fixture.runtime, fixture.plan, &options,
                                    DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handles[i]));
    }
    DartPlantArm64Context context{};
    context.x[15] = 0x1000;
    context.x[29] = 0x1200;
    context.x[30] = 0x1400;
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_TRUE(dartplant_arm64_dispatch_leave_from_tls(9, 0, 0).context != nullptr);
    EXPECT_EQ(1U, counts[0]);
    EXPECT_EQ(1U, counts[1]);
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handles[0]));
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    EXPECT_TRUE(dartplant_arm64_dispatch_leave_from_tls(9, 0, 0).context != nullptr);
    EXPECT_EQ(1U, counts[0]);
    EXPECT_EQ(2U, counts[1]);
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook_handle(handles[1]));
    for (auto* handle : handles) dartplant_release_hook_handle(handle);
}
