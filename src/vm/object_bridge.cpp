// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "vm/object_bridge.h"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <limits>
#include <utility>

#include "core/internal.h"
#include "vm/abi/resolver.h"
#include "vm/runtime_profiles.h"

namespace {

uint64_t CanonicalObservationThread(uint64_t thread) {
#if defined(__aarch64__)
    return thread & UINT64_C(0x00ffffffffffffff);
#else
    return thread;
#endif
}

constexpr size_t kVmAdapterCallbacksV1Size =
    offsetof(DartPlantVmAdapterCallbacks, pin_generated_roots);
constexpr size_t kVmAdapterCallbacksV2Size =
    offsetof(DartPlantVmAdapterCallbacks, enter_generated_to_native);

bool SameIsolate(const DartPlantIsolateIdentity& left, const DartPlantIsolateIdentity& right) {
    return left.isolate == right.isolate && left.isolate_group == right.isolate_group &&
           left.generation == right.generation;
}

bool SameOwner(const DartPlantVmAdapter& adapter) {
    return adapter.owner_thread == std::this_thread::get_id();
}

bool ValidAdapterCallbacks(const DartPlantVmAdapterCallbacks& callbacks) {
    return callbacks.struct_size >= kVmAdapterCallbacksV1Size && callbacks.adapter_version != 0 &&
           callbacks.enter_isolate != nullptr && callbacks.leave_isolate != nullptr &&
           callbacks.enter_scope != nullptr && callbacks.leave_scope != nullptr &&
           callbacks.retain_object != nullptr && callbacks.release_object != nullptr &&
           callbacks.object_kind != nullptr && callbacks.object_to_raw != nullptr &&
           callbacks.object_is_alive != nullptr;
}

bool GeneratedRootCallbacksAvailable(const DartPlantVmAdapterCallbacks& callbacks) {
    return callbacks.struct_size >= kVmAdapterCallbacksV2Size &&
           callbacks.pin_generated_roots != nullptr && callbacks.generated_root_get != nullptr &&
           callbacks.generated_root_set != nullptr && callbacks.unpin_generated_roots != nullptr;
}

bool GeneratedTransitionCallbacksAvailable(const DartPlantVmAdapterCallbacks& callbacks) {
    return callbacks.struct_size >= kVmAdapterCallbacksV2Size +
                                        sizeof(DartPlantEnterGeneratedToNativeCallback) +
                                        sizeof(DartPlantLeaveNativeToGeneratedCallback) &&
           callbacks.enter_generated_to_native != nullptr &&
           callbacks.leave_native_to_generated != nullptr;
}

bool ActiveObjectCallbacksAvailable(const DartPlantVmAdapterCallbacks& callbacks) {
    return callbacks.struct_size >= offsetof(DartPlantVmAdapterCallbacks, read_active_stacktrace) +
                                        sizeof(DartPlantReadActiveObjectCallback) &&
           callbacks.read_active_exception != nullptr &&
           callbacks.read_active_stacktrace != nullptr;
}

bool TypeArgumentsElementCallbackAvailable(const DartPlantVmAdapterCallbacks& callbacks) {
    return callbacks.struct_size >=
               offsetof(DartPlantVmAdapterCallbacks, read_type_arguments_element) +
                   sizeof(DartPlantReadTypeArgumentsElementCallback) &&
           callbacks.read_type_arguments_element != nullptr;
}

bool CapabilityProofCallbackAvailable(const DartPlantVmAdapterCallbacks& callbacks) {
    return callbacks.struct_size >= offsetof(DartPlantVmAdapterCallbacks, prove_capability) +
                                        sizeof(DartPlantProveCapabilityCallback) &&
           callbacks.prove_capability != nullptr;
}

bool LiveHeapObservationCallbacksAvailable(const DartPlantVmAdapterCallbacks& callbacks) {
    return callbacks.struct_size >=
               offsetof(DartPlantVmAdapterCallbacks, end_live_heap_observation) +
                   sizeof(DartPlantEndLiveHeapObservationCallback) &&
           callbacks.begin_live_heap_observation != nullptr &&
           callbacks.end_live_heap_observation != nullptr;
}

uint64_t CapabilityForEvidence(DartPlantVmCapabilityEvidenceKind kind) {
    switch (kind) {
    case DARTPLANT_VM_EVIDENCE_FUNCTION_CODE:
        return DARTPLANT_VM_CAP_FUNCTION_CODE_LAYOUT;
    case DARTPLANT_VM_EVIDENCE_AOT_ENTRY:
        return DARTPLANT_VM_CAP_AOT_ENTRY_LAYOUT;
    case DARTPLANT_VM_EVIDENCE_ARGUMENTS_DESCRIPTOR:
        return DARTPLANT_VM_CAP_ARGUMENTS_DESCRIPTOR_LAYOUT;
    case DARTPLANT_VM_EVIDENCE_FUNCTION_TYPE:
        return DARTPLANT_VM_CAP_FUNCTION_TYPE_LAYOUT;
    case DARTPLANT_VM_EVIDENCE_CLOSURE_CALL:
        return DARTPLANT_VM_CAP_CLOSURE_CALL_LAYOUT;
    case DARTPLANT_VM_EVIDENCE_INVOCATION_CALL_ABI:
        return DARTPLANT_VM_CAP_INVOCATION_CALL_ABI;
    case DARTPLANT_VM_EVIDENCE_EXCEPTION_BRIDGE:
        return DARTPLANT_VM_CAP_EXCEPTION_BRIDGE_LAYOUT;
    }
    return 0;
}

size_t CapabilityIndex(uint64_t capability) {
    if (capability == 0 || (capability & (capability - 1)) != 0) {
        return std::numeric_limits<size_t>::max();
    }
    size_t index = 0;
    while ((capability >>= 1) != 0) ++index;
    return index;
}

void ResetAbiBindingLocked(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) return;
    for (auto& binding : adapter->abi_binding.capabilities) binding = {};
    adapter->abi_binding.artifact_generation = 0;
    adapter->abi_binding.isolate_generation = 0;
}

DartPlantStatus CheckAttachedOwnerLocked(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr || !adapter->attached) {
        dartplant::SetLastError("VM adapter has no attached isolate");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const bool transient_owner = adapter->owner_thread == std::thread::id{};
    if (!transient_owner && !SameOwner(*adapter)) {
        dartplant::SetLastError("VM adapter is owned by another thread");
        return DARTPLANT_VM_THREAD_MISMATCH;
    }
    if (adapter->owner_thread == std::thread::id{}) {
        adapter->owner_thread = std::this_thread::get_id();
    }
    return DARTPLANT_OK;
}

DartPlantStatus CheckEnteredLocked(const DartPlantVmAdapter& adapter) {
    if (!adapter.attached) {
        dartplant::SetLastError("VM adapter has no attached isolate");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (adapter.entered == 0) {
        dartplant::SetLastError("VM adapter scope is not entered");
        return DARTPLANT_VM_SCOPE_REQUIRED;
    }
    if (!SameOwner(adapter)) {
        dartplant::SetLastError("VM adapter is owned by another thread");
        return DARTPLANT_VM_THREAD_MISMATCH;
    }
    return DARTPLANT_OK;
}

// Callers hold adapter.mutex. Only a successful backend release consumes the
// final persistent root; a failure leaves the wrapper and its lease intact.
DartPlantStatus ReleaseObjectHandleLocked(DartPlantObjectHandle* handle) {
    auto* adapter = handle->adapter;
    if (!adapter->attached || !SameIsolate(adapter->isolate, handle->isolate)) {
        dartplant::SetLastError("object handle belongs to another isolate generation");
        return DARTPLANT_VM_ISOLATE_MISMATCH;
    }
    if (!handle->backend_lease || handle->backend_lease.use_count() == 1) {
        const auto status = adapter->callbacks.release_object(
            adapter->user_data, &adapter->isolate, handle->backend_handle, handle->strength);
        if (status != DARTPLANT_OK) return status;
    }
    handle->released = true;
    handle->backend_handle = nullptr;
    handle->backend_lease.reset();
    if (adapter->live_handles != 0) --adapter->live_handles;
    return DARTPLANT_OK;
}

void RetryOwnedHandleReleasesLocked(DartPlantVmAdapter* adapter) {
    if (!adapter->attached || adapter->live_heap_observations != 0 ||
        (adapter->owner_thread != std::thread::id{} && !SameOwner(*adapter)))
        return;
    // Only private wrappers enter this list. No public pointer can retry or
    // borrow them after their last proof/plan/listener owner has gone away.
    auto** pending = &adapter->pending_owned_releases;
    while (auto* handle = *pending) {
        if (ReleaseObjectHandleLocked(handle) != DARTPLANT_OK) {
            pending = &handle->next_owned_release;
            continue;
        }
        *pending = handle->next_owned_release;
        delete handle;
    }
}

}  // namespace

namespace dartplant {

bool VmAdapterIsEntered(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) return false;
    std::lock_guard lock(adapter->mutex);
    return CheckEnteredLocked(*adapter) == DARTPLANT_OK;
}

bool VmAdapterAdmissionOpen(const DartPlantVmAdapter* adapter) {
    return adapter != nullptr && adapter->admission_open.load(std::memory_order_acquire);
}

void VmAdapterCloseAdmission(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) return;
    adapter->admission_open.store(false, std::memory_order_release);
}

void VmAdapterOpenAdmission(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) return;
    adapter->admission_open.store(true, std::memory_order_release);
}

DartPlantStatus VmAdapterCheckQuiescent(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) {
        SetLastError("VM adapter is null");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    RetryOwnedHandleReleasesLocked(adapter);
    if (adapter->hook_refs != 0 || adapter->generated_root_leases != 0 ||
        adapter->generated_native_transitions != 0 || adapter->entered != 0 ||
        adapter->isolate_entered || adapter->live_handles != 0 ||
        adapter->live_heap_observations != 0) {
        SetLastError("VM adapter still has active hooks, callbacks, scopes, or object handles");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    return DARTPLANT_OK;
}

bool VmAdapterSupportsGeneratedRootBridge(const DartPlantVmAdapter* adapter) {
    return adapter != nullptr && GeneratedRootCallbacksAvailable(adapter->callbacks);
}

bool VmAdapterSupportsGeneratedCallbackBridge(const DartPlantVmAdapter* adapter) {
    return adapter != nullptr && GeneratedRootCallbacksAvailable(adapter->callbacks) &&
           GeneratedTransitionCallbacksAvailable(adapter->callbacks);
}

bool VmAdapterSupportsTypeArgumentsElementRead(const DartPlantVmAdapter* adapter) {
    return adapter != nullptr && TypeArgumentsElementCallbackAvailable(adapter->callbacks);
}

bool VmAdapterSupportsCapabilityProof(const DartPlantVmAdapter* adapter) {
    return adapter != nullptr && CapabilityProofCallbackAvailable(adapter->callbacks);
}

DartPlantStatus VmAdapterProveCapability(DartPlantVmAdapter* adapter,
                                         const DartPlantVmCapabilityEvidence& evidence,
                                         DartPlantVmCapabilityProof* out_proof) {
    if (adapter == nullptr || out_proof == nullptr ||
        evidence.struct_size < sizeof(DartPlantVmCapabilityEvidence) ||
        evidence.kind < DARTPLANT_VM_EVIDENCE_FUNCTION_CODE ||
        evidence.kind > DARTPLANT_VM_EVIDENCE_EXCEPTION_BRIDGE ||
        out_proof->struct_size < sizeof(DartPlantVmCapabilityProof)) {
        SetLastError("VM capability proof arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::unique_lock lock(adapter->mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        SetLastError("VM adapter capability proof state is busy");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (!CapabilityProofCallbackAvailable(adapter->callbacks)) {
        SetLastError("VM adapter has no capability proof bridge");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (!adapter->admission_open.load(std::memory_order_acquire)) {
        SetLastError("VM adapter is quiescing and rejects capability proof");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    const bool transient_owner = adapter->owner_thread == std::thread::id{};
    const DartPlantStatus owner = CheckAttachedOwnerLocked(adapter);
    if (owner != DARTPLANT_OK) return owner;
    if (adapter->live_heap_observations != 0) {
        SetLastError("VM adapter has an active live heap observation");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    const DartPlantStatus status = adapter->callbacks.prove_capability(
        adapter->user_data, &adapter->isolate, &evidence, out_proof);
    if (transient_owner && !adapter->isolate_entered && adapter->entered == 0 &&
        adapter->generated_root_leases == 0 && adapter->generated_native_transitions == 0) {
        adapter->owner_thread = {};
    }
    if (status != DARTPLANT_OK) return status;
    if (evidence.kind == DARTPLANT_VM_EVIDENCE_EXCEPTION_BRIDGE &&
        out_proof->resolved_target == 0) {
        SetLastError("VM exception bridge proof did not resolve a JumpToFrame target");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    const uint64_t expected_capability = CapabilityForEvidence(evidence.kind);
    const size_t capability_index = CapabilityIndex(expected_capability);
    if (capability_index >= adapter->abi_binding.capabilities.size() ||
        out_proof->capability != expected_capability || out_proof->profile_version == 0 ||
        out_proof->artifact_generation == 0 ||
        out_proof->isolate_generation != adapter->isolate.generation) {
        SetLastError("VM capability proof returned an invalid binding record");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    const RuntimeProfileRecord* profile = FindRuntimeProfileByVersion(out_proof->profile_version);
    if (profile == nullptr) {
        SetLastError("VM capability proof selected an unknown runtime profile");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    if (adapter->abi_binding.artifact_generation != 0 &&
        (adapter->abi_binding.artifact_generation != out_proof->artifact_generation ||
         adapter->abi_binding.isolate_generation != out_proof->isolate_generation)) {
        ResetAbiBindingLocked(adapter);
    }
    adapter->abi_binding.artifact_generation = out_proof->artifact_generation;
    adapter->abi_binding.isolate_generation = out_proof->isolate_generation;
    auto& established = adapter->abi_binding.capabilities[capability_index];
    if (established.proof.capability == expected_capability &&
        established.proof.profile_version != out_proof->profile_version) {
        SetLastError("VM capability proof changed profile within one generation");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    established.proof = *out_proof;
    established.profile = profile;
    return status;
}

DartPlantStatus VmAdapterGetCapabilityBinding(const DartPlantVmAdapter* adapter,
                                              uint64_t capability,
                                              DartPlantVmCapabilityProof* out_proof,
                                              const RuntimeProfileRecord** out_profile) {
    if (adapter == nullptr || out_proof == nullptr ||
        out_proof->struct_size < sizeof(DartPlantVmCapabilityProof)) {
        SetLastError("VM capability binding arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    if (!adapter->attached || !adapter->admission_open.load(std::memory_order_acquire)) {
        SetLastError("VM capability binding is unavailable");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    const size_t index = CapabilityIndex(capability);
    if (index >= adapter->abi_binding.capabilities.size()) {
        SetLastError("VM capability binding is invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    const auto& binding = adapter->abi_binding.capabilities[index];
    const auto& proof = binding.proof;
    if (proof.capability != capability || proof.profile_version == 0 ||
        proof.artifact_generation != adapter->abi_binding.artifact_generation ||
        proof.isolate_generation != adapter->abi_binding.isolate_generation ||
        proof.isolate_generation != adapter->isolate.generation || binding.profile == nullptr) {
        SetLastError("VM capability has not been verified for the current generation");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    *out_proof = proof;
    if (out_profile != nullptr) *out_profile = binding.profile;
    return DARTPLANT_OK;
}

void VmAdapterInvalidateAbiBinding(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) return;
    std::lock_guard lock(adapter->mutex);
    ResetAbiBindingLocked(adapter);
}

DartPlantStatus VmAdapterBeginLiveHeapObservation(DartPlantVmAdapter* adapter, uint64_t thread,
                                                  void** out_lease) {
    if (adapter == nullptr || thread == 0 || out_lease == nullptr) {
        SetLastError("live heap observation arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    *out_lease = nullptr;
    std::lock_guard lock(adapter->mutex);
    if (!adapter->attached || !adapter->admission_open.load(std::memory_order_acquire)) {
        SetLastError("VM adapter is unavailable for live heap observation");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (!LiveHeapObservationCallbacksAvailable(adapter->callbacks)) {
        SetLastError("VM adapter has no moving-GC observation bridge");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const bool nested_generated_callback = adapter->generated_native_transitions == 1 &&
                                           adapter->generated_root_leases != 0 &&
                                           adapter->entered != 0 && !adapter->isolate_entered;
    const bool standalone_native = adapter->generated_native_transitions == 0 &&
                                   adapter->entered == 0 && !adapter->isolate_entered;
    if ((!nested_generated_callback && !standalone_native) ||
        adapter->live_heap_observations != 0) {
        SetLastError("VM adapter state is busy for live heap observation");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    const bool transient_owner = adapter->owner_thread == std::thread::id{};
    if (!transient_owner && !SameOwner(*adapter)) {
        SetLastError("VM adapter is owned by another thread");
        return DARTPLANT_VM_THREAD_MISMATCH;
    }
    adapter->owner_thread = std::this_thread::get_id();
    void* lease = nullptr;
    const DartPlantStatus status = adapter->callbacks.begin_live_heap_observation(
        adapter->user_data, &adapter->isolate, thread, &lease);
    if (status != DARTPLANT_OK) {
        if (transient_owner) adapter->owner_thread = {};
        return status;
    }
    if (lease == nullptr) {
        if (transient_owner) adapter->owner_thread = {};
        SetLastError("VM adapter returned a null live heap observation lease");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    adapter->live_heap_observations = 1;
    adapter->live_heap_observation_thread = std::this_thread::get_id();
    adapter->live_heap_observation_vm_thread = CanonicalObservationThread(thread);
    adapter->live_heap_observation_lease = lease;
    *out_lease = lease;
    return DARTPLANT_OK;
}

DartPlantStatus VmAdapterEndLiveHeapObservation(DartPlantVmAdapter* adapter, void* lease) {
    if (adapter == nullptr || lease == nullptr) {
        SetLastError("live heap observation release arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    if (adapter->live_heap_observations != 1 ||
        adapter->live_heap_observation_thread != std::this_thread::get_id() ||
        adapter->live_heap_observation_lease != lease ||
        !LiveHeapObservationCallbacksAvailable(adapter->callbacks)) {
        SetLastError("live heap observation is unavailable on this thread");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    const DartPlantStatus status =
        adapter->callbacks.end_live_heap_observation(adapter->user_data, &adapter->isolate, lease);
    if (status == DARTPLANT_OK) {
        adapter->live_heap_observations = 0;
        adapter->live_heap_observation_thread = {};
        adapter->live_heap_observation_vm_thread = 0;
        adapter->live_heap_observation_lease = nullptr;
        if (!adapter->isolate_entered && adapter->entered == 0 &&
            adapter->generated_root_leases == 0 && adapter->generated_native_transitions == 0) {
            adapter->owner_thread = {};
        }
    }
    return status;
}

bool VmAdapterOwnsLiveHeapObservation(const DartPlantVmAdapter* adapter, uint64_t thread,
                                      const void* lease) {
    if (adapter == nullptr || thread == 0 || lease == nullptr) return false;
    std::lock_guard lock(adapter->mutex);
    return adapter->attached && adapter->admission_open.load(std::memory_order_acquire) &&
           adapter->live_heap_observations == 1 &&
           adapter->live_heap_observation_thread == std::this_thread::get_id() &&
           adapter->live_heap_observation_vm_thread == CanonicalObservationThread(thread) &&
           adapter->live_heap_observation_lease == lease && SameOwner(*adapter);
}

void VmAdapterRetainHook(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) return;
    std::lock_guard lock(adapter->mutex);
    ++adapter->hook_refs;
}

void VmAdapterReleaseHook(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) return;
    std::lock_guard lock(adapter->mutex);
    if (adapter->hook_refs != 0) --adapter->hook_refs;
}

DartPlantStatus VmAdapterPinGeneratedRoots(DartPlantVmAdapter* adapter, const uint64_t* raw_values,
                                           uint32_t value_count, void** out_root_lease) {
    if (adapter == nullptr || raw_values == nullptr || value_count == 0 ||
        out_root_lease == nullptr) {
        SetLastError("generated root pin arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    *out_root_lease = nullptr;
    std::unique_lock lock(adapter->mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        SetLastError("VM adapter generated-root state is busy");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (!GeneratedRootCallbacksAvailable(adapter->callbacks)) {
        SetLastError("VM adapter has no generated-root bridge");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const DartPlantStatus owner = CheckAttachedOwnerLocked(adapter);
    if (owner != DARTPLANT_OK) return owner;
    if (adapter->generated_native_transitions != 0 || adapter->entered != 0 ||
        adapter->live_heap_observations != 0) {
        SetLastError("generated roots must be pinned while the mutator is in generated state");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    void* lease = nullptr;
    const DartPlantStatus status = adapter->callbacks.pin_generated_roots(
        adapter->user_data, &adapter->isolate, raw_values, value_count, &lease);
    if (status != DARTPLANT_OK) return status;
    if (lease == nullptr) {
        SetLastError("VM adapter returned a null generated-root lease");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    ++adapter->generated_root_leases;
    *out_root_lease = lease;
    return DARTPLANT_OK;
}

DartPlantStatus VmAdapterGeneratedRootGet(DartPlantVmAdapter* adapter, void* root_lease,
                                          uint32_t index, uint64_t* out_raw) {
    if (adapter == nullptr || root_lease == nullptr || out_raw == nullptr) {
        SetLastError("generated root read arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    if (!GeneratedRootCallbacksAvailable(adapter->callbacks) ||
        adapter->generated_root_leases == 0) {
        SetLastError("generated root lease is unavailable");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const DartPlantStatus entered = CheckEnteredLocked(*adapter);
    if (entered != DARTPLANT_OK) return entered;
    return adapter->callbacks.generated_root_get(adapter->user_data, &adapter->isolate, root_lease,
                                                 index, out_raw);
}

DartPlantStatus VmAdapterGeneratedRootSet(DartPlantVmAdapter* adapter, void* root_lease,
                                          uint32_t index, uint64_t raw) {
    if (adapter == nullptr || root_lease == nullptr) {
        SetLastError("generated root write arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    if (!GeneratedRootCallbacksAvailable(adapter->callbacks) ||
        adapter->generated_root_leases == 0) {
        SetLastError("generated root lease is unavailable");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const DartPlantStatus entered = CheckEnteredLocked(*adapter);
    if (entered != DARTPLANT_OK) return entered;
    return adapter->callbacks.generated_root_set(adapter->user_data, &adapter->isolate, root_lease,
                                                 index, raw);
}

DartPlantStatus VmAdapterUnpinGeneratedRoots(DartPlantVmAdapter* adapter, void* root_lease,
                                             uint64_t* out_raw_values, uint32_t value_count) {
    if (adapter == nullptr || root_lease == nullptr || out_raw_values == nullptr ||
        value_count == 0) {
        SetLastError("generated root unpin arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::unique_lock lock(adapter->mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        SetLastError("VM adapter generated/native transition state is busy");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (!GeneratedRootCallbacksAvailable(adapter->callbacks) ||
        adapter->generated_root_leases == 0) {
        SetLastError("generated root lease is unavailable");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const DartPlantStatus owner = CheckAttachedOwnerLocked(adapter);
    if (owner != DARTPLANT_OK) return owner;
    if (adapter->generated_native_transitions != 0 || adapter->entered != 0 ||
        adapter->live_heap_observations != 0) {
        SetLastError("generated roots can only be unpinned after returning to generated state");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    const DartPlantStatus status = adapter->callbacks.unpin_generated_roots(
        adapter->user_data, &adapter->isolate, root_lease, out_raw_values, value_count);
    if (status != DARTPLANT_OK) return status;
    --adapter->generated_root_leases;
    if (adapter->generated_root_leases == 0 && !adapter->isolate_entered) {
        adapter->owner_thread = {};
    }
    return DARTPLANT_OK;
}

DartPlantStatus VmAdapterEnterGeneratedToNative(DartPlantVmAdapter* adapter,
                                                const DartPlantGeneratedTransitionFrame* frame,
                                                void* root_lease) {
    if (adapter == nullptr || frame == nullptr ||
        frame->struct_size < sizeof(DartPlantGeneratedTransitionFrame) || root_lease == nullptr) {
        SetLastError("generated-to-native transition arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::unique_lock lock(adapter->mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        SetLastError("VM adapter generated/native transition state is busy");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (!GeneratedTransitionCallbacksAvailable(adapter->callbacks) ||
        adapter->generated_root_leases == 0) {
        SetLastError("VM adapter has no complete generated callback bridge");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const DartPlantStatus owner = CheckAttachedOwnerLocked(adapter);
    if (owner != DARTPLANT_OK) return owner;
    if (adapter->generated_native_transitions != 0 || adapter->entered != 0 ||
        adapter->live_heap_observations != 0) {
        SetLastError("VM adapter already has a generated/native transition or scope");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    const DartPlantStatus status = adapter->callbacks.enter_generated_to_native(
        adapter->user_data, &adapter->isolate, frame, root_lease);
    if (status != DARTPLANT_OK) return status;
    ++adapter->generated_native_transitions;
    return DARTPLANT_OK;
}

DartPlantStatus VmAdapterLeaveNativeToGenerated(DartPlantVmAdapter* adapter,
                                                const DartPlantGeneratedTransitionFrame* frame,
                                                void* root_lease) {
    if (adapter == nullptr || frame == nullptr ||
        frame->struct_size < sizeof(DartPlantGeneratedTransitionFrame) || root_lease == nullptr) {
        SetLastError("native-to-generated transition arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    if (!GeneratedTransitionCallbacksAvailable(adapter->callbacks) ||
        adapter->generated_native_transitions == 0 || adapter->generated_root_leases == 0) {
        SetLastError("VM adapter generated/native transition is not active");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (adapter->live_heap_observations != 0) {
        SetLastError(
            "generated/native transition cannot leave while live heap observation is active");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (!SameOwner(*adapter)) {
        SetLastError("VM adapter is owned by another thread");
        return DARTPLANT_VM_THREAD_MISMATCH;
    }
    if (adapter->entered != 0) {
        SetLastError("VM adapter scope must be left before returning to generated state");
        return DARTPLANT_VM_SCOPE_REQUIRED;
    }
    const DartPlantStatus status = adapter->callbacks.leave_native_to_generated(
        adapter->user_data, &adapter->isolate, frame, root_lease);
    if (status != DARTPLANT_OK) return status;
    --adapter->generated_native_transitions;
    return DARTPLANT_OK;
}

DartPlantStatus ReadActiveObject(DartPlantVmAdapter* adapter,
                                 DartPlantReadActiveObjectCallback callback, uint64_t* out_raw) {
    if (adapter == nullptr || out_raw == nullptr) {
        SetLastError("active object read arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    if (!ActiveObjectCallbacksAvailable(adapter->callbacks)) {
        SetLastError("VM adapter has no active exception object bridge");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (!adapter->attached) {
        SetLastError("VM adapter has no attached isolate");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (!SameOwner(*adapter)) {
        SetLastError("VM adapter is owned by another thread");
        return DARTPLANT_VM_THREAD_MISMATCH;
    }
    if (adapter->generated_native_transitions != 0 || adapter->live_heap_observations != 0 ||
        (GeneratedTransitionCallbacksAvailable(adapter->callbacks) && adapter->entered != 0)) {
        SetLastError("active exception objects can only be read in generated state");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    return callback(adapter->user_data, &adapter->isolate, out_raw);
}

DartPlantStatus VmAdapterReadActiveException(DartPlantVmAdapter* adapter, uint64_t* out_raw) {
    return ReadActiveObject(
        adapter, adapter == nullptr ? nullptr : adapter->callbacks.read_active_exception, out_raw);
}

DartPlantStatus VmAdapterReadActiveStacktrace(DartPlantVmAdapter* adapter, uint64_t* out_raw) {
    return ReadActiveObject(
        adapter, adapter == nullptr ? nullptr : adapter->callbacks.read_active_stacktrace, out_raw);
}

DartPlantStatus VmAdapterReadTypeArgumentsElementGenerated(DartPlantVmAdapter* adapter,
                                                           uint64_t type_arguments_raw,
                                                           uint32_t index, uint64_t* out_raw) {
    if (adapter == nullptr || out_raw == nullptr) {
        SetLastError("TypeArguments element read arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::unique_lock lock(adapter->mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
        SetLastError("VM adapter TypeArguments state is busy");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (!TypeArgumentsElementCallbackAvailable(adapter->callbacks)) {
        SetLastError("VM adapter has no TypeArguments element bridge");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const DartPlantStatus owner = CheckAttachedOwnerLocked(adapter);
    if (owner != DARTPLANT_OK) return owner;
    if (adapter->generated_native_transitions != 0 || adapter->entered != 0 ||
        adapter->live_heap_observations != 0) {
        SetLastError("TypeArguments elements must be captured while Dart is still generated");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    return adapter->callbacks.read_type_arguments_element(adapter->user_data, &adapter->isolate,
                                                          type_arguments_raw, index, out_raw);
}

DartPlantStatus VmAdapterCheckHandle(const DartPlantVmAdapter* adapter,
                                     const DartPlantObjectHandle* handle) {
    if (adapter == nullptr || handle == nullptr || handle->adapter != adapter || handle->released ||
        handle->adapter_version != adapter->callbacks.adapter_version) {
        SetLastError("object handle is invalid");
        return DARTPLANT_OBJECT_HANDLE_INVALID;
    }
    std::lock_guard lock(adapter->mutex);
    if (!SameIsolate(adapter->isolate, handle->isolate)) {
        SetLastError("object handle belongs to another isolate generation");
        return DARTPLANT_VM_ISOLATE_MISMATCH;
    }
    return CheckEnteredLocked(*adapter);
}

template <typename Info, typename Callback>
DartPlantStatus ObserveReceiverInfo(DartPlantVmAdapter* adapter, void* receiver_roots,
                                    uint32_t receiver_root_index,
                                    const DartPlantObjectHandle* expected_type, Info* out_info,
                                    size_t callback_end,
                                    Callback DartPlantVmAdapterCallbacks::* callback_member,
                                    uint8_t Info::* comparison) {
    if (out_info == nullptr || out_info->struct_size < sizeof(*out_info)) {
        SetLastError("receiver type output is invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    *out_info = {};
    out_info->struct_size = sizeof(*out_info);
    if (adapter == nullptr || receiver_roots == nullptr || expected_type == nullptr) {
        SetLastError("receiver type handles are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    const DartPlantStatus entered = CheckEnteredLocked(*adapter);
    if (entered != DARTPLANT_OK) return entered;
    if (adapter->live_heap_observations != 0 || adapter->generated_native_transitions == 0 ||
        adapter->generated_root_leases == 0) {
        SetLastError("receiver type observation is unavailable while the adapter is busy");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    for (const auto* handle : {expected_type}) {
        if (handle->adapter != adapter || handle->released || handle->backend_handle == nullptr ||
            handle->adapter_version != adapter->callbacks.adapter_version ||
            handle->strength != DARTPLANT_OBJECT_STRONG) {
            SetLastError("receiver type proof requires strong handles from the current adapter");
            return DARTPLANT_OBJECT_HANDLE_INVALID;
        }
        if (!SameIsolate(adapter->isolate, handle->isolate)) {
            SetLastError("receiver type handle belongs to another isolate generation");
            return DARTPLANT_VM_ISOLATE_MISMATCH;
        }
    }
    if (adapter->callbacks.struct_size < callback_end ||
        adapter->callbacks.*callback_member == nullptr) {
        SetLastError("VM adapter has no native receiver type observation");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    Info info{};
    info.struct_size = sizeof(info);
    const auto status = (adapter->callbacks.*callback_member)(adapter->user_data, &adapter->isolate,
                                                              receiver_roots, receiver_root_index,
                                                              expected_type->backend_handle, &info);
    if (status != DARTPLANT_OK) return status;
    if (info.struct_size != sizeof(info) || info.class_id == 0 || info.*comparison > 1) {
        SetLastError("VM adapter returned invalid receiver type evidence");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    *out_info = info;
    return DARTPLANT_OK;
}

DartPlantStatus VmAdapterProveReceiverType(DartPlantVmAdapter* adapter, void* receiver_roots,
                                           uint32_t receiver_root_index,
                                           const DartPlantObjectHandle* expected_type,
                                           DartPlantReceiverTypeInfo* out_info) {
    return ObserveReceiverInfo(
        adapter, receiver_roots, receiver_root_index, expected_type, out_info,
        offsetof(DartPlantVmAdapterCallbacks, prove_receiver_type) +
            sizeof(DartPlantProveReceiverTypeCallback),
        &DartPlantVmAdapterCallbacks::prove_receiver_type, &DartPlantReceiverTypeInfo::exact_match);
}

DartPlantStatus VmAdapterProveReceiverSubtype(DartPlantVmAdapter* adapter, void* receiver_roots,
                                              uint32_t receiver_root_index,
                                              const DartPlantObjectHandle* expected_type,
                                              DartPlantReceiverSubtypeInfo* out_info) {
    return ObserveReceiverInfo(adapter, receiver_roots, receiver_root_index, expected_type,
                               out_info,
                               offsetof(DartPlantVmAdapterCallbacks, prove_receiver_subtype) +
                                   sizeof(DartPlantProveReceiverSubtypeCallback),
                               &DartPlantVmAdapterCallbacks::prove_receiver_subtype,
                               &DartPlantReceiverSubtypeInfo::is_subtype);
}

DartPlantStatus VmAdapterRetainObject(DartPlantVmAdapter* adapter, uint64_t raw,
                                      DartPlantObjectStrength strength,
                                      DartPlantObjectHandle** out_handle) {
    if (adapter == nullptr || out_handle == nullptr) {
        SetLastError("VM object retain arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    *out_handle = nullptr;
    std::lock_guard lock(adapter->mutex);
    if (!adapter->admission_open.load(std::memory_order_acquire) &&
        adapter->generated_native_transitions == 0) {
        SetLastError("VM adapter is quiescing and rejects new object retention");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    const DartPlantStatus entered = CheckEnteredLocked(*adapter);
    if (entered != DARTPLANT_OK) return entered;

    // Allocate wrapper ownership before retaining a backend root. A later
    // allocation failure must not strand an already-retained persistent handle.
    auto handle = std::make_unique<DartPlantObjectHandle>();
    auto lease = std::make_shared<DartPlantObjectBackendLease>();
    void* backend_handle = nullptr;
    const DartPlantStatus retained = adapter->callbacks.retain_object(
        adapter->user_data, &adapter->isolate, raw, strength, &backend_handle);
    if (retained != DARTPLANT_OK || backend_handle == nullptr) {
        if (retained == DARTPLANT_OK) SetLastError("VM adapter returned a null object handle");
        return retained == DARTPLANT_OK ? DARTPLANT_OBJECT_HANDLE_INVALID : retained;
    }

    DartPlantObjectKind kind = DARTPLANT_OBJECT_UNKNOWN;
    const DartPlantStatus classified = adapter->callbacks.object_kind(
        adapter->user_data, &adapter->isolate, backend_handle, &kind);
    if (classified != DARTPLANT_OK) {
        adapter->callbacks.release_object(adapter->user_data, &adapter->isolate, backend_handle,
                                          strength);
        return classified;
    }

    handle->adapter = adapter;
    handle->adapter_version = adapter->callbacks.adapter_version;
    handle->isolate = adapter->isolate;
    handle->strength = strength;
    handle->kind = kind;
    handle->backend_handle = backend_handle;
    lease->backend_handle = backend_handle;
    handle->backend_lease = std::move(lease);
    ++adapter->live_handles;
    *out_handle = handle.release();
    return DARTPLANT_OK;
}

DartPlantStatus VmAdapterCloneStrongHandle(const DartPlantObjectHandle* source, uint64_t thread,
                                           DartPlantObjectHandle** out_handle) {
    if (out_handle) *out_handle = nullptr;
    if (!source || !source->adapter || !out_handle || !thread) {
        SetLastError("strong object clone arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    auto* adapter = source->adapter;
    std::lock_guard lock(adapter->mutex);
    const auto entered = CheckEnteredLocked(*adapter);
    if (entered != DARTPLANT_OK) return entered;
    if (!adapter->admission_open.load(std::memory_order_acquire)) {
        SetLastError("VM adapter is quiescing and rejects strong object clones");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (source->released || source->strength != DARTPLANT_OBJECT_STRONG ||
        source->adapter_version != adapter->callbacks.adapter_version || !source->backend_handle ||
        !source->backend_lease || source->backend_lease->backend_handle != source->backend_handle) {
        SetLastError("strong object clone requires a live rooted strong handle");
        return DARTPLANT_OBJECT_HANDLE_INVALID;
    }
    if (!SameIsolate(adapter->isolate, source->isolate)) {
        SetLastError("strong object clone belongs to another isolate generation");
        return DARTPLANT_VM_ISOLATE_MISMATCH;
    }
    try {
        auto clone = std::make_unique<DartPlantObjectHandle>(*source);
        clone->next_owned_release = nullptr;
        ++adapter->live_handles;
        *out_handle = clone.release();
        return DARTPLANT_OK;
    } catch (...) {
        SetLastError("strong object clone allocation failed");
        return DARTPLANT_OBJECT_HANDLE_INVALID;
    }
}

void VmAdapterReleaseOwnedHandle(DartPlantObjectHandle* handle) noexcept {
    if (handle == nullptr) return;
    auto* adapter = handle->adapter;
    std::lock_guard lock(adapter->mutex);
    if (ReleaseObjectHandleLocked(handle) == DARTPLANT_OK) {
        // Private clones have no public pointer that needs a tombstone.
        delete handle;
        return;
    }
    handle->next_owned_release = adapter->pending_owned_releases;
    adapter->pending_owned_releases = handle;
}

DartPlantStatus VmAdapterSetRaw(const DartPlantObjectHandle* handle, uint64_t* out_raw) {
    if (handle == nullptr || out_raw == nullptr || handle->adapter == nullptr || handle->released) {
        SetLastError("object handle is invalid");
        return DARTPLANT_OBJECT_HANDLE_INVALID;
    }
    DartPlantVmAdapter* adapter = handle->adapter;
    std::lock_guard lock(adapter->mutex);
    const DartPlantStatus entered = CheckEnteredLocked(*adapter);
    if (entered != DARTPLANT_OK) return entered;
    if (!SameIsolate(adapter->isolate, handle->isolate)) {
        SetLastError("object handle belongs to another isolate generation");
        return DARTPLANT_VM_ISOLATE_MISMATCH;
    }
    return adapter->callbacks.object_to_raw(adapter->user_data, &adapter->isolate,
                                            handle->backend_handle, out_raw);
}

}  // namespace dartplant

extern "C" {

DARTPLANT_EXPORT DartPlantStatus
dartplant_vm_adapter_create(const DartPlantVmAdapterCallbacks* callbacks, void* user_data,
                            DartPlantVmAdapter** out_adapter) {
    if (callbacks == nullptr || out_adapter == nullptr || !ValidAdapterCallbacks(*callbacks) ||
        (callbacks->adapter_version >= 4 && !CapabilityProofCallbackAvailable(*callbacks)) ||
        (callbacks->adapter_version >= 5 && !LiveHeapObservationCallbacksAvailable(*callbacks))) {
        dartplant::SetLastError("VM adapter callbacks are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    auto* adapter = new DartPlantVmAdapter;
    adapter->abi_binding.capabilities.resize(dartplant::vm_abi::CapabilityRegistrySize());
    std::memset(&adapter->callbacks, 0, sizeof(adapter->callbacks));
    std::memcpy(&adapter->callbacks, callbacks,
                std::min<size_t>(callbacks->struct_size, sizeof(adapter->callbacks)));
    adapter->user_data = user_data;
    *out_adapter = adapter;
    return DARTPLANT_OK;
}

DARTPLANT_EXPORT DartPlantStatus dartplant_vm_adapter_destroy(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) {
        dartplant::SetLastError("VM adapter is null");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::unique_lock lock(adapter->mutex);
    if (adapter->attached || adapter->entered != 0 || adapter->isolate_entered ||
        adapter->live_handles != 0 || adapter->hook_refs != 0 ||
        adapter->generated_root_leases != 0 || adapter->generated_native_transitions != 0 ||
        adapter->live_heap_observations != 0) {
        dartplant::SetLastError("VM adapter still owns an isolate, scope, or object handle");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    lock.unlock();
    for (DartPlantObjectHandle* handle : adapter->released_handles) delete handle;
    delete adapter;
    return DARTPLANT_OK;
}

DARTPLANT_EXPORT DartPlantStatus dartplant_vm_adapter_attach_isolate(
    DartPlantVmAdapter* adapter, const DartPlantIsolateIdentity* isolate) {
    if (adapter == nullptr || isolate == nullptr) {
        dartplant::SetLastError("VM adapter isolate arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    if (!adapter->admission_open.load(std::memory_order_acquire)) {
        dartplant::SetLastError("VM adapter is quiescing and rejects new isolate attachment");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (adapter->attached || adapter->entered != 0) {
        dartplant::SetLastError("VM adapter already has an isolate");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    adapter->isolate = *isolate;
    ResetAbiBindingLocked(adapter);
    adapter->attached = true;
    return DARTPLANT_OK;
}

DARTPLANT_EXPORT DartPlantStatus dartplant_vm_adapter_detach_isolate(
    DartPlantVmAdapter* adapter, const DartPlantIsolateIdentity* isolate) {
    if (adapter == nullptr || isolate == nullptr) {
        dartplant::SetLastError("VM adapter isolate arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    if (!adapter->attached || !SameIsolate(adapter->isolate, *isolate)) {
        dartplant::SetLastError("VM adapter isolate does not match");
        return DARTPLANT_VM_ISOLATE_MISMATCH;
    }
    RetryOwnedHandleReleasesLocked(adapter);
    if (adapter->entered != 0 || adapter->isolate_entered || adapter->live_handles != 0 ||
        adapter->hook_refs != 0 || adapter->generated_root_leases != 0 ||
        adapter->generated_native_transitions != 0 || adapter->live_heap_observations != 0) {
        dartplant::SetLastError("VM adapter isolate still has active scopes, handles, or hooks");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    adapter->attached = false;
    ResetAbiBindingLocked(adapter);
    adapter->isolate = {};
    adapter->owner_thread = {};
    return DARTPLANT_OK;
}

DARTPLANT_EXPORT DartPlantStatus dartplant_vm_enter_isolate(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) {
        dartplant::SetLastError("VM adapter is null");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    if (!adapter->admission_open.load(std::memory_order_acquire)) {
        dartplant::SetLastError("VM adapter is quiescing and rejects new isolate entry");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (!adapter->attached) {
        dartplant::SetLastError("VM adapter has no attached isolate");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (adapter->entered != 0 || adapter->isolate_entered || adapter->live_heap_observations != 0) {
        dartplant::SetLastError("VM adapter already has an entered isolate or scope");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (adapter->owner_thread != std::thread::id{} && !SameOwner(*adapter)) {
        dartplant::SetLastError("VM adapter is owned by another thread");
        return DARTPLANT_VM_THREAD_MISMATCH;
    }
    adapter->owner_thread = std::this_thread::get_id();
    const DartPlantStatus status =
        adapter->callbacks.enter_isolate(adapter->user_data, &adapter->isolate);
    if (status != DARTPLANT_OK) return status;
    adapter->isolate_entered = true;
    return DARTPLANT_OK;
}

DARTPLANT_EXPORT DartPlantStatus dartplant_vm_leave_isolate(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) {
        dartplant::SetLastError("VM adapter is null");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    if (!adapter->isolate_entered || adapter->entered != 0 || !SameOwner(*adapter)) {
        dartplant::SetLastError("VM isolate cannot be left while scopes are active");
        return adapter->entered != 0 ? DARTPLANT_VM_SCOPE_REQUIRED : DARTPLANT_VM_THREAD_MISMATCH;
    }
    const DartPlantStatus isolate_status =
        adapter->callbacks.leave_isolate(adapter->user_data, &adapter->isolate);
    if (isolate_status != DARTPLANT_OK) return isolate_status;
    adapter->isolate_entered = false;
    adapter->owner_thread = {};
    return DARTPLANT_OK;
}

DARTPLANT_EXPORT DartPlantStatus dartplant_vm_enter_scope(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) {
        dartplant::SetLastError("VM adapter is null");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    if (!adapter->admission_open.load(std::memory_order_acquire) &&
        adapter->generated_native_transitions == 0) {
        dartplant::SetLastError("VM adapter is quiescing and rejects new scope entry");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (!adapter->attached) {
        dartplant::SetLastError("VM adapter has no attached isolate");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (adapter->live_heap_observations != 0) {
        dartplant::SetLastError("VM adapter has an active live heap observation");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (adapter->entered != 0 && !SameOwner(*adapter)) {
        dartplant::SetLastError("VM adapter is owned by another thread");
        return DARTPLANT_VM_THREAD_MISMATCH;
    }
    if (adapter->entered == 0) adapter->owner_thread = std::this_thread::get_id();
    const DartPlantStatus status =
        adapter->callbacks.enter_scope(adapter->user_data, &adapter->isolate);
    if (status != DARTPLANT_OK) return status;
    ++adapter->entered;
    RetryOwnedHandleReleasesLocked(adapter);
    return DARTPLANT_OK;
}

DARTPLANT_EXPORT DartPlantStatus dartplant_vm_leave_scope(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) {
        dartplant::SetLastError("VM adapter is null");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(adapter->mutex);
    const DartPlantStatus entered = CheckEnteredLocked(*adapter);
    if (entered != DARTPLANT_OK) return entered;
    // Dart persistent-handle deletion needs the current isolate group. Give
    // adapters that require this context a retry before leaving the scope.
    RetryOwnedHandleReleasesLocked(adapter);
    const DartPlantStatus status =
        adapter->callbacks.leave_scope(adapter->user_data, &adapter->isolate);
    if (status != DARTPLANT_OK) return status;
    --adapter->entered;
    if (adapter->entered == 0 && !adapter->isolate_entered && adapter->generated_root_leases == 0 &&
        adapter->generated_native_transitions == 0) {
        adapter->owner_thread = {};
    }
    return DARTPLANT_OK;
}

DARTPLANT_EXPORT DartPlantStatus dartplant_object_retain(DartPlantVmAdapter* adapter, uint64_t raw,
                                                         DartPlantObjectStrength strength,
                                                         DartPlantObjectHandle** out_handle) {
    return dartplant::VmAdapterRetainObject(adapter, raw, strength, out_handle);
}

DARTPLANT_EXPORT DartPlantStatus dartplant_object_release(DartPlantObjectHandle* handle) {
    if (handle == nullptr || handle->adapter == nullptr || handle->released) {
        dartplant::SetLastError("object handle is invalid");
        return DARTPLANT_OBJECT_HANDLE_INVALID;
    }
    DartPlantVmAdapter* adapter = handle->adapter;
    std::lock_guard lock(adapter->mutex);
    const auto status = ReleaseObjectHandleLocked(handle);
    if (status != DARTPLANT_OK) return status;
    adapter->released_handles.push_back(handle);
    return DARTPLANT_OK;
}

DARTPLANT_EXPORT DartPlantStatus dartplant_object_kind(const DartPlantObjectHandle* handle,
                                                       DartPlantObjectKind* out_kind) {
    if (handle == nullptr || out_kind == nullptr || handle->released) {
        dartplant::SetLastError("object handle is invalid");
        return DARTPLANT_OBJECT_HANDLE_INVALID;
    }
    *out_kind = handle->kind;
    return DARTPLANT_OK;
}

DARTPLANT_EXPORT DartPlantStatus dartplant_object_to_raw(const DartPlantObjectHandle* handle,
                                                         uint64_t* out_raw) {
    return dartplant::VmAdapterSetRaw(handle, out_raw);
}

DARTPLANT_EXPORT DartPlantStatus dartplant_object_is_alive(const DartPlantObjectHandle* handle,
                                                           uint8_t* out_alive) {
    if (handle == nullptr || out_alive == nullptr || handle->adapter == nullptr ||
        handle->released) {
        dartplant::SetLastError("object handle is invalid");
        return DARTPLANT_OBJECT_HANDLE_INVALID;
    }
    DartPlantVmAdapter* adapter = handle->adapter;
    std::lock_guard lock(adapter->mutex);
    const DartPlantStatus entered = CheckEnteredLocked(*adapter);
    if (entered != DARTPLANT_OK) return entered;
    if (!SameIsolate(adapter->isolate, handle->isolate)) {
        dartplant::SetLastError("object handle belongs to another isolate generation");
        return DARTPLANT_VM_ISOLATE_MISMATCH;
    }
    return adapter->callbacks.object_is_alive(adapter->user_data, &adapter->isolate,
                                              handle->backend_handle, out_alive);
}

}  // extern "C"
