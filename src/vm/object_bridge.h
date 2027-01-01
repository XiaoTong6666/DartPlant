// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_VM_OBJECT_BRIDGE_H_
#define DARTPLANT_VM_OBJECT_BRIDGE_H_

#include <stdint.h>

#include <array>
#include <atomic>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "dartplant/vm_adapter.h"

namespace dartplant {
struct RuntimeProfileRecord;
}

struct VmAbiCapabilityBinding {
    DartPlantVmCapabilityProof proof{};
    const dartplant::RuntimeProfileRecord* profile = nullptr;
};

struct VmAbiBindingState {
    std::vector<VmAbiCapabilityBinding> capabilities;
    uint64_t artifact_generation = 0;
    uint64_t isolate_generation = 0;
};

struct DartPlantVmAdapter {
    mutable std::mutex mutex;
    DartPlantVmAdapterCallbacks callbacks{};
    void* user_data = nullptr;
    DartPlantIsolateIdentity isolate{};
    std::thread::id owner_thread;
    uint32_t entered = 0;
    uint64_t live_handles = 0;
    uint64_t hook_refs = 0;
    uint64_t generated_root_leases = 0;
    uint32_t generated_native_transitions = 0;
    uint32_t live_heap_observations = 0;
    std::thread::id live_heap_observation_thread;
    uint64_t live_heap_observation_vm_thread = 0;
    void* live_heap_observation_lease = nullptr;
    std::atomic_bool admission_open{true};
    VmAbiBindingState abi_binding;
    std::vector<DartPlantObjectHandle*> released_handles;
    DartPlantObjectHandle* pending_owned_releases = nullptr;
    bool attached = false;
    bool isolate_entered = false;
};

// Independent wrapper handles may share one rooted backend handle. Its release
// callback runs only when the last live wrapper is released, under adapter.mutex.
// No movable raw object address is read when a strong handle is cloned.
struct DartPlantObjectBackendLease {
    void* backend_handle = nullptr;
};

struct DartPlantObjectHandle {
    DartPlantVmAdapter* adapter = nullptr;
    uint32_t adapter_version = 0;
    DartPlantIsolateIdentity isolate{};
    DartPlantObjectStrength strength = DARTPLANT_OBJECT_STRONG;
    DartPlantObjectKind kind = DARTPLANT_OBJECT_UNKNOWN;
    void* backend_handle = nullptr;
    std::shared_ptr<DartPlantObjectBackendLease> backend_lease;
    DartPlantObjectHandle* next_owned_release = nullptr;
    bool released = false;
};

namespace dartplant {

bool VmAdapterIsEntered(DartPlantVmAdapter* adapter);
bool VmAdapterAdmissionOpen(const DartPlantVmAdapter* adapter);
void VmAdapterCloseAdmission(DartPlantVmAdapter* adapter);
void VmAdapterOpenAdmission(DartPlantVmAdapter* adapter);
DartPlantStatus VmAdapterCheckQuiescent(DartPlantVmAdapter* adapter);
bool VmAdapterSupportsGeneratedRootBridge(const DartPlantVmAdapter* adapter);
bool VmAdapterSupportsGeneratedCallbackBridge(const DartPlantVmAdapter* adapter);
void VmAdapterRetainHook(DartPlantVmAdapter* adapter);
void VmAdapterReleaseHook(DartPlantVmAdapter* adapter);
DartPlantStatus VmAdapterPinGeneratedRoots(DartPlantVmAdapter* adapter, const uint64_t* raw_values,
                                           uint32_t value_count, void** out_root_lease);
DartPlantStatus VmAdapterGeneratedRootGet(DartPlantVmAdapter* adapter, void* root_lease,
                                          uint32_t index, uint64_t* out_raw);
DartPlantStatus VmAdapterGeneratedRootSet(DartPlantVmAdapter* adapter, void* root_lease,
                                          uint32_t index, uint64_t raw);
DartPlantStatus VmAdapterUnpinGeneratedRoots(DartPlantVmAdapter* adapter, void* root_lease,
                                             uint64_t* out_raw_values, uint32_t value_count);
DartPlantStatus VmAdapterEnterGeneratedToNative(DartPlantVmAdapter* adapter,
                                                const DartPlantGeneratedTransitionFrame* frame,
                                                void* root_lease);
DartPlantStatus VmAdapterLeaveNativeToGenerated(DartPlantVmAdapter* adapter,
                                                const DartPlantGeneratedTransitionFrame* frame,
                                                void* root_lease);
DartPlantStatus VmAdapterReadActiveException(DartPlantVmAdapter* adapter, uint64_t* out_raw);
DartPlantStatus VmAdapterReadActiveStacktrace(DartPlantVmAdapter* adapter, uint64_t* out_raw);
bool VmAdapterSupportsTypeArgumentsElementRead(const DartPlantVmAdapter* adapter);
DartPlantStatus VmAdapterReadTypeArgumentsElementGenerated(DartPlantVmAdapter* adapter,
                                                           uint64_t type_arguments_raw,
                                                           uint32_t index, uint64_t* out_raw);
bool VmAdapterSupportsCapabilityProof(const DartPlantVmAdapter* adapter);
DartPlantStatus VmAdapterBeginLiveHeapObservation(DartPlantVmAdapter* adapter, uint64_t thread,
                                                  void** out_lease);
DartPlantStatus VmAdapterEndLiveHeapObservation(DartPlantVmAdapter* adapter, void* lease);
bool VmAdapterOwnsLiveHeapObservation(const DartPlantVmAdapter* adapter, uint64_t thread,
                                      const void* lease);
DartPlantStatus VmAdapterProveCapability(DartPlantVmAdapter* adapter,
                                         const DartPlantVmCapabilityEvidence& evidence,
                                         DartPlantVmCapabilityProof* out_proof);
DartPlantStatus VmAdapterGetCapabilityBinding(const DartPlantVmAdapter* adapter,
                                              uint64_t capability,
                                              DartPlantVmCapabilityProof* out_proof,
                                              const RuntimeProfileRecord** out_profile = nullptr);
void VmAdapterInvalidateAbiBinding(DartPlantVmAdapter* adapter);
DartPlantStatus VmAdapterRetainObject(DartPlantVmAdapter* adapter, uint64_t raw,
                                      DartPlantObjectStrength strength,
                                      DartPlantObjectHandle** out_handle);
DartPlantStatus VmAdapterCloneStrongHandle(const DartPlantObjectHandle* handle, uint64_t thread,
                                           DartPlantObjectHandle** out_handle);
// Consume a private wrapper. Failed backend releases remain adapter-owned and
// are retried in VM scopes, quiescence checks and isolate detach, without
// allocating recovery storage.
void VmAdapterReleaseOwnedHandle(DartPlantObjectHandle* handle) noexcept;
DartPlantStatus VmAdapterSetRaw(const DartPlantObjectHandle* handle, uint64_t* out_raw);
DartPlantStatus VmAdapterCheckHandle(const DartPlantVmAdapter* adapter,
                                     const DartPlantObjectHandle* handle);
DartPlantStatus VmAdapterProveReceiverType(DartPlantVmAdapter* adapter, void* receiver_roots,
                                           uint32_t receiver_root_index,
                                           const DartPlantObjectHandle* expected_type,
                                           DartPlantReceiverTypeInfo* out_info);
DartPlantStatus VmAdapterProveReceiverSubtype(DartPlantVmAdapter* adapter, void* receiver_roots,
                                              uint32_t receiver_root_index,
                                              const DartPlantObjectHandle* expected_type,
                                              DartPlantReceiverSubtypeInfo* out_info);

}  // namespace dartplant

#endif  // DARTPLANT_VM_OBJECT_BRIDGE_H_
