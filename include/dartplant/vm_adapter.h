// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_VM_ADAPTER_H_
#define DARTPLANT_VM_ADAPTER_H_

#include <stdint.h>

#include "dartplant/dartplant.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct DartPlantVmAdapter DartPlantVmAdapter;
typedef struct DartPlantObjectHandle DartPlantObjectHandle;

typedef struct DartPlantIsolateIdentity {
    uint64_t isolate;
    uint64_t isolate_group;
    uint64_t generation;
} DartPlantIsolateIdentity;

typedef enum DartPlantObjectStrength {
    DARTPLANT_OBJECT_STRONG = 0,
    DARTPLANT_OBJECT_WEAK,
} DartPlantObjectStrength;

typedef enum DartPlantObjectKind {
    DARTPLANT_OBJECT_UNKNOWN = 0,
    DARTPLANT_OBJECT_NULL,
    DARTPLANT_OBJECT_BOOL,
    DARTPLANT_OBJECT_SMI,
    DARTPLANT_OBJECT_DOUBLE,
    DARTPLANT_OBJECT_STRING,
    DARTPLANT_OBJECT_LIST,
    DARTPLANT_OBJECT_MAP,
    DARTPLANT_OBJECT_CLOSURE,
    DARTPLANT_OBJECT_OTHER,
} DartPlantObjectKind;

// A generated-root lease bridges raw ObjectPtr values that are live in an
// intercepted Dart entry into VM-visible roots before the mutator enters a
// safepoint/native transition. The adapter owns the opaque lease and must keep
// every non-zero slot strongly rooted until unpin_generated_roots().
//
// pin_generated_roots() and unpin_generated_roots() are called while the Dart
// mutator is still in generated state. They must not enter a safepoint, invoke
// Dart API, allocate in the Dart heap, or otherwise permit GC before the root
// set is visible. Implementations typically consume a pool of persistent roots
// preallocated earlier from a normal Dart FFI/native scope.
//
// generated_root_get/set() are called while the callback is inside the
// adapter's native/API scope. They must access the same VM-visible root slots;
// get must return the relocated ObjectPtr after a moving GC.
typedef DartPlantStatus (*DartPlantPinGeneratedRootsCallback)(
    void* user_data, const DartPlantIsolateIdentity* isolate, const uint64_t* raw_values,
    uint32_t value_count, void** out_root_lease);
typedef DartPlantStatus (*DartPlantGeneratedRootGetCallback)(
    void* user_data, const DartPlantIsolateIdentity* isolate, void* root_lease, uint32_t index,
    uint64_t* out_raw);
typedef DartPlantStatus (*DartPlantGeneratedRootSetCallback)(
    void* user_data, const DartPlantIsolateIdentity* isolate, void* root_lease, uint32_t index,
    uint64_t raw);
typedef DartPlantStatus (*DartPlantUnpinGeneratedRootsCallback)(
    void* user_data, const DartPlantIsolateIdentity* isolate, void* root_lease,
    uint64_t* out_raw_values, uint32_t value_count);

typedef struct DartPlantGeneratedTransitionFrame {
    uint32_t struct_size;
    uint32_t flags;
    uint64_t thread;
    uint64_t dart_sp;
    // VM-recognized synthetic ExitFrame FP prepared by DartPlant. On ARM64
    // this frame has saved-caller-FP at slot 0, saved-caller-PC at slot 1 and
    // therefore reports dart_sp as its caller SP. The adapter must publish
    // this value as Thread::top_exit_frame_info before entering a safepoint.
    uint64_t exit_frame;
    uint64_t caller_fp;
    uint64_t caller_lr;
} DartPlantGeneratedTransitionFrame;

typedef enum DartPlantGeneratedTransitionFlags {
    DARTPLANT_GENERATED_TRANSITION_SYNTHETIC_EXIT_FRAME = 1u << 0,
} DartPlantGeneratedTransitionFlags;

// These callbacks perform the VM-specific generated<->native safepoint
// transition around a DartPlant callback. They are intentionally separate from
// Dart_EnterScope/Dart_ExitScope: entering an API scope does not by itself
// change Thread::execution_state, publish an exit frame, or participate in the
// Dart safepoint protocol.
//
// enter_generated_to_native() runs after generated roots have been pinned and
// before enter_scope(). leave_native_to_generated() runs after leave_scope()
// while those roots are still pinned. enter_generated_to_native() must perform
// the same semantic transition as Dart ARM64 TransitionGeneratedToNative:
// publish frame->exit_frame through Thread::top_exit_frame_info, mark an
// appropriate exit-through-native value, switch the VM tag/execution state to
// native and enter the full safepoint protocol. A failed enter callback must
// be failure-atomic and leave the VM in its original generated state. The
// reverse callback must exit that safepoint, restore generated state/Dart VM tag
// and clear the published
// exit-frame state before returning. Once enter_generated_to_native() succeeds,
// leave_native_to_generated() is a non-recoverable transition: if it cannot
// restore generated execution, DartPlant fail-stops instead of resuming Dart
// with a native VM state.
typedef DartPlantStatus (*DartPlantEnterGeneratedToNativeCallback)(
    void* user_data, const DartPlantIsolateIdentity* isolate,
    const DartPlantGeneratedTransitionFrame* frame, void* root_lease);
typedef DartPlantStatus (*DartPlantLeaveNativeToGeneratedCallback)(
    void* user_data, const DartPlantIsolateIdentity* isolate,
    const DartPlantGeneratedTransitionFrame* frame, void* root_lease);

typedef DartPlantStatus (*DartPlantReadActiveObjectCallback)(
    void* user_data, const DartPlantIsolateIdentity* isolate, uint64_t* out_raw);
// Optional exact-VM helper used only while the mutator is still in generated
// state. It may inspect a verified TypeArguments object without allocating,
// entering a Dart API scope, or reaching a safepoint. DartPlant immediately
// copies every returned element into the same VM-visible root lease used for
// the generated/native callback transition; user callbacks never dereference
// the moving TypeArguments object directly.
typedef DartPlantStatus (*DartPlantReadTypeArgumentsElementCallback)(
    void* user_data, const DartPlantIsolateIdentity* isolate, uint64_t type_arguments_raw,
    uint32_t index, uint64_t* out_raw);

typedef struct DartPlantReceiverTypeInfo {
    uint32_t struct_size;
    uint32_t class_id;
    uint32_t type_parameter_count;
    uint8_t exact_match;
} DartPlantReceiverTypeInfo;

// Optional append-only native type observation. The receiver is a slot in an
// active generated-root lease; expected_type_handle is a strong backend handle
// owned by this adapter. Neither argument is an unrooted ObjectPtr value.
// The adapter must acquire its moving-GC observation lease before reading
// their current targets. No Dart code may run during this callback. OK proves
// an exact comparison, including a negative result; unsupported shapes must
// return an error rather than manufacturing a negative type comparison.
typedef DartPlantStatus (*DartPlantProveReceiverTypeCallback)(
    void* user_data, const DartPlantIsolateIdentity* isolate, void* receiver_roots,
    uint32_t receiver_root_index, void* expected_type_handle, DartPlantReceiverTypeInfo* out_info);

typedef struct DartPlantReceiverSubtypeInfo {
    uint32_t struct_size;
    uint32_t class_id;
    uint32_t type_parameter_count;
    uint8_t is_subtype;
} DartPlantReceiverSubtypeInfo;

// Same rooted-operand and GC exclusion contract as prove_receiver_type. An OK
// negative result requires a complete subtype proof, never a failed traversal.
typedef DartPlantStatus (*DartPlantProveReceiverSubtypeCallback)(
    void* user_data, const DartPlantIsolateIdentity* isolate, void* receiver_roots,
    uint32_t receiver_root_index, void* expected_type_handle,
    DartPlantReceiverSubtypeInfo* out_info);

typedef enum DartPlantVmCapability {
    DARTPLANT_VM_CAP_RUNTIME_ROOTS = 1u << 0,
    DARTPLANT_VM_CAP_OWNER_IDENTITY = 1u << 1,
    DARTPLANT_VM_CAP_CANONICAL_NULL = 1u << 2,
    DARTPLANT_VM_CAP_REGISTER_SEMANTICS = 1u << 3,
    DARTPLANT_VM_CAP_DART_CORE = 1u << 4,
    DARTPLANT_VM_CAP_SAFEPOINT_STUBS = 1u << 5,
    DARTPLANT_VM_CAP_GENERATED_TRANSITION_LAYOUT = 1u << 6,
    DARTPLANT_VM_CAP_EXCEPTION_LAYOUT = 1u << 7,
    DARTPLANT_VM_CAP_TYPE_ARGUMENTS_LAYOUT = 1u << 8,
    DARTPLANT_VM_CAP_ARTIFACT_LIFECYCLE = 1u << 9,
    DARTPLANT_VM_CAP_ARGUMENTS_DESCRIPTOR_LAYOUT = 1u << 10,
    DARTPLANT_VM_CAP_INVOCATION_CALL_ABI = 1u << 11,
    DARTPLANT_VM_CAP_FUNCTION_CODE_LAYOUT = 1u << 12,
    DARTPLANT_VM_CAP_AOT_ENTRY_LAYOUT = 1u << 13,
    DARTPLANT_VM_CAP_FUNCTION_TYPE_LAYOUT = 1u << 14,
    DARTPLANT_VM_CAP_CLOSURE_CALL_LAYOUT = 1u << 15,
    DARTPLANT_VM_CAP_EXCEPTION_BRIDGE_LAYOUT = 1u << 16,
    DARTPLANT_VM_CAP_RECEIVER_TYPE_LAYOUT = 1u << 19,
    DARTPLANT_VM_CAP_RECEIVER_SUBTYPE_LAYOUT = 1u << 20,
} DartPlantVmCapability;

typedef enum DartPlantVmCapabilityEvidenceKind {
    DARTPLANT_VM_EVIDENCE_FUNCTION_CODE = 1,
    DARTPLANT_VM_EVIDENCE_AOT_ENTRY = 2,
    DARTPLANT_VM_EVIDENCE_ARGUMENTS_DESCRIPTOR = 3,
    DARTPLANT_VM_EVIDENCE_FUNCTION_TYPE = 4,
    DARTPLANT_VM_EVIDENCE_CLOSURE_CALL = 5,
    DARTPLANT_VM_EVIDENCE_INVOCATION_CALL_ABI = 6,
    DARTPLANT_VM_EVIDENCE_EXCEPTION_BRIDGE = 7,
} DartPlantVmCapabilityEvidenceKind;

typedef enum DartPlantVmCapabilityEvidenceFlags {
    DARTPLANT_VM_EVIDENCE_ALLOW_SHARED_CODE_OWNER = 1u << 0,
    // The runtime already proved Function -> Code -> executable-entry
    // semantics while holding an exact V5 live-heap observation lease. The
    // movable FunctionPtr/CodePtr must not be replayed after that lease ends;
    // this flag asks the adapter to publish the already source-selected
    // capability domain for the current artifact/isolate generation instead.
    // Callers must pair this with their own immutable entry/payload owner
    // receipt. It is valid only for FunctionCode, AotEntry,
    // InvocationCallAbi, and FunctionType evidence.
    DARTPLANT_VM_EVIDENCE_OBSERVATION_RECEIPT = 1u << 1,
    // FunctionType/call semantics were copied while a V5 live-heap
    // observation lease was active and were then matched to an immutable
    // compiler/artifact entry receipt. No movable FunctionPtr/CodePtr is
    // replayed. This receipt is valid only for InvocationCallAbi,
    // FunctionType, and ClosureCall; ClosureCall additionally requires a
    // freshly proven ArgumentsDescriptor from the current invocation.
    DARTPLANT_VM_EVIDENCE_SEMANTIC_RECEIPT = 1u << 2,
} DartPlantVmCapabilityEvidenceFlags;

typedef struct DartPlantVmCapabilityEvidence {
    uint32_t struct_size;
    DartPlantVmCapabilityEvidenceKind kind;
    uint32_t flags;
    DartPlantEntryKind entry_kind;
    uint64_t function;
    uint64_t code;
    uint64_t expected_entry;
    uint64_t descriptor;
    uint64_t type_arguments;
} DartPlantVmCapabilityEvidence;

typedef struct DartPlantVmCapabilityProof {
    uint32_t struct_size;
    uint64_t capability;
    uint32_t profile_version;
    uint64_t artifact_generation;
    uint64_t isolate_generation;
    uint64_t resolved_target;
} DartPlantVmCapabilityProof;

typedef DartPlantStatus (*DartPlantProveCapabilityCallback)(
    void* user_data, const DartPlantIsolateIdentity* isolate,
    const DartPlantVmCapabilityEvidence* evidence, DartPlantVmCapabilityProof* out_proof);

// V5 exact-adapter lease for reading movable VM heap metadata. The begin
// callback must prove that the owner thread is already in the VM's native FFI
// exit state with its safepoint state acquired, and retain that state until
// end returns. The lease is owner-thread-bound and does not permit Dart API
// allocation.
typedef DartPlantStatus (*DartPlantBeginLiveHeapObservationCallback)(
    void* user_data, const DartPlantIsolateIdentity* isolate, uint64_t thread, void** out_lease);
typedef DartPlantStatus (*DartPlantEndLiveHeapObservationCallback)(
    void* user_data, const DartPlantIsolateIdentity* isolate, void* lease);

typedef struct DartPlantVmAdapterCallbacks {
    uint32_t struct_size;
    uint32_t adapter_version;
    // These callbacks implement Dart_EnterIsolate/Dart_ExitIsolate.
    // They are used only by explicit external isolate ownership.
    DartPlantStatus (*enter_isolate)(void* user_data, const DartPlantIsolateIdentity* isolate);
    DartPlantStatus (*leave_isolate)(void* user_data, const DartPlantIsolateIdentity* isolate);
    // These callbacks implement Dart_EnterScope/Dart_ExitScope. Hook callbacks
    // use this pair because Dart_EnterIsolate is invalid when an isolate is
    // already current on the mutator thread.
    DartPlantStatus (*enter_scope)(void* user_data, const DartPlantIsolateIdentity* isolate);
    DartPlantStatus (*leave_scope)(void* user_data, const DartPlantIsolateIdentity* isolate);
    DartPlantStatus (*retain_object)(void* user_data, const DartPlantIsolateIdentity* isolate,
                                     uint64_t raw, DartPlantObjectStrength strength,
                                     void** out_backend_handle);
    DartPlantStatus (*release_object)(void* user_data, const DartPlantIsolateIdentity* isolate,
                                      void* backend_handle, DartPlantObjectStrength strength);
    DartPlantStatus (*object_kind)(void* user_data, const DartPlantIsolateIdentity* isolate,
                                   void* backend_handle, DartPlantObjectKind* out_kind);
    DartPlantStatus (*object_to_raw)(void* user_data, const DartPlantIsolateIdentity* isolate,
                                     void* backend_handle, uint64_t* out_raw);
    DartPlantStatus (*object_is_alive)(void* user_data, const DartPlantIsolateIdentity* isolate,
                                       void* backend_handle, uint8_t* out_alive);

    // V2 append-only generated-code callback bridge. All four callbacks are
    // required together before DartPlant permits a real Dart hook to enter a
    // VM/API scope. Older adapters remain valid for external/native use but are
    // deliberately rejected by generated-code hooks.
    DartPlantPinGeneratedRootsCallback pin_generated_roots;
    DartPlantGeneratedRootGetCallback generated_root_get;
    DartPlantGeneratedRootSetCallback generated_root_set;
    DartPlantUnpinGeneratedRootsCallback unpin_generated_roots;

    // V3 append-only generated/native transition contract. A real Dart entry
    // hook requires both V2 root callbacks and this pair before exposing a VM
    // scope to user callbacks.
    DartPlantEnterGeneratedToNativeCallback enter_generated_to_native;
    DartPlantLeaveNativeToGeneratedCallback leave_native_to_generated;
    // Optional V3 exception observation. These return the current raw tagged
    // VM values while the JumpToFrame hook is executing; they do not create a
    // scope or retain the objects.
    DartPlantReadActiveObjectCallback read_active_exception;
    DartPlantReadActiveObjectCallback read_active_stacktrace;
    DartPlantReadTypeArgumentsElementCallback read_type_arguments_element;
    // Optional append-only capability proof bridge for V1-V3 adapters and
    // required for V4+. The exact VM adapter resolves evidence against its
    // retained source-verified candidates and publishes only owning domains.
    DartPlantProveCapabilityCallback prove_capability;
    // V5 append-only moving-GC exclusion contract. Both callbacks are required
    // for V5+ adapters and are intentionally separate from API scopes.
    DartPlantBeginLiveHeapObservationCallback begin_live_heap_observation;
    DartPlantEndLiveHeapObservationCallback end_live_heap_observation;
    // Optional for V5+. Older callback struct prefixes remain supported.
    DartPlantProveReceiverTypeCallback prove_receiver_type;
    // Independent optional capability; the exact-type-only prefix stays valid.
    DartPlantProveReceiverSubtypeCallback prove_receiver_subtype;
} DartPlantVmAdapterCallbacks;

DARTPLANT_EXPORT DartPlantStatus
dartplant_vm_adapter_create(const DartPlantVmAdapterCallbacks* callbacks, void* user_data,
                            DartPlantVmAdapter** out_adapter);
DARTPLANT_EXPORT DartPlantStatus dartplant_vm_adapter_destroy(DartPlantVmAdapter* adapter);

DARTPLANT_EXPORT DartPlantStatus dartplant_vm_adapter_attach_isolate(
    DartPlantVmAdapter* adapter, const DartPlantIsolateIdentity* isolate);
// Retries pending releases of internally owned object handles. A failed
// release keeps its root alive and returns BUSY; callers may retry detach or
// enter a VM scope if the backend requires a current isolate to release it.
DARTPLANT_EXPORT DartPlantStatus dartplant_vm_adapter_detach_isolate(
    DartPlantVmAdapter* adapter, const DartPlantIsolateIdentity* isolate);
DARTPLANT_EXPORT DartPlantStatus dartplant_vm_enter_isolate(DartPlantVmAdapter* adapter);
DARTPLANT_EXPORT DartPlantStatus dartplant_vm_leave_isolate(DartPlantVmAdapter* adapter);
DARTPLANT_EXPORT DartPlantStatus dartplant_vm_enter_scope(DartPlantVmAdapter* adapter);
DARTPLANT_EXPORT DartPlantStatus dartplant_vm_leave_scope(DartPlantVmAdapter* adapter);

DARTPLANT_EXPORT DartPlantStatus dartplant_object_retain(DartPlantVmAdapter* adapter, uint64_t raw,
                                                         DartPlantObjectStrength strength,
                                                         DartPlantObjectHandle** out_handle);
DARTPLANT_EXPORT DartPlantStatus dartplant_object_release(DartPlantObjectHandle* handle);
DARTPLANT_EXPORT DartPlantStatus dartplant_object_kind(const DartPlantObjectHandle* handle,
                                                       DartPlantObjectKind* out_kind);
DARTPLANT_EXPORT DartPlantStatus dartplant_object_to_raw(const DartPlantObjectHandle* handle,
                                                         uint64_t* out_raw);
DARTPLANT_EXPORT DartPlantStatus dartplant_object_is_alive(const DartPlantObjectHandle* handle,
                                                           uint8_t* out_alive);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // DARTPLANT_VM_ADAPTER_H_
