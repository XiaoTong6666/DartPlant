// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_RUNTIME_H_
#define DARTPLANT_RUNTIME_H_

// Advanced explicit-runtime API. Normal consumers should prefer
// dartplant_init() + dartplant_find_method() + dartplant_hook_method(). This
// header remains public for diagnostics, fixtures, custom bootstrap policy and
// source compatibility with earlier DartPlant releases.

#include <stdint.h>

#include "dartplant/advanced/abi_evidence.h"
#include "dartplant/advanced/diagnostics.h"
#include "dartplant/advanced/flutter_snapshot.h"
#include "dartplant/advanced/live_vm.h"
#include "dartplant/advanced/runtime_profile.h"
#include "dartplant/dartplant.h"
#include "dartplant/invocation.h"
#include "dartplant/signature.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct DartPlantRuntime DartPlantRuntime;

typedef struct DartPlantReceiverTypeProof {
    uint32_t struct_size;
    // The current intercepted Function's complete owner. These fields do not
    // describe where the receiver object was allocated.
    uint64_t runtime_generation;
    uint64_t engine_incarnation_epoch;
    uint64_t isolate_group_incarnation_epoch;
    uint64_t image_id;
    uint64_t image_incarnation_epoch;
    uint32_t class_id;
    uint32_t type_parameter_count;
    uint8_t exact_match;
} DartPlantReceiverTypeProof;

// Enter-only exact runtime-type comparison for a verified tagged argument.
// Retain the expected Dart Type as a strong object handle from the same VM
// adapter. Ordinary user classes and their canonical instantiated interface
// type arguments have bounded support in the exact adapter. Unequal canonical
// arguments requiring recursive equivalence or internal-class normalization
// remain unsupported. Closure/record/core
// implementation classes, nullable/uninstantiated expected types and missing
// native evidence return UNSUPPORTED_ABI (or VM_BRIDGE_UNAVAILABLE).
// OK with exact_match=0 proves inequality, not failure of an `is` subtype test.
// The result is an observation, not a reusable authorization or object handle;
// no heap pointer is retained. All proof fields are cleared on failure.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_prove_receiver_type(
    DartPlantRuntime* runtime, DartPlantInvocation* invocation, uint32_t argument_index,
    const DartPlantObjectHandle* expected_type, DartPlantReceiverTypeProof* out_proof);

typedef struct DartPlantReceiverSubtypeProof {
    uint32_t struct_size;
    // Complete owner of the intercepted Function, rather than the receiver's
    // allocation image. This observation cannot authorize a later operation.
    uint64_t runtime_generation;
    uint64_t engine_incarnation_epoch;
    uint64_t isolate_group_incarnation_epoch;
    uint64_t image_id;
    uint64_t image_incarnation_epoch;
    uint32_t class_id;
    uint32_t type_parameter_count;
    uint8_t is_subtype;
} DartPlantReceiverSubtypeProof;

// Enter-only bounded native `is` proof for a verified tagged argument and a
// strong expected Type handle from the same adapter. Supports ordinary user
// classes, superclass/interface traversal and instantiated generic covariance.
// Source-proven deduplicated mixin applications and nullable interface targets
// are supported. SDK classes other than Object/num,
// Function/Record/FutureOr and incomplete, cyclic or over-budget evidence are
// unsupported. OK with is_subtype=0 requires a complete negative proof.
// Uses rooted operands under a moving-GC observation lease; retains no heap
// pointer. All proof fields are cleared on failure.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_prove_receiver_subtype(
    DartPlantRuntime* runtime, DartPlantInvocation* invocation, uint32_t argument_index,
    const DartPlantObjectHandle* expected_type, DartPlantReceiverSubtypeProof* out_proof);

typedef enum DartPlantRuntimeState {
    DARTPLANT_RUNTIME_CREATED = 0,
    DARTPLANT_RUNTIME_IMAGES_READY,
    DARTPLANT_RUNTIME_READY,
    DARTPLANT_RUNTIME_FAILED,
} DartPlantRuntimeState;

typedef struct DartPlantRuntimeInfo {
    uint32_t struct_size;
    DartPlantRuntimeState state;
    uint32_t loaded_module_count;
    uint8_t app_module_loaded;
    uint8_t runtime_module_loaded;
    uint8_t live_function_index_ready;
    uint8_t profile_matched;
} DartPlantRuntimeInfo;

typedef enum DartPlantRuntimeImageKind {
    DARTPLANT_RUNTIME_IMAGE_ROOT = 0,
    DARTPLANT_RUNTIME_IMAGE_DEFERRED,
} DartPlantRuntimeImageKind;

typedef struct DartPlantRuntimeImageInfo {
    uint32_t struct_size;
    DartPlantRuntimeImageKind kind;
    uint64_t image_id;
    uint64_t runtime_generation;
    uint32_t loading_unit_id;
    uint32_t reserved;
    const char* module_name;
    const char* module_path;
    const char* module_build_id;
    const char* snapshot_hash;
    const char* snapshot_features;
    const char* profile_name;
    uint64_t isolate_instructions_va;
    uint64_t isolate_instructions_size;
    uint64_t isolate_instructions_runtime;
    // Retained live Function entry families whose Code payloads uniquely
    // resolve into this image for the current isolate-group generation. A
    // non-zero count means the physical image has semantic live-VM ownership
    // evidence, not merely filename/module/snapshot provenance.
    uint32_t live_entry_count;
    uint8_t live_semantic_bound;
    uint8_t has_deferred_program_hash;
    uint8_t deferred_program_hash_vm_bound;
    uint8_t reserved_binding;
    uint32_t deferred_program_hash;

    // V2 append-only physical owner identity. image_id may remain stable when
    // the same logical loading unit is remapped; incarnation_epoch changes for
    // every replacement physical mapping.
    uint64_t incarnation_epoch;
    uint64_t engine_incarnation_epoch;
    uint64_t isolate_group_incarnation_epoch;
    uint32_t lifecycle_state;
    uint32_t reserved_owner;
} DartPlantRuntimeImageInfo;

DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_create(const DartPlantRuntimeProfile* profile,
                                                          DartPlantRuntime** out_runtime);
DARTPLANT_EXPORT void dartplant_runtime_destroy(DartPlantRuntime* runtime);

// Refreshes the complete ELF image list. module_name/module_handle describe the
// host event that triggered the refresh; the handle is never treated as a load
// bias or function address.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_on_module_loaded(DartPlantRuntime* runtime,
                                                                    const char* module_name,
                                                                    void* module_handle);
// Re-enumerates the complete process image set. Hosts should call the unload
// form before dlclose when possible so active hooks are removed while mappings
// remain valid. Call refresh_modules after the loader operation; replacement
// incarnations advance runtime generation and require a new live-VM bootstrap.
// This notification does not unload Dart VM code or grant permission to unmap
// it. The host must stop VM users and honor a failed drain before releasing a
// mapping. Stock Flutter Android retains deferred dlopen handles; its supported
// path is logical invalidation/rebind while mapped. Physical deferred unload
// requires a separate embedder contract and is not currently supported there.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_on_module_unloading(DartPlantRuntime* runtime,
                                                                       const char* module_name,
                                                                       void* module_handle);
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_refresh_modules(DartPlantRuntime* runtime);

// Retires exactly one host-confirmed isolate-group incarnation before the host
// destroys it. Stop producers first; on failure keep the group alive and retry
// after draining. Epochs come from this runtime's image receipts. A stale or
// unknown receipt cannot retire another group. Repeating a completed retirement
// is harmless. Other owners and their current projection are preserved.
// Native addresses alone cannot detect an allocator recycling the entire owner
// tuple; hosts must deliver this notification for group destruction with mapped
// app/engine images.
DARTPLANT_EXPORT DartPlantStatus
dartplant_runtime_retire_isolate_group(DartPlantRuntime* runtime, uint64_t engine_incarnation_epoch,
                                       uint64_t isolate_group_incarnation_epoch);

// Binds this runtime to the unique Flutter engine mapping containing one
// engine-owned executable address (for example an API-DL function entry). This
// is optional for the ordinary single-engine case and is the fail-closed
// disambiguator when multiple matching libflutter.so incarnations coexist.
// Passing nullptr clears the anchor and re-runs module selection.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_bind_engine_anchor(DartPlantRuntime* runtime,
                                                                      const void* engine_address);

DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_get_info(const DartPlantRuntime* runtime,
                                                            DartPlantRuntimeInfo* out_info);

// Enumerates the source-proven Dart AOT instruction namespaces owned by the
// current app incarnation. Index zero is not semantically special; callers
// should use kind/loading_unit_id/image_id. image_id remains stable only for
// the current runtime generation.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_get_image_count(const DartPlantRuntime* runtime,
                                                                   uint32_t* out_count);
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_get_image_info(
    const DartPlantRuntime* runtime, uint32_t index, DartPlantRuntimeImageInfo* out_info);

// Returns the latest structured proof/rejection snapshot. This is diagnostic
// state only: callers must still use the operation's DartPlantStatus as the
// authoritative result.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_get_resolution_diagnostics(
    const DartPlantRuntime* runtime, DartPlantResolutionDiagnostics* out_diagnostics);

DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_get_flutter_snapshot(
    const DartPlantRuntime* runtime, DartPlantFlutterSnapshotInfo* out_info);

// Captures a validated live-VM context from an active Dart invocation. Once
// captured, exact default-entry method queries can be resolved directly from
// the target VM without consulting metadata for their address or identity.
DARTPLANT_EXPORT DartPlantStatus
dartplant_runtime_capture_live_vm(DartPlantRuntime* runtime, const DartPlantInvocation* invocation);

// Legacy ABI entry retained for binary compatibility. Process-sampled
// bootstrap cannot establish a moving-GC observation lease and therefore
// always fails closed with DARTPLANT_VM_BRIDGE_UNAVAILABLE. New code must use
// an exact adapter-backed bootstrap path.
DARTPLANT_EXPORT DARTPLANT_DEPRECATED(
    "unsafe process-sampled bootstrap is unavailable; use the exact adapter-backed bootstrap")
    DartPlantStatus
    dartplant_runtime_bootstrap_live_vm(DartPlantRuntime* runtime,
                                        const DartPlantLiveVmBootstrapOptions* options,
                                        DartPlantLiveVmBootstrapInfo* out_info);

// Legacy ABI entry retained for binary compatibility. Raw register bootstrap
// without an exact adapter has no moving-GC observation lease and therefore
// always fails closed with DARTPLANT_VM_BRIDGE_UNAVAILABLE.
DARTPLANT_EXPORT DARTPLANT_DEPRECATED(
    "register bootstrap requires an exact VM adapter; use "
    "dartplant_runtime_bootstrap_live_vm_from_arm64_registers_with_adapter") DartPlantStatus
    dartplant_runtime_bootstrap_live_vm_from_arm64_registers(
        DartPlantRuntime* runtime, const DartPlantLiveVmArm64Registers* registers,
        DartPlantLiveVmBootstrapInfo* out_info);
DARTPLANT_EXPORT DartPlantStatus
dartplant_runtime_bootstrap_live_vm_from_arm64_registers_with_adapter(
    DartPlantRuntime* runtime, const DartPlantLiveVmArm64Registers* registers,
    DartPlantVmAdapter* adapter, DartPlantLiveVmBootstrapInfo* out_info);

// Returns the automatically generated runtime Function index. The index is
// built from live Class.functions/Library.toplevel_class under an exact heap
// observation and then published as an immutable, owner-bound directory. A
// later bootstrap of the same owner/image/capability incarnation may reuse the
// directory without rescanning the moving heap. Raw GC-managed Function/Code
// receipt fields in DartPlantLiveVmFunctionInfo are zero in this cached view.
// No metadata or offline SnapshotIndex is required.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_get_function_index_info(
    const DartPlantRuntime* runtime, DartPlantLiveVmFunctionIndexInfo* out_info);
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_get_function_info(
    const DartPlantRuntime* runtime, uint32_t index, DartPlantLiveVmFunctionInfo* out_info);

// Registers an exact, build-bound snapshot index for logical Functions that the
// Dart AOT precompiler removed from the PRODUCT heap. Retained Function objects
// are still resolved from the live VM first; this index is consulted only after
// an exact live-index miss. The index must match the current snapshot hash and
// libapp.so build-id and every record must carry a code fingerprint. An index is
// immutable for the lifetime of the current app/snapshot incarnation.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_register_snapshot_index(
    DartPlantRuntime* runtime, const DartPlantSnapshotIndexInfo* index);

// Reads the retained Dart FunctionType for a live runtime method. A stale method
// or an AOT-dropped Function.signature fails closed; no ABI is inferred here.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_get_method_signature(
    const DartPlantRuntime* runtime, const DartPlantMethod* method,
    DartPlantDartFunctionSignatureInfo* out_signature);
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_get_method_parameter(
    const DartPlantRuntime* runtime, const DartPlantMethod* method, uint32_t index,
    DartPlantDartParameterInfo* out_parameter);

// Legacy ABI entry retained for binary compatibility. A cached global
// ObjectPoolPtr is movable GC state, so this API intentionally fails closed
// until the caller can supply an exact live-heap observation adapter.
DARTPLANT_EXPORT DARTPLANT_DEPRECATED(
    "global ObjectPool reads require an exact moving-GC observation window") DartPlantStatus
    dartplant_runtime_read_global_object_pool_entry(const DartPlantRuntime* runtime, uint32_t index,
                                                    DartPlantObjectPoolEntryInfo* out_entry);

// Resolves supported runtime identities only from the automatically built live
// Function index first. If an exact snapshot index was explicitly registered,
// Functions dropped from the PRODUCT heap may fall back to that artifact-bound
// index after a live-index miss.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_find_method(DartPlantRuntime* runtime,
                                                               const DartPlantMethodQuery* query,
                                                               DartPlantMethod** out_method);

// Registers exact compiler-side ABI evidence for the current live method
// incarnation. DartPlant binds the evidence to the method identity, physical
// entry target and runtime generation before deriving a DartCallLayout. Evidence
// cannot be installed after that physical target is already hooked.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_register_compiler_abi_evidence(
    DartPlantRuntime* runtime, const DartPlantMethod* method,
    const DartPlantCompilerAbiEvidence* evidence);
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_get_method_abi_info(
    const DartPlantRuntime* runtime, const DartPlantMethod* method,
    DartPlantMethodAbiInfo* out_info);

// Raw replacement path. The replacement must exactly match the target AOT
// entry ABI. Typed Dart invocation callbacks are only enabled by a validated
// profile and a dispatcher implementation.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_hook_method_raw(DartPlantRuntime* runtime,
                                                                   const DartPlantMethod* method,
                                                                   void* replacement, void** backup,
                                                                   DartPlantHook** out_hook);

DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_hook_method(DartPlantRuntime* runtime,
                                                               const DartPlantMethod* method,
                                                               const DartPlantHookOptions* options,
                                                               DartPlantHook** out_hook);

// Transitional advanced entry returning the same logical handle as the normal
// dartplant_hook_method() facade while an explicitly managed runtime is still
// required by diagnostics/fixtures.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_hook_method_handle(
    DartPlantRuntime* runtime, const DartPlantMethod* method, const DartPlantHookOptions* options,
    DartPlantHookHandle** out_handle);

DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_build_hook_plan(DartPlantRuntime* runtime,
                                                                   const DartPlantMethod* method,
                                                                   uint32_t requested_entry_mask,
                                                                   DartPlantHookPlan** out_plan);
// Exact compiler evidence for a caller in the same resident image. The
// subscription filters a callee entry by its actual caller. INLINE_LEAF
// observes the surviving call only, never a removed wrapper boundary.
typedef enum DartPlantCallSiteKind {
    DARTPLANT_SITE_DIRECT,
    DARTPLANT_SITE_INLINE_LEAF,
    DARTPLANT_SITE_DISPATCH,
    DARTPLANT_SITE_DYNAMIC,
} DartPlantCallSiteKind;
typedef struct DartPlantCallSite {
    uint32_t struct_size;
    DartPlantCallSiteKind kind;
    const char* build_id;
    const char* snapshot_hash;
    const char* caller;
    uint64_t caller_va;
    uint32_t caller_size;
    const char* fingerprint;
    uint32_t offset;
    uint64_t target_va;  // Direct calls only. Dispatch uses the resolved plan target.
} DartPlantCallSite;

// Independent checks completed before rejection or success. Source bits
// describe the proven entries. CALLER_IMAGE checks build ID and snapshot
// hash. Descriptor-based sites receive caller names and inline attribution
// from the compiler. Discovered direct sites obtain caller identity from
// the live directory and never infer inline attribution.
typedef enum DartPlantCallRelationEvidence {
    DARTPLANT_RELATION_CURRENT_OWNER = 1u << 0,
    DARTPLANT_RELATION_LIVE_ENTRY = 1u << 1,
    DARTPLANT_RELATION_ARTIFACT_ENTRY = 1u << 2,
    DARTPLANT_RELATION_CALLER_IMAGE = 1u << 3,
    DARTPLANT_RELATION_CALLER_RANGE = 1u << 4,
    DARTPLANT_RELATION_CALLER_FINGERPRINT = 1u << 5,
    DARTPLANT_RELATION_CALL_INSTRUCTION = 1u << 6,
    DARTPLANT_RELATION_DIRECT_TARGET = 1u << 7,
    DARTPLANT_RELATION_INLINE_ATTRIBUTION = 1u << 8,
    // An indirect call can be filtered by return PC at the selected entry.
    // This proves neither a static destination nor a receiver identity.
    DARTPLANT_RELATION_DISPATCH_FILTER = 1u << 9,
    // The physical caller and its complete Code boundary come from the
    // current image's retained live Function directory, without a sidecar.
    DARTPLANT_RELATION_CALLER_LIVE_IDENTITY = 1u << 10,
    DARTPLANT_RELATION_CALLER_UNIQUE_CODE = 1u << 11,
    // The intercepted unique retained Function was actually entered with the
    // frozen LR of this call. No static destination is decoded from a BLR.
    DARTPLANT_RELATION_OBSERVED_FUNCTION_ENTRY = 1u << 12,
    // Native exact receiver Type comparison under a generated-root observation.
    DARTPLANT_RELATION_NATIVE_EXACT_RECEIVER = 1u << 13,
} DartPlantCallRelationEvidence;

typedef struct DartPlantCallRelationDiagnostics {
    uint32_t struct_size;
    DartPlantResolveStage stage;
    DartPlantResolveRejectReason reject_reason;
    DartPlantStatus status;
    uint32_t evidence_mask;
    // The plan's owner. Check CURRENT_OWNER before treating it as current.
    uint64_t runtime_generation;
    uint64_t engine_incarnation_epoch;
    uint64_t isolate_group_incarnation_epoch;
    uint64_t image_id;
    uint64_t image_incarnation_epoch;
    uint32_t requested_entry_mask;
    uint32_t proven_entry_mask;
    uint32_t ambiguous_entry_mask;
    uint32_t physical_target_count;
    uint8_t has_site;
    DartPlantCallSiteKind site_kind;
    DartPlantEntryCoverage eliminated_boundary_coverage;
} DartPlantCallRelationDiagnostics;

// Set struct_size before calling. Pass NULL for site to inspect the existing
// method or site plan, or pass a candidate site with a method plan. A valid
// output receives diagnostics even on rejection. OK means there is current,
// unambiguous entry evidence for the relation. Inspect the entry receipt for
// absent or unsupported siblings. No lookup, installation or hit is implied.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_diagnose_call_relation(
    DartPlantRuntime* runtime, const DartPlantHookPlan* plan, const DartPlantCallSite* site,
    DartPlantCallRelationDiagnostics* out_diagnostics);

// Derive an independent site-scoped plan. The parent plan stays unchanged.
// A direct call selects only proven parent entry kinds at its decoded BL
// destination, retaining same-address aliases as one physical target. Other
// entries are outside the site's requested mask and have UNKNOWN coverage;
// their entry_status retains the parent's lookup result, not proof of absence.
// Site plans never claim all_entries_covered, even if every kind aliases there.
DARTPLANT_EXPORT DartPlantStatus
dartplant_runtime_build_site_hook_plan(DartPlantRuntime* runtime, const DartPlantHookPlan* parent,
                                       const DartPlantCallSite* site, DartPlantHookPlan** out_plan);
// HOOKED reports installation only. Query the semantic receipt for actual hits.
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_handle_get_site_coverage(
    const DartPlantHookHandle* handle, DartPlantCallSiteKind* kind,
    DartPlantEntryCoverage* coverage);

// Exact compiler exception table for one unique, synchronous DEFAULT entry.
// Offsets are relative to the normal entry. Supply the entire handler table
// from the same build. The runtime checks identity, range and fingerprint,
// but cannot reconstruct the compiler's exception table from raw code.
typedef struct DartPlantExceptionHandlerEvidence {
    uint32_t struct_size;
    const char* build_id;
    const char* snapshot_hash;
    const char* library_uri;
    const char* class_name;
    const char* function_name;
    uint64_t entry_va;
    uint32_t code_size;
    const char* fingerprint;
    const uint32_t* offsets;
    uint32_t offset_count;
} DartPlantExceptionHandlerEvidence;

// Configure once before installation. Handler-only return paths require
// additional CFG roots. An existing trampoline cannot be upgraded in place.
// Legacy optional compiler input: plans with native exception metadata reject
// this overlay, including verified-empty tables. Live plans bind native roots
// automatically and do not require this call or compiler materials.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_bind_hook_plan_exception_handlers(
    DartPlantRuntime* runtime, DartPlantHookPlan* plan,
    const DartPlantExceptionHandlerEvidence* evidence);

// Per-subscription runtime evidence. Set struct_size before querying. Evidence
// fields never contain HOOKED. Target masks and hits use target_indices from
// the entry receipt, so an aliased address cannot prove which kind was used.
// The independent consumer verifies application behavior against its own
// expectations. No callback count or coverage flag certifies that behavior.
typedef struct DartPlantSemanticCoverageReceipt {
    uint32_t struct_size;
    DartPlantEntryCoverage entry_evidence[DARTPLANT_ENTRY_KIND_COUNT];
    uint32_t installed_entry_mask;
    // Active targets with a bound call layout. Individual argument/return
    // representations and invocation phases still gate typed operations.
    uint32_t typed_layout_target_mask;
    uint64_t target_hits[DARTPLANT_ENTRY_KIND_COUNT];
    // Logical exits include skipped originals. No source branch is inferred.
    uint64_t leave_count;
    uint64_t exception_count;
    uint64_t continuation_events[DARTPLANT_CONTINUATION_CANCEL + 1];
    uint64_t transformed_values;
    // site_kind is meaningful only for a site plan. A dispatch hit identifies
    // the selected caller and target, not the identity of a receiver object.
    uint8_t has_site;
    DartPlantCallSiteKind site_kind;
    DartPlantEntryCoverage site_evidence;
    // Requires every originally bound target. If one becomes ambiguous,
    // installed_entry_mask still describes the surviving entries and site_hits
    // preserves observations accumulated before the loss of identity.
    uint8_t site_installed;
    uint64_t site_hits;
    // INLINE_LEAF attribution comes from the compiler descriptor. site_hits
    // counts surviving calls. A removed wrapper cannot itself be observed.
    DartPlantEntryCoverage inline_attribution;
    DartPlantEntryCoverage eliminated_boundary_coverage;
} DartPlantSemanticCoverageReceipt;

// Independent, conservative completeness diagnostic. This does not change the
// meaning or ABI of SemanticCoverageReceipt. Query a single subscription and
// serialize the call with mutation/release. Sampling is not atomic with live
// dispatch; use an idle Handle for a final coherent count. Counts alone never
// establish a static exit inventory. The scope is a retained Function in an
// existing APK; source instances eliminated by compilation are outside this
// contract.

typedef enum DartPlantFunctionOperation {
    DARTPLANT_FUNCTION_OBSERVE = 1u << 0,
    DARTPLANT_FUNCTION_TYPED_READ = 1u << 1,
    DARTPLANT_FUNCTION_TYPED_WRITE = 1u << 2,
} DartPlantFunctionOperation;

typedef enum DartPlantFunctionProof {
    DARTPLANT_FUNCTION_PROOF_OWNER = 1u << 0,
    DARTPLANT_FUNCTION_PROOF_RETAINED_IDENTITY = 1u << 1,
    DARTPLANT_FUNCTION_PROOF_ENTRY_FAMILY = 1u << 2,
    DARTPLANT_FUNCTION_PROOF_OPERATION_ABI = 1u << 3,
    DARTPLANT_FUNCTION_PROOF_CODE_RANGE = 1u << 4,
    DARTPLANT_FUNCTION_PROOF_ENTRY_ROOTS = 1u << 5,
    DARTPLANT_FUNCTION_PROOF_HANDLER_ROOTS = 1u << 6,
    DARTPLANT_FUNCTION_PROOF_EXIT_INVENTORY = 1u << 7,
    DARTPLANT_FUNCTION_PROOF_INVOCATION_PAIRING = 1u << 8,
    DARTPLANT_FUNCTION_PROOF_CONTINUATION = 1u << 9,
    DARTPLANT_FUNCTION_PROOF_EXCEPTION_UNWIND = 1u << 10,
} DartPlantFunctionProof;

// Availability describes copied VM metadata, not installation or exception
// completeness. Unsupported and unavailable must never be reported as empty.
typedef enum DartPlantExceptionMetadataAvailability {
    DARTPLANT_EXCEPTION_METADATA_UNAVAILABLE = 0,
    DARTPLANT_EXCEPTION_METADATA_VALID_EMPTY = 1,
    DARTPLANT_EXCEPTION_METADATA_VALID = 2,
    DARTPLANT_EXCEPTION_METADATA_UNSUPPORTED = 3,
    DARTPLANT_EXCEPTION_METADATA_MALFORMED = 4,
    DARTPLANT_EXCEPTION_METADATA_AMBIGUOUS = 5,
} DartPlantExceptionMetadataAvailability;

typedef struct DartPlantFunctionCompletenessRequest {
    uint32_t struct_size;
    uint32_t operations;
} DartPlantFunctionCompletenessRequest;

typedef struct DartPlantFunctionCompletenessReceipt {
    uint32_t struct_size;
    uint32_t operations;
    uint32_t required_proofs;
    uint32_t proven_proofs;
    uint32_t not_applicable_proofs;
    uint32_t blocked_proofs;
    DartPlantExceptionMetadataAvailability exception_metadata;
    uint64_t runtime_generation;
    uint64_t engine_incarnation_epoch;
    uint64_t isolate_group_incarnation_epoch;
    uint64_t runtime_image_id;
    uint64_t runtime_image_incarnation_epoch;
    // Diagnostic address only, not a durable identity or cross-owner token.
    uintptr_t selected_entry;
    // CFG closure only for supplied roots, not proof that VM roots are complete.
    uint8_t supplied_root_graph_closed;
    uint8_t complete;
    // Appended after complete to preserve its existing public ABI offset.
    // This is a Handle-level idle observation at its own sampling instant. It
    // is not atomic with the other receipt fields and does not prove that every
    // physical Hook or Bridge is quiescent. Zero-initialize the receipt before
    // calling: an older library may leave this appended byte untouched, and
    // zero deliberately makes no positive quiescence claim.
    uint8_t sample_quiescent;
} DartPlantFunctionCompletenessReceipt;

// Only single-Function entry subscriptions are accepted; Site Plans and
// cross-Function Target Sets have a different proof domain. Missing retained
// identity is an explicit blocker; a stale owner is rejected. A successful
// query may return complete=0 with explicit blockers.
// Typed-read/write operation proofs remain blocked until operation/phase/GC
// evidence is independently available; a call layout alone is insufficient.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_get_function_completeness(
    DartPlantRuntime* runtime, const DartPlantHookHandle* handle,
    const DartPlantFunctionCompletenessRequest* request,
    DartPlantFunctionCompletenessReceipt* out_receipt);

// Additive detail API. Target indices match the entry coverage receipt. Sample
// after quiescence for consistent totals. Caller PCs are observed LRs only,
// never proof of receiver identity or of a complete call graph.
typedef struct DartPlantTargetReceipt {
    size_t struct_size;
    uint64_t entries, leaves, unwinds, physical_returns, unclassified_callers;
    size_t return_sites, observed_returns, observed_callers;
    uint8_t all_known_returns_observed;
    uint8_t exits_accounted;
} DartPlantTargetReceipt;
typedef struct DartPlantSiteHits {
    uintptr_t pc;
    uint64_t hits;
} DartPlantSiteHits;
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_handle_get_target_receipt(
    const DartPlantHookHandle* handle, size_t target, DartPlantTargetReceipt* out);
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_handle_get_return_site(
    const DartPlantHookHandle* handle, size_t target, size_t index, DartPlantSiteHits* out);
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_handle_get_observed_caller(
    const DartPlantHookHandle* handle, size_t target, size_t index, DartPlantSiteHits* out);

// Resolve an observed ARM64 return PC to its unique retained live caller in
// the target's current image. call_offset identifies LR - 4 within the Code
// payload. This describes the physical caller, not any inlined Dart frames,
// a receiver type, or a complete list of possible calls.
typedef struct DartPlantCallerIdentity {
    uint32_t struct_size;
    DartPlantSiteHits observed;
    uint64_t runtime_generation;
    uint64_t engine_incarnation_epoch;
    uint64_t isolate_group_incarnation_epoch;
    uint64_t image_id;
    uint64_t image_incarnation_epoch;
    uint32_t call_offset;
    char library_uri[DARTPLANT_LIVE_VM_LIBRARY_URI_MAX];
    char class_name[DARTPLANT_LIVE_VM_CLASS_NAME_MAX];
    char function_name[DARTPLANT_LIVE_VM_FUNCTION_NAME_MAX];
} DartPlantCallerIdentity;

DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_resolve_observed_caller(
    DartPlantRuntime* runtime, const DartPlantHookHandle* handle, size_t target, size_t index,
    DartPlantCallerIdentity* out);

typedef struct DartPlantCallRelationSet DartPlantCallRelationSet;

typedef struct DartPlantCallDiscoveryOptions {
    uint32_t struct_size;
    // Zero selects the bounded default. An exceeded budget fails the whole
    // discovery with UNSUPPORTED_ABI and never publishes partial results.
    uint32_t max_callers;
    uint32_t max_code_bytes;
    uint32_t max_relations;
} DartPlantCallDiscoveryOptions;

typedef struct DartPlantDiscoveredCallRelation {
    uint32_t struct_size;
    // observed.pc is the decoded call's return PC; observed.hits is zero.
    // Discovery does not imply that this instruction has executed.
    DartPlantCallerIdentity caller;
    uint64_t caller_payload_start;
    uint32_t caller_size;
    uint64_t call_pc;
    uint64_t target_entry;
    uint32_t instruction;
    uint32_t matched_entry_mask;
    uint32_t evidence_mask;
} DartPlantDiscoveredCallRelation;

typedef struct DartPlantCallRelationSetReceipt {
    uint32_t struct_size;
    uint64_t runtime_generation;
    uint64_t engine_incarnation_epoch;
    uint64_t isolate_group_incarnation_epoch;
    uint64_t image_id;
    uint64_t image_incarnation_epoch;
    uint32_t candidate_callers;
    uint32_t scanned_callers;
    uint32_t shared_callers;
    uint32_t unsupported_callers;
    uint32_t scanned_bytes;
    uint32_t direct_calls;
    uint32_t relation_count;
    // One only if no shared/unsupported caller in this retained same-image
    // subset was skipped. Skipped callers are counted above.
    // This never establishes a complete call graph or inline attribution.
    uint8_t retained_scope_complete;
} DartPlantCallRelationSetReceipt;

// Read-only ARM64 BL discovery from current, uniquely owned retained caller
// Code bodies to the parent's proven physical entries. No caller names,
// offsets or code fingerprints are supplied by the caller. The parent must
// be a method plan, not a site plan. NULL options use bounded defaults.
// Uses immutable live-directory values, not cached movable heap pointers.
// Unknown/ambiguous caller bodies are skipped and diagnosed by the receipt;
// no retained directory, a stale owner or an exceeded budget fails closed.
// Neither VM static-call-table availability nor a complete graph is implied.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_discover_direct_callers(
    DartPlantRuntime* runtime, const DartPlantHookPlan* parent,
    const DartPlantCallDiscoveryOptions* options, DartPlantCallRelationSet** out_set);

// These accessors return immutable discovery-time evidence, which may be
// stale. They do not authorize installation or revalidate the owner.
DARTPLANT_EXPORT DartPlantStatus dartplant_call_relation_set_get_receipt(
    const DartPlantCallRelationSet* set, DartPlantCallRelationSetReceipt* out_receipt);
DARTPLANT_EXPORT DartPlantStatus
dartplant_call_relation_set_get_relation(const DartPlantCallRelationSet* set, size_t index,
                                         DartPlantDiscoveredCallRelation* out_relation);

// Revalidate owner, retained caller identity/boundary/uniqueness, pristine
// fingerprint, decoded BL and target entries before deriving the normal
// independent site plan. Installation uses the existing transaction and
// rechecks this live caller binding immediately before publication.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_build_discovered_site_hook_plan(
    DartPlantRuntime* runtime, const DartPlantCallRelationSet* set, size_t index,
    DartPlantHookPlan** out_plan);
DARTPLANT_EXPORT void dartplant_release_call_relation_set(DartPlantCallRelationSet* set);

typedef struct DartPlantDispatchRelationProof DartPlantDispatchRelationProof;

// An observed same-image ARM64 BLR edge to the unique retained instance
// Function entered by this invocation. entry_kind is the subscribed identity;
// aliased entries do not establish which entry convention the caller selected.
// This bounded observation never establishes every possible dispatch target.
typedef struct DartPlantDispatchRelationInfo {
    uint32_t struct_size;
    DartPlantReceiverTypeProof receiver;
    DartPlantCallerIdentity caller;
    uint64_t caller_payload_start;
    uint32_t caller_payload_size;
    uint32_t call_instruction;
    DartPlantEntryKind entry_kind;
    uint64_t target_entry;
    uint64_t target_payload_start;
    uint32_t target_payload_size;
    char target_library_uri[DARTPLANT_LIVE_VM_LIBRARY_URI_MAX];
    char target_class_name[DARTPLANT_LIVE_VM_CLASS_NAME_MAX];
    char target_function_name[DARTPLANT_LIVE_VM_FUNCTION_NAME_MAX];
    uint32_t evidence_mask;
} DartPlantDispatchRelationInfo;

// Enter only, receiver_argument_index must be zero and source-proven `this`.
// Raw/typed invocation mutations invalidate capture. expected_type must be a
// strong native Type handle; the opaque proof retains an independent root.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_capture_dispatch_relation(
    DartPlantRuntime* runtime, DartPlantInvocation* invocation, uint32_t receiver_argument_index,
    const DartPlantObjectHandle* expected_type, DartPlantDispatchRelationProof** out_proof);
DARTPLANT_EXPORT DartPlantStatus dartplant_dispatch_relation_proof_get_info(
    const DartPlantDispatchRelationProof* proof, DartPlantDispatchRelationInfo* out_info);
DARTPLANT_EXPORT void dartplant_release_dispatch_relation_proof(
    DartPlantDispatchRelationProof* proof);

typedef struct DartPlantDispatchTargetSetReceipt {
    uint32_t struct_size;
    size_t member_count;
    size_t physical_target_count;
    size_t installed_members;
    uint8_t admission_open;
    // Always zero: observed edges do not prove a complete target set.
    uint8_t complete_target_set;
} DartPlantDispatchTargetSetReceipt;

typedef struct DartPlantDispatchTargetMember {
    uint32_t struct_size;
    DartPlantDispatchRelationInfo relation;
    size_t physical_target_index;
    DartPlantEntryCoverage coverage;
    uint64_t entries;
    uint64_t leaves;
    uint64_t unwinds;
} DartPlantDispatchTargetMember;

// A single transaction and admission gate cover all observed members. Physical
// owner+entry addresses are deduplicated, while each receiver/caller condition
// retains its own listener. Every admitted callback rechecks exact receiver type.
// Install/unhook use the normal hook-plan and hook-handle APIs. Single-Function
// coverage/semantic/target-detail accessors return UNSUPPORTED_ABI for a set.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_build_dispatch_target_set(
    DartPlantRuntime* runtime, const DartPlantDispatchRelationProof* const* proofs, size_t count,
    DartPlantHookPlan** out_plan);
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_plan_get_dispatch_target_set_receipt(
    const DartPlantHookPlan* plan, DartPlantDispatchTargetSetReceipt* out_receipt);
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_handle_get_dispatch_target_set_receipt(
    const DartPlantHookHandle* handle, DartPlantDispatchTargetSetReceipt* out_receipt);
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_plan_get_dispatch_target_member(
    const DartPlantHookPlan* plan, size_t index, DartPlantDispatchTargetMember* out_member);
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_handle_get_dispatch_target_member(
    const DartPlantHookHandle* handle, size_t index, DartPlantDispatchTargetMember* out_member);

// Counts are cumulative through quiescent unhook, including after retirement.
// Serialize queries with handle mutation/release. During concurrent calls the
// counters are individually sampled. Query at idle for paired totals.
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_handle_get_semantic_coverage(
    const DartPlantHookHandle* handle, DartPlantSemanticCoverageReceipt* out_receipt);

DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_install_hook_plan(
    DartPlantRuntime* runtime, const DartPlantHookPlan* plan, const DartPlantHookOptions* options,
    DartPlantHookCoveragePolicy policy, DartPlantHookHandle** out_handle);

DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_hook_method_with_profile(
    DartPlantRuntime* runtime, const DartPlantMethod* method,
    const DartPlantRuntimeProfile* profile, const DartPlantHookOptions* options,
    DartPlantHook** out_hook);

// Adds a listener to an existing method hook. Higher priority listeners run
// first on enter and last on leave. Equal priorities preserve registration
// order. The returned listener can be removed independently of the underlying
// trampoline.
DARTPLANT_EXPORT DartPlantStatus dartplant_runtime_add_listener(DartPlantRuntime* runtime,
                                                                const DartPlantMethod* method,
                                                                const DartPlantHookOptions* options,
                                                                int32_t priority,
                                                                DartPlantListener** out_listener);
DARTPLANT_EXPORT DartPlantStatus dartplant_remove_listener(DartPlantListener* listener);
DARTPLANT_EXPORT void dartplant_release_listener(DartPlantListener* listener);
DARTPLANT_EXPORT uint8_t dartplant_listener_is_active(const DartPlantListener* listener);
// Returns true when no invocation snapshot still references this listener.
// Call remove first, wait for this to become true, then release the handle or
// its user_data.
DARTPLANT_EXPORT uint8_t dartplant_listener_is_idle(const DartPlantListener* listener);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // DARTPLANT_RUNTIME_H_
