// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_HOOK_H_
#define DARTPLANT_HOOK_H_

#include <stdint.h>

#include "dartplant/dartplant.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct DartPlantInvocation DartPlantInvocation;
typedef struct DartPlantVmAdapter DartPlantVmAdapter;
typedef struct DartPlantHookHandle DartPlantHookHandle;
typedef struct DartPlantHookPlan DartPlantHookPlan;

enum { DARTPLANT_ENTRY_MASK_ALL = 0x0f, DARTPLANT_ENTRY_KIND_COUNT = 4 };

typedef enum DartPlantEntryCoverage {
    DARTPLANT_COVERAGE_UNKNOWN = 0,
    DARTPLANT_COVERAGE_ABSENT,
    DARTPLANT_COVERAGE_AMBIGUOUS,
    DARTPLANT_COVERAGE_UNSUPPORTED,
    DARTPLANT_COVERAGE_PROVEN,
    DARTPLANT_COVERAGE_HOOKED,
} DartPlantEntryCoverage;

typedef enum DartPlantHookCoveragePolicy {
    // All requested entries must be proven or proven absent. Unknown,
    // ambiguous and unsupported entries reject installation before mutation.
    DARTPLANT_HOOK_REQUIRE_ALL_PROVEN = 0,
    // Subscribe only to proven entries; report every omitted entry. A physical
    // installation failure still rolls back the entire subscription.
    DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE,
} DartPlantHookCoveragePolicy;

// Legacy entry/install receipt. HOOKED means subscribed. Neither completion
// flag implies a callback ran, or that an application-level result was verified.
typedef struct DartPlantHookCoverageReceipt {
    uint32_t struct_size;
    uint32_t requested_entry_mask;
    uint32_t proven_entry_mask;
    uint32_t installed_entry_mask;
    uint32_t physical_target_count;
    DartPlantEntryCoverage entries[DARTPLANT_ENTRY_KIND_COUNT];
    DartPlantStatus entry_status[DARTPLANT_ENTRY_KIND_COUNT];
    // Aliased entry kinds have the same index. UINT32_MAX means no target.
    uint32_t target_indices[DARTPLANT_ENTRY_KIND_COUNT];
    uint8_t requested_coverage_complete;
    uint8_t all_entries_covered;
    // Entry hooks cannot cover compiler-eliminated or inlined executions.
    DartPlantEntryCoverage direct_callsite_coverage;
    DartPlantEntryCoverage inline_coverage;
} DartPlantHookCoverageReceipt;

// A cooperating producer reports continuation events using opaque, per-run
// tickets. No invocation, stack address or managed object survives a suspend.
typedef enum DartPlantContinuationEvent {
    DARTPLANT_CONTINUATION_SUSPEND,
    DARTPLANT_CONTINUATION_RESUME,
    DARTPLANT_CONTINUATION_COMPLETE,
    DARTPLANT_CONTINUATION_ERROR,
    DARTPLANT_CONTINUATION_CANCEL,
} DartPlantContinuationEvent;

// Same serialized access as report/begin. Includes active and last 64 terminal tickets.
typedef struct DartPlantContinuationReceipt {
    uint64_t ticket;
    uint64_t events[DARTPLANT_CONTINUATION_CANCEL + 1];
    uint64_t transformed;
    uint8_t suspended, terminal;
} DartPlantContinuationReceipt;
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_handle_get_continuation_receipt(
    const DartPlantHookHandle* handle, uint64_t ticket, DartPlantContinuationReceipt* out);
typedef void (*DartPlantContinuationCallback)(uint64_t ticket, DartPlantContinuationEvent event,
                                              void* user_data);
// Configure before install. Each traversal of a lazy generator has its own
// ticket. Serialize begin/report with unhook on the owning mutator. Unhook
// invalidates all remaining tickets. The callback must not release its handle.
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_plan_observe_continuations(
    DartPlantHookPlan* plan, DartPlantContinuationCallback callback, void* user_data);
DARTPLANT_EXPORT DartPlantStatus
dartplant_hook_handle_begin_continuation(DartPlantHookHandle* handle, uint64_t* out_ticket);
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_handle_report_continuation(
    DartPlantHookHandle* handle, uint64_t ticket, DartPlantContinuationEvent event);

// Optional value hook for a cooperating Dart producer. Configure after
// observe_continuations, before installation. Uses the same user_data.
// A yielded value suspends the ticket. A completed Future consumes it.
// Only the scalar crosses this API. Failures leave *value unchanged.
typedef int64_t (*DartPlantContinuationInt64Callback)(uint64_t ticket,
                                                      DartPlantContinuationEvent event,
                                                      int64_t value, void* user_data);
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_plan_transform_continuation_int64(
    DartPlantHookPlan* plan, DartPlantContinuationInt64Callback callback);
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_handle_report_continuation_int64(
    DartPlantHookHandle* handle, uint64_t ticket, DartPlantContinuationEvent event, int64_t* value);

typedef void (*DartPlantInvocationCallback)(DartPlantInvocation* invocation, void* user_data);
typedef void (*DartPlantExceptionCallback)(DartPlantInvocation* invocation, void* user_data);

typedef enum DartPlantHookFlags {
    // A shared AOT Code entry can represent multiple logical Dart Functions.
    // Normal method callbacks fail closed unless the consumer explicitly asks
    // for a physical shared-Code subscription. Typed ABI interpretation is
    // still suppressed while the logical identity is ambiguous.
    DARTPLANT_HOOK_ALLOW_SHARED_CODE = 1u << 0,
    // Read-only on_enter for live suspendable Functions. No leave, exception,
    // VM adapter, skip or call_original. Resume is not a new invocation.
    // Requires DARTPLANT_HOST_RETAINS_BACKUP and a resident target image.
    DARTPLANT_HOOK_OBSERVE_ENTRY = 1u << 1,
    // Live suspendable Function with a verified call layout and retained
    // backup. on_enter can rewrite scalar arguments. The original runs once
    // after on_enter. Use continuation events for yields, completion and errors.
    // No synchronous leave, skip, call_original, VM adapter or raw writes.
    DARTPLANT_HOOK_SUSPENDABLE_ENTRY = 1u << 2,
} DartPlantHookFlags;

typedef struct DartPlantHookOptions {
    uint32_t struct_size;
    uint32_t flags;
    DartPlantInvocationCallback on_enter;
    DartPlantInvocationCallback on_leave;
    void* user_data;
    // Advanced/optional VM object bridge. Adapter V4 supplies the GC-safe
    // Generated<->Native transition and VM-visible roots required by real
    // Dart-entry callbacks. Normal scalar-only consumers leave this null.
    DartPlantVmAdapter* vm_adapter;
} DartPlantHookOptions;

// Installs one logical method subscription. DartPlant owns the distinction
// between an existing/new physical entry-target hook and an additional listener;
// every successful call returns the same public logical-handle abstraction.
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_method(const DartPlantMethod* method,
                                                       const DartPlantHookOptions* options,
                                                       DartPlantHookHandle** out_handle);

// Plans retain immutable per-entry identities and complete runtime-owner
// receipts. No executable code is modified by build. A plan may be inspected
// even when some entries are unknown/ambiguous. Release the plan independently
// of any installed handles. requested_entry_mask uses (1u << EntryKind).
// Distinct monomorphic receiver-guard entries are currently UNSUPPORTED;
// aliases of requested default/unchecked entries can be covered. Plans admit
// unique Function identities only; shared-Code subscriptions use hook_method.
DARTPLANT_EXPORT DartPlantStatus dartplant_build_hook_plan(const DartPlantMethod* method,
                                                           uint32_t requested_entry_mask,
                                                           DartPlantHookPlan** out_plan);
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_plan_get_coverage(
    const DartPlantHookPlan* plan, DartPlantHookCoverageReceipt* out_receipt);
DARTPLANT_EXPORT void dartplant_release_hook_plan(DartPlantHookPlan* plan);

// Resident-owner entry-family subscription: mappings, host binding and callback
// resources must remain alive during use. All targets share one callback
// admission boundary. Same-address entries install once and use the first
// requested entry's callback identity; the receipt preserves all entry kinds.
// A non-OK result may return an INACTIVE handle if rollback needs recovery.
// Keep it and retry unhook before release; it never represents partial success.
DARTPLANT_EXPORT DartPlantStatus dartplant_install_hook_plan(const DartPlantHookPlan* plan,
                                                             const DartPlantHookOptions* options,
                                                             DartPlantHookCoveragePolicy policy,
                                                             DartPlantHookHandle** out_handle);
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_handle_get_coverage(
    const DartPlantHookHandle* handle, DartPlantHookCoverageReceipt* out_receipt);

// Removes this logical subscription. The physical trampoline is removed only
// when the final subscription for its entry target disappears.
DARTPLANT_EXPORT DartPlantStatus dartplant_unhook_handle(DartPlantHookHandle* handle);
DARTPLANT_EXPORT uint8_t dartplant_hook_handle_is_active(const DartPlantHookHandle* handle);
DARTPLANT_EXPORT uint8_t dartplant_hook_handle_is_idle(const DartPlantHookHandle* handle);
// Installs a read-only notification for Dart exceptions that unwind out of the
// hooked invocation. With an exact VM V4 adapter it may also inspect the active
// exception and stacktrace through dartplant_invocation_get_exception() /
// dartplant_invocation_get_stacktrace(). Those values remain read-only:
// retention, replacement/suppression, and async-frame mutation are not exposed.
DARTPLANT_EXPORT DartPlantStatus dartplant_hook_handle_set_exception_callback(
    DartPlantHookHandle* handle, DartPlantExceptionCallback callback, void* user_data);
// Release after unhook_handle() and is_idle()==1. If an invocation still owns
// the listener snapshot, the handle is retained and last_error is set.
DARTPLANT_EXPORT void dartplant_release_hook_handle(DartPlantHookHandle* handle);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // DARTPLANT_HOOK_H_
