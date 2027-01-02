// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_CORE_INTERNAL_H_
#define DARTPLANT_CORE_INTERNAL_H_

#include <stdint.h>

#include <atomic>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "abi/call_layout.h"
#include "core/method_model.h"
#include "dartplant/advanced/runtime_profile.h"
#include "dartplant/dartplant.h"
#include "dartplant/host_api.h"
#include "dartplant/invocation.h"
#include "elf/elf_types.h"
#include "interceptor/invocation_pairing.h"
#include "vm/object_bridge.h"

namespace dartplant {

struct LiveFunctionExceptionSnapshot;

inline bool IsSuspendableEntry(uint32_t flags) {
    return flags == DARTPLANT_HOOK_OBSERVE_ENTRY || flags == DARTPLANT_HOOK_SUSPENDABLE_ENTRY;
}

struct ExecutableRange {
    uintptr_t start = 0;
    uintptr_t end = 0;
    uint64_t file_offset = 0;
    uint64_t virtual_address = 0;
    uint64_t file_size = 0;
};

struct ModuleImage {
    std::string name;
    std::string path;
    std::string build_id;
    uintptr_t load_bias = 0;
    std::vector<ExecutableRange> executable_ranges;

    bool ContainsExecutable(uintptr_t address, size_t size) const;
    std::optional<uintptr_t> Resolve(DartPlantAddressKind kind, uint64_t address) const;
};

// Pure program-header parser shared by dl_iterate_phdr production discovery
// and the synthetic ELF regression corpus. It deliberately does not dereference
// mapped addresses or read build-id notes.
bool BuildModuleImageFromProgramHeaders(std::string_view path, uintptr_t load_bias,
                                        std::span<const ElfProgramHeaderView> headers,
                                        ModuleImage* out_image);

struct MethodRecord {
    std::string library_uri;
    std::string class_name;
    std::string function_name;
    std::string signature;
    DartPlantEntryKind entry_kind = DARTPLANT_ENTRY_DEFAULT;
    DartPlantAddressKind address_kind = DARTPLANT_ADDRESS_ELF_VA;
    uint64_t section_va = 0;
    uint64_t address = 0;
    uint32_t code_size = 0;
    std::string fingerprint;
};

struct MetadataIndex {
    uint32_t format = 0;
    std::string module_name;
    std::string build_id;
    std::string snapshot_hash;
    std::vector<MethodRecord> methods;
};

enum class HostPublicationPolicy : uint8_t {
    // Public/unknown legacy hook APIs are not assumed to provide any
    // publication ordering. Real Dart control-flow hooks fail closed.
    kConservative = 0,
    // The host exposes hook_with_publication(), so backup publication happens
    // before the backend can make replacement reachable.
    kStrict,
    // Audited synchronous legacy hosts (LSPosed/Vector Native API v2) may make
    // replacement reachable before hook() returns. DartPlant places its own
    // publication gate in front of the real callback and keeps that gate closed
    // until hook() has returned a callable backup. This policy is internal and
    // must only be selected for hosts whose legacy call is synchronous, whose
    // successful backup remains callable until unhook() completes, and whose
    // non-zero hook result is failure-before-publication. Unknown public
    // DartPlantHostApi providers remain kConservative.
    kLocalGate,
};

enum class HostPublicationGateState : uint32_t {
    kInstalling = 0,
    kArmed = 1,
    // Logical unhook has started. Generated-entry gates still hand callers to
    // the dispatcher so recursive Dart calls cannot deadlock; HookRecord state
    // suppresses listeners and counts those calls as passthrough in_flight.
    // The packed entrant count lets the owner later close this state without
    // racing a CPU that has committed to the callback handoff.
    kDraining = 2,
    kBypassTarget = 3,
    kBypassBackup = 4,
    kFailed = 5,
    // No new generated entrant may cross. This state is entered only after
    // HookRecord::in_flight and the packed gate entrant count are both observed
    // idle, immediately before physical host unhook.
    kClosed = 6,
};

// Keep this prefix layout synchronized with arm64_bridge.S. A gate is the
// only replacement address exposed to a legacy real-Dart host backend.
// generated-entry gates acquire one short entrant pin before branching to the
// callback stub; the dispatcher transfers that pin to HookRecord::in_flight.
//
// State and entrant count intentionally share one 64-bit atomic word. This
// makes ARMED->entrant and ARMED->DRAINING compete on the same LL/SC/CAS
// object: either an entrant pins while ARMED and drain observes that count, or
// drain wins first and the entrant cannot cross. Two independent atomics do
// not provide that cross-object ordering guarantee with acquire/release alone.
struct HostPublicationGate {
    std::atomic<uint64_t> control{static_cast<uint64_t>(HostPublicationGateState::kInstalling)};
    void* callback_entry = nullptr;
    void* backup = nullptr;
    void* target = nullptr;
};

static_assert(sizeof(std::atomic<uint64_t>) == sizeof(uint64_t));
static_assert(std::atomic<uint64_t>::is_always_lock_free);
static_assert(offsetof(HostPublicationGate, control) == 0);
static_assert(offsetof(HostPublicationGate, callback_entry) == 8);
static_assert(offsetof(HostPublicationGate, backup) == 16);
static_assert(offsetof(HostPublicationGate, target) == 24);

inline DartPlantHostHookWithPublicationCallback HostPublicationHook(const DartPlantHostApi& api) {
    return api.struct_size >= offsetof(DartPlantHostApi, flags) ? api.hook_with_publication
                                                                : nullptr;
}

inline bool HostRetainsBackup(const DartPlantHostApi& api) {
    return api.struct_size >= offsetof(DartPlantHostApi, flags) + sizeof(api.flags) &&
           (api.flags & DARTPLANT_HOST_RETAINS_BACKUP) != 0;
}

struct HostApiBinding {
    void* user_data = nullptr;
    DartPlantHostHookCallback hook = nullptr;
    DartPlantHostUnhookCallback unhook = nullptr;
    DartPlantHostHookWithPublicationCallback hook_with_publication = nullptr;
    HostPublicationPolicy publication_policy = HostPublicationPolicy::kConservative;
    bool retains_backup = false;
    // Part of the same immutable publication as the primary. Never populated
    // by the public host ABI or inherited from a previous installation.
    const HostApiBinding* suspendable = nullptr;
    // Stale instruction fetches must not branch back to a reused entry.
    bool resident_entry_only = false;
};

inline const HostApiBinding* SelectCallbackHost(const HostApiBinding* primary, uint32_t flags) {
    return primary && IsSuspendableEntry(flags) && primary->suspendable ? primary->suspendable
                                                                        : primary;
}

struct PublishedHostHook {
    HostPublicationGate gate;
    const HostApiBinding* binding = nullptr;
    uintptr_t target = 0;
    void* gate_entry = nullptr;
    size_t gate_entry_size = 0;
    bool track_generated_entrants = false;
    bool backend_installed = false;
    bool ever_published = false;
};

struct ManagedCodePatch {
    uintptr_t address = 0;
    std::vector<uint8_t> original_bytes;
    std::vector<uint8_t> patched_bytes;
};

struct HostApi {
    // Individual bindings are immutable/process-lifetime, while the current
    // default pointer may be replaced or cleared. Physical hooks retain the
    // immutable binding that created them, so shutdown/re-init cannot redirect
    // their eventual unhook callback.
    std::atomic<const HostApiBinding*> binding{nullptr};
};

enum class HookRecordState {
    kCreated,
    kInstalling,
    kInstalled,
    kUnhooking,
    kUnhooked,
    kFailed,
    // The backend restored its target after publishing our replacement. Keep
    // the callback veneer and HookRecord reachable for stale instruction fetch.
    kFailedAfterPublished,
    // The target mapping disappeared before the backend could safely restore
    // its bytes. Keep ownership and executable stubs for process lifetime.
    kRetired,
};

struct BoundCallSite;
struct DispatchTargetMemberBinding;
struct DartPlantListenerRecord {
    struct SiteCounter {
        std::atomic_uintptr_t pc{0};
        std::atomic_uint64_t hits{0};
    };
    std::unique_ptr<SiteCounter[]> returns;
    size_t return_count = 0;
    SiteCounter callers[32];
    std::atomic_uint64_t unclassified_callers{0};
    void ObserveCaller(uintptr_t lr) {
        if (lr) {
            for (auto& site : callers) {
                uintptr_t empty = 0;
                if (site.pc.load(std::memory_order_relaxed) == lr ||
                    site.pc.compare_exchange_strong(empty, lr, std::memory_order_relaxed) ||
                    empty == lr) {
                    site.hits.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
            }
        }
        unclassified_callers.fetch_add(1, std::memory_order_relaxed);
    }
    // Set before release-publication of the plan admission bit.
    uintptr_t required_return_pc = 0;
    std::shared_ptr<const DispatchTargetMemberBinding> dispatch_member;
    std::atomic_uint64_t entry_hits{0};
    std::atomic_uint64_t leave_count{0};
    std::atomic_uint64_t exception_count{0};
    InvocationPairingTracker invocation_pairing;
    uint64_t id = 0;
    int32_t priority = 0;
    uint64_t registration_order = 0;
    DartPlantHookOptions options{};
    DartPlantVmAdapter* vm_adapter = nullptr;
    std::shared_ptr<std::atomic_uint64_t> runtime_generation;
    uint64_t expected_runtime_generation = 0;
    uint64_t validated_null_value = 0;
    uint64_t validated_bool_true_value = 0;
    uint64_t validated_bool_false_value = 0;
    std::shared_ptr<const abi::DartCallLayout> call_layout;
    struct ExceptionBridgeBinding {
        bool verified = false;
        uintptr_t target = 0;
        uint32_t thread_offset = 0;
        uint64_t artifact_generation = 0;
        uint64_t isolate_generation = 0;
        uint32_t profile_version = 0;
        std::string abi_domain_key;
    } exception_bridge_binding;
    std::atomic_bool vm_adapter_retained{false};
    std::shared_ptr<DartPlantMethod> requested_method;
    // Null for a single-entry subscription. A family publishes all of its
    // listeners together only after every physical target is ready.
    std::shared_ptr<std::atomic_bool> admission;
    std::atomic_bool active{true};
    std::atomic_uint64_t in_flight{0};
    std::atomic<DartPlantExceptionCallback> on_exception{nullptr};
    std::atomic<void*> exception_user_data{nullptr};

    ~DartPlantListenerRecord();
};

bool SameExecutionBinding(const DartPlantListenerRecord& left,
                          const DartPlantListenerRecord& right);
void ReleaseListenerVmAdapterIfIdle(const std::shared_ptr<DartPlantListenerRecord>& listener);

struct RuntimeState {
    std::mutex mutex;
    HostApi host;
    std::optional<MetadataIndex> metadata;
    std::vector<ModuleImage> modules;
    DartEntryTargetRegistry entry_targets;
};

RuntimeState& State();
void SetLastError(std::string message);
void ClearLastError();
const char* LastError();

std::optional<MetadataIndex> ParseMetadata(const char* json, std::string* error);
std::vector<ModuleImage> EnumerateModules();
std::optional<ModuleImage> FindModule(const std::vector<ModuleImage>& modules,
                                      const std::string& name);
std::string FingerprintCode(const void* address, size_t size);
std::string FingerprintCodeWithManagedPatches(const void* address, size_t size);
// Copy one coherent executable snapshot, normalizing only DartPlant-owned
// mutations. The caller must first prove the current owner and readable range.
bool ReadCodeWithManagedPatches(const void* address, size_t size, std::vector<uint8_t>* out_bytes);
// State().mutex must be held. A physical terminal-graph proof never normalizes
// another hook's mutations or relies on bytes inside its managed payload.
bool Arm64ProofRangeHasManagedCodeLocked(uintptr_t address, size_t size);

void InstallHostApi(const DartPlantHostApi* api,
                    HostPublicationPolicy policy = HostPublicationPolicy::kConservative,
                    const DartPlantHostApi* suspendable = nullptr);
void ClearHostApi(const HostApiBinding* expected_binding);
void RefreshModules();
void ReplaceModules(std::vector<ModuleImage> modules);
DartPlantStatus InvalidateRuntimeHooks(
    const std::shared_ptr<std::atomic_uint64_t>& runtime_generation);
void RetireRuntimeHooks(const std::shared_ptr<std::atomic_uint64_t>& runtime_generation);
DartPlantStatus InvalidateRuntimeImageHooks(
    const std::shared_ptr<std::atomic_uint64_t>& runtime_generation, uint64_t image_id,
    uint64_t image_incarnation_epoch = 0);
void RetireRuntimeImageHooks(const std::shared_ptr<std::atomic_uint64_t>& runtime_generation,
                             uint64_t image_id, uint64_t image_incarnation_epoch = 0);
DartPlantStatus QuiesceVmAdapterHooks(DartPlantVmAdapter* adapter);

DartPlantStatus InstallHook(const std::shared_ptr<DartEntryTarget>& code_target, void* replacement,
                            void** backup, DartPlantHook** out_hook);
DartPlantStatus InstallHook(uintptr_t target, void* replacement, void** backup,
                            DartPlantHook** out_hook);
DartPlantStatus InstallCallbackHook(
    const DartPlantMethod* method, const DartPlantRuntimeProfile& profile,
    const DartPlantHookOptions& options, int32_t priority, DartPlantHook** out_hook,
    DartPlantListener** out_listener, uint64_t validated_null_value = 0,
    std::shared_ptr<std::atomic_uint64_t> runtime_generation = {},
    uint64_t expected_runtime_generation = 0, uint64_t validated_bool_true_value = 0,
    uint64_t validated_bool_false_value = 0,
    std::shared_ptr<const abi::DartCallLayout> call_layout = {},
    std::shared_ptr<std::atomic_bool> admission = {}, const HostApiBinding* plan_binding = nullptr);
DartPlantStatus AddCallbackListener(
    DartPlantHook* hook, const DartPlantMethod* requested_method,
    const DartPlantHookOptions& options, int32_t priority, DartPlantListener** out_listener,
    const std::shared_ptr<std::atomic_uint64_t>& runtime_generation = {},
    uint64_t expected_runtime_generation = 0, uint64_t validated_null_value = 0,
    uint64_t validated_bool_true_value = 0, uint64_t validated_bool_false_value = 0,
    std::shared_ptr<const abi::DartCallLayout> call_layout = {},
    std::shared_ptr<std::atomic_bool> admission = {});
DartPlantStatus AddCallbackListenerForMethod(
    const DartPlantMethod* method, const DartPlantHookOptions& options, int32_t priority,
    DartPlantListener** out_listener,
    const std::shared_ptr<std::atomic_uint64_t>& runtime_generation = {},
    uint64_t expected_runtime_generation = 0, uint64_t validated_null_value = 0,
    uint64_t validated_bool_true_value = 0, uint64_t validated_bool_false_value = 0,
    std::shared_ptr<const abi::DartCallLayout> call_layout = {},
    std::shared_ptr<std::atomic_bool> admission = {});
bool BeginInvocation(DartPlantHook* hook,
                     std::vector<std::shared_ptr<DartPlantListenerRecord>>* listeners);
void* CreateArm64CallbackStub(DartPlantHook* hook, uintptr_t target, size_t* out_size);
void* CreateArm64PayloadReturnStub(DartCodePayload* payload, uintptr_t target, size_t* out_size);
void DestroyArm64CallbackStub(void* entry, size_t size);
// Nonreturning call targets require independent owner-bound proof. Matching
// direct BL edges terminate; all unproven calls still fall through.
struct Arm64ExitInventory {
    uintptr_t code_start = 0;
    size_t code_size = 0;
    std::vector<uint32_t> root_offsets;
    size_t root_count = 0;
    size_t reachable_instructions = 0;
    size_t normal_returns = 0;
    size_t terminal_traps = 0;
    size_t proven_nonreturning_calls = 0;
    bool graph_closed = false;
};
// Classifies the supplied roots only. A closed graph does not prove that the
// caller supplied every VM handler/entry root, nor that a trap was observed.
// Failure clears the entire inventory rather than publishing a valid prefix.
bool InspectArm64ExitInventory(const uint8_t* code, size_t size, uintptr_t logical_start,
                               std::span<const uint32_t> root_offsets,
                               std::span<const uintptr_t> nonreturning_call_targets,
                               Arm64ExitInventory* out);
bool CollectReachableArm64Returns(const uint8_t* code, size_t size, uintptr_t logical_start,
                                  std::vector<Arm64ReturnPatch>* out_returns,
                                  std::span<const uint32_t> handler_offsets = {},
                                  std::span<const uintptr_t> nonreturning_call_targets = {});
// This bounded physical proof requires a reachable trap and rejects every RET,
// unknown register transfer, external branch, and path falling out of the span.
// Calls conservatively return to their next instruction. It does not establish
// a callee's semantic identity or bind its bytes to a current runtime owner.
bool ProveArm64NonReturningGraph(const uint8_t* code, size_t size, uintptr_t logical_start);
// State().mutex must be held. Prepare uses exact payload bytes and, only when
// needed, bounded same-image terminal graphs. Validation rechecks the immutable
// image/owner receipt and every physical window before executable publication.
bool PrepareArm64ReturnGraph(DartPlantHook* hook, std::vector<Arm64ReturnPatch>* out_returns);
bool ValidateArm64ReturnGraphProofs(const DartPlantHook* hook);
// Collect BL instruction PCs using the same bounded CFG as return ownership.
// Nonempty entry_offsets supplies all roots; otherwise offset zero is used.
// Unsupported register/tail transfers or incomplete paths clear the output.
bool CollectReachableArm64DirectCalls(const uint8_t* code, size_t size, uintptr_t logical_start,
                                      std::vector<uintptr_t>* out_calls,
                                      std::span<const uint32_t> entry_offsets = {});
DartPlantStatus InstallArm64ReturnInterception(DartPlantHook* hook);
bool RestoreArm64ReturnInterception(DartPlantHook* hook);
void RegisterArm64ExceptionBridgeConsumer(DartPlantHook* hook);
void ReleaseArm64ExceptionBridgeConsumer(DartPlantHook* hook);
bool EnsureArm64ExceptionBridge(DartPlantHook* hook, const DartPlantArm64Context& context,
                                const std::shared_ptr<DartPlantListenerRecord>& execution_listener);
DartPlantStatus RemoveHook(DartPlantHook* hook);
bool IsTargetHooked(uintptr_t target);
void ResetHooks();
void ReleaseHook(DartPlantHook* hook);
void InvocationExited(DartPlantHook* hook);

bool HostBindingSupportsPublishedHooks(const HostApiBinding* binding);
DartPlantStatus CheckPlanTarget(uintptr_t target, const HostApiBinding* binding, bool* existing);
DartPlantStatus CheckPlanReturnRoots(const DartPlantMethod* method);
// Run every non-mutating VM/ABI check required by InstallCallbackHook. HookPlan
// uses this while preparing all targets so a later target cannot fail after an
// earlier executable patch has already been published.
DartPlantStatus ValidateCallbackHookPreparation(const DartPlantMethod* method,
                                                const DartPlantRuntimeProfile& profile,
                                                const DartPlantHookOptions& options,
                                                std::shared_ptr<const abi::DartCallLayout>& layout);
bool ArmCallbackHook(DartPlantHook* hook);
DartPlantStatus PreparePublishedHostHook(PublishedHostHook* published,
                                         const HostApiBinding* binding, uintptr_t target,
                                         void* callback_entry, bool track_generated_entrants,
                                         void* testing_gate_entry = nullptr);
DartPlantStatus InstallPublishedHostHook(PublishedHostHook* published, void** out_backup);
void ArmPublishedHostHook(PublishedHostHook* published);
void BypassPublishedHostHookToBackup(PublishedHostHook* published);
void BeginDrainPublishedHostHook(PublishedHostHook* published);
bool ClosePublishedHostHook(PublishedHostHook* published);
void ReopenPublishedHostHookDrain(PublishedHostHook* published);
bool PublishedHostHookEntrantsIdle(const PublishedHostHook* published);
uint32_t PublishedHostHookEntrantCount(const PublishedHostHook* published);
DartPlantStatus UninstallPublishedHostHook(PublishedHostHook* published);
void DestroyPublishedHostHookGate(PublishedHostHook* published);
void RetainPublishedHostHookForProcessLifetime(std::unique_ptr<PublishedHostHook> published);
void ReleasePublishedHostHookEntrant(PublishedHostHook* published);
void ReleasePublishedHostHookEntrant(DartPlantHook* hook);
void* AcquirePublishedHostHookRouteForTesting(PublishedHostHook* published, bool* out_callback_pin);
void* CreateArm64HostPublicationGateStub(HostPublicationGate* gate, uintptr_t target,
                                         bool track_generated_entrants, size_t* out_size);

}  // namespace dartplant

namespace dartplant {

// Issued only from a source-proven, active RuntimeImage during production
// method resolution. Copies and derived HookPlans retain the same immutable
// instruction namespace; neither a ModuleImage nor an address can create it.
struct RuntimeInstructionImageReceipt {
    DartRuntimeOwnerIdentity owner;
    uintptr_t start = 0;
    size_t size = 0;

    bool Contains(uintptr_t address, size_t length) const {
        return start != 0 && size != 0 && start <= UINTPTR_MAX - size && length != 0 &&
               address >= start && address < start + size && length <= start + size - address;
    }
};

// This window proves only physical termination from one decoded BL target.
// It does not claim a Function/Code boundary and is never patched by this proof.
struct Arm64NonReturningCallReceipt {
    std::shared_ptr<const RuntimeInstructionImageReceipt> image;
    uintptr_t call_pc = 0;
    uint32_t call_instruction = 0;
    uintptr_t target = 0;
    std::vector<uint8_t> bytes;
    std::string fingerprint;
};

}  // namespace dartplant

struct DartPlantMethod {
    dartplant::MethodRecord record;
    // Private copy on a single-entry plan. Never written to a shared target.
    std::vector<uint32_t> handler_offsets;
    std::shared_ptr<const dartplant::LiveFunctionExceptionSnapshot> native_exception_metadata;
    dartplant::ModuleImage module;
    std::shared_ptr<const dartplant::RuntimeInstructionImageReceipt> instruction_image;
    std::shared_ptr<dartplant::DartFunctionHandle> function;
    std::shared_ptr<std::atomic_uint64_t> runtime_generation;
    uint64_t expected_runtime_generation = 0;
};

namespace dartplant {

inline DartMethodIdentity MethodIdentityFromRecord(const MethodRecord& record) {
    return {
        .library_uri = record.library_uri,
        .class_name = record.class_name,
        .function_name = record.function_name,
        .signature = record.signature,
        .entry_kind = record.entry_kind,
    };
}

inline uintptr_t MethodTarget(const DartPlantMethod* method) {
    return method == nullptr || method->function == nullptr ||
                   method->function->code_target == nullptr
               ? 0
               : method->function->code_target->entry;
}

inline uint32_t MethodCodeSize(const DartPlantMethod* method) {
    return method == nullptr || method->function == nullptr ||
                   method->function->code_target == nullptr
               ? 0
               : method->function->code_target->code_size;
}

}  // namespace dartplant

struct DartPlantHook {
    mutable std::recursive_mutex mutex;
    std::shared_ptr<dartplant::DartEntryTarget> code_target;
    std::atomic<void*> backup{nullptr};
    std::atomic_bool active{false};
    bool has_method = false;
    bool shared_code_opt_in = false;
    std::unique_ptr<DartPlantMethod> method_storage;
    DartPlantRuntimeProfile profile{};
    dartplant::HookRecordState state = dartplant::HookRecordState::kCreated;
    uint64_t next_listener_id = 1;
    uint64_t next_registration_order = 1;
    uint64_t in_flight = 0;
    uint64_t listener_handles = 0;
    bool release_requested = false;
    std::vector<std::shared_ptr<dartplant::DartPlantListenerRecord>> listeners;
    DartPlantHookOptions options{};
    DartPlantVmAdapter* vm_adapter = nullptr;
    uint64_t validated_null_value = 0;
    uint64_t validated_bool_true_value = 0;
    uint64_t validated_bool_false_value = 0;
    std::shared_ptr<const dartplant::abi::DartCallLayout> call_layout;
    const dartplant::HostApiBinding* host_binding = nullptr;
    // Backend entry-patch ownership and payload-return ownership are
    // independent transactions. A failed callback install/unhook can restore
    // one side before the other, so retries must never infer backend ownership
    // from HookRecordState alone.
    std::atomic_bool backend_installed{false};
    // Published by the core only after the host has returned a visible backup
    // trampoline. Callback veneers treat installing/not-ready as passthrough.
    std::atomic_bool entry_published{false};
    std::atomic_bool entry_ready{false};
    std::unique_ptr<dartplant::PublishedHostHook> published_entry_hook;
    std::shared_ptr<std::atomic_uint64_t> runtime_generation;
    uint64_t expected_runtime_generation = 0;
    void* replacement_entry = nullptr;
    size_t replacement_entry_size = 0;
    bool payload_return_consumer = false;
    std::vector<uintptr_t> payload_return_sites;
    std::vector<dartplant::ManagedCodePatch> managed_backend_patches;
    std::vector<dartplant::Arm64NonReturningCallReceipt> nonreturning_call_receipts;
    // Static classification for the exact entry range and supplied handler
    // roots. Completeness of the VM metadata is a separate proof obligation.
    dartplant::Arm64ExitInventory exit_inventory;
    bool exception_bridge_consumer = false;
    dartplant::DartPlantListenerRecord::ExceptionBridgeBinding exception_bridge_binding;
    bool vm_adapter_retained = false;
};

struct DartPlantListener {
    DartPlantHook* hook = nullptr;
    std::shared_ptr<dartplant::DartPlantListenerRecord> record;
};

struct DartPlantHookHandle {
    std::vector<std::shared_ptr<const dartplant::DispatchTargetMemberBinding>> dispatch_members;
    std::vector<size_t> dispatch_member_indices;
    size_t dispatch_physical_target_count = 0;
    std::shared_ptr<const dartplant::BoundCallSite> site;
    DartPlantContinuationCallback continuation = nullptr;
    void* continuation_data = nullptr;
    DartPlantContinuationInt64Callback transform_int64 = nullptr;
    std::unordered_map<uint64_t, DartPlantContinuationReceipt> suspended;
    DartPlantContinuationReceipt completed[64]{};
    size_t completed_cursor = 0;
    std::atomic_uint32_t continuation_callbacks{0};
    std::atomic_uint64_t continuation_events[DARTPLANT_CONTINUATION_CANCEL + 1]{};
    std::atomic_uint64_t transformed_values{0};
    std::vector<DartPlantListener*> listeners;
    std::vector<uint32_t> entry_masks;
    std::shared_ptr<std::atomic_bool> admission;
    DartPlantHookCoverageReceipt coverage{};
    bool removed = false;
};

#endif  // DARTPLANT_CORE_INTERNAL_H_
