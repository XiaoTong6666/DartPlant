// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <array>
#include <cstring>
#include <new>
#include <vector>

#include "core/internal.h"
#include "vm/abi/resolver.h"
#include "vm/runtime_profiles.h"

namespace dartplant {

DartPlantListenerRecord::~DartPlantListenerRecord() {
    if (vm_adapter_retained.exchange(false, std::memory_order_acq_rel) && vm_adapter != nullptr) {
        VmAdapterReleaseHook(vm_adapter);
    }
}

void ReleaseListenerVmAdapterIfIdle(const std::shared_ptr<DartPlantListenerRecord>& listener) {
    if (listener == nullptr || listener->vm_adapter == nullptr ||
        listener->active.load(std::memory_order_acquire) ||
        listener->in_flight.load(std::memory_order_acquire) != 0) {
        return;
    }
    if (listener->vm_adapter_retained.exchange(false, std::memory_order_acq_rel)) {
        VmAdapterReleaseHook(listener->vm_adapter);
    }
}

bool SameExecutionBinding(const DartPlantListenerRecord& left,
                          const DartPlantListenerRecord& right) {
    if (left.vm_adapter != right.vm_adapter ||
        left.runtime_generation != right.runtime_generation ||
        left.expected_runtime_generation != right.expected_runtime_generation ||
        left.validated_null_value != right.validated_null_value ||
        left.validated_bool_true_value != right.validated_bool_true_value ||
        left.validated_bool_false_value != right.validated_bool_false_value) {
        return false;
    }
    if (left.exception_bridge_binding.verified != right.exception_bridge_binding.verified ||
        left.exception_bridge_binding.target != right.exception_bridge_binding.target ||
        left.exception_bridge_binding.thread_offset !=
            right.exception_bridge_binding.thread_offset ||
        left.exception_bridge_binding.artifact_generation !=
            right.exception_bridge_binding.artifact_generation ||
        left.exception_bridge_binding.isolate_generation !=
            right.exception_bridge_binding.isolate_generation ||
        left.exception_bridge_binding.profile_version !=
            right.exception_bridge_binding.profile_version ||
        left.exception_bridge_binding.abi_domain_key !=
            right.exception_bridge_binding.abi_domain_key) {
        return false;
    }
    if (left.call_layout == nullptr || right.call_layout == nullptr) {
        return left.call_layout == nullptr && right.call_layout == nullptr;
    }
    // Listener identity may change during enter/leave, but invocation.call_layout
    // remains the first admitted listener's layout for the whole physical frame.
    // Matching VM proof pointers alone does not prove compatible argument/result
    // transport or closure descriptor semantics.
    return SameCallLayout(*left.call_layout, *right.call_layout);
}

namespace {

constexpr uint32_t kSupportedCallbackProfileFlags =
    DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT |
    DARTPLANT_PROFILE_TAGGED_GP_ARGUMENTS | DARTPLANT_PROFILE_TAGGED_GP_RESULT;

std::vector<std::unique_ptr<DartPlantHook>>& Hooks() {
    static std::vector<std::unique_ptr<DartPlantHook>> hooks;
    return hooks;
}

// A published entry veneer can already be in an instruction-fetch window when
// the host reports the physical hook as removed. Keep the veneer and the hook
// object it names alive forever; restoring the entry bytes removes the normal
// reachability, while this list covers stale CPU fetches without a quiescence
// barrier from the host backend.
std::vector<std::unique_ptr<DartPlantHook>>& PublishedCallbackHooks() {
    static std::vector<std::unique_ptr<DartPlantHook>> hooks;
    return hooks;
}

bool IsSupportedArgumentRegister(uint8_t reg) {
    // x16/x17 are veneer scratch registers. x30 is the architectural Dart
    // caller LR and remains untouched by real-Dart entry hooks so exception
    // stack walking continues to see the original caller PC.
    return reg < 30 && reg != 16 && reg != 17;
}

bool IsSupportedLocation(const DartPlantAbiLocation& location) {
    if (location.kind == DARTPLANT_ABI_FP_REGISTER) return location.index < 32;
    return IsSupportedArgumentRegister(location.index);
}

bool ValidCallbackOptions(const DartPlantHookOptions& options) {
    if (options.struct_size < sizeof(DartPlantHookOptions)) return false;
    if (IsSuspendableEntry(options.flags))
        return options.on_enter && !options.on_leave && !options.vm_adapter;
    constexpr uint32_t kSupportedFlags = DARTPLANT_HOOK_ALLOW_SHARED_CODE;
    return (options.flags & ~kSupportedFlags) == 0 &&
           (options.on_enter != nullptr || options.on_leave != nullptr);
}

bool AllowsSharedCode(const DartPlantHookOptions& options) {
    return (options.flags & DARTPLANT_HOOK_ALLOW_SHARED_CODE) != 0;
}

bool HasSharedCodeEvidence(const DartPlantMethod& method);

struct VmMethodBinding {
    DartPlantVmCapabilityProof call{};
    DartPlantVmCapabilityProof object{};
    DartPlantVmCapabilityProof exception_bridge{};
    const RuntimeProfileRecord* call_profile = nullptr;
    const RuntimeProfileRecord* object_profile = nullptr;
    const RuntimeProfileRecord* exception_profile = nullptr;
};

DartPlantStatus ProveLiveFunctionBinding(
    const DartPlantMethod& method, DartPlantVmAdapter* adapter,
    const std::shared_ptr<const abi::DartCallLayout>& call_layout, uintptr_t expected_entry,
    bool allow_shared, VmMethodBinding* out_binding) {
    if (adapter == nullptr || method.function == nullptr ||
        method.function->source == DartFunctionSource::kSynthetic) {
        return DARTPLANT_OK;
    }
    if (!VmAdapterSupportsCapabilityProof(adapter)) return DARTPLANT_OK;
    if (out_binding == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    const bool live_vm = method.function->source == DartFunctionSource::kLiveVm;
    const bool semantic_receipt =
        method.function->source == DartFunctionSource::kOfflineSnapshotIndex &&
        method.function->closure_call_entry_only && method.function->code_target != nullptr &&
        method.function->code_target->HasProvenUniqueIdentity() && call_layout != nullptr &&
        call_layout->vm_semantic_observation_receipt;
    if (live_vm &&
        (!method.function->live_observation_receipt || method.function->code_target == nullptr ||
         method.function->code_target->Payload() == nullptr)) {
        SetLastError("live Dart hook has no observation-scoped physical entry receipt");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    uint64_t artifact_generation = 0;
    uint64_t isolate_generation = 0;
    const auto prove = [&](DartPlantVmCapabilityEvidenceKind kind) {
        DartPlantVmCapabilityEvidence evidence{};
        evidence.struct_size = sizeof(evidence);
        evidence.kind = kind;
        const bool observation_receipt = live_vm && kind != DARTPLANT_VM_EVIDENCE_EXCEPTION_BRIDGE;
        const bool semantic_capability =
            semantic_receipt && (kind == DARTPLANT_VM_EVIDENCE_INVOCATION_CALL_ABI ||
                                 kind == DARTPLANT_VM_EVIDENCE_FUNCTION_TYPE);
        evidence.function =
            (observation_receipt || semantic_capability) ? 0 : method.function->function_object;
        evidence.code =
            (observation_receipt || semantic_capability) ? 0 : method.function->code_object;
        evidence.expected_entry = expected_entry;
        evidence.entry_kind = method.record.entry_kind;
        evidence.flags = allow_shared && HasSharedCodeEvidence(method)
                             ? DARTPLANT_VM_EVIDENCE_ALLOW_SHARED_CODE_OWNER
                             : 0;
        if (observation_receipt) {
            evidence.flags |= DARTPLANT_VM_EVIDENCE_OBSERVATION_RECEIPT;
        } else if (semantic_capability) {
            evidence.flags |= DARTPLANT_VM_EVIDENCE_SEMANTIC_RECEIPT;
        }
        DartPlantVmCapabilityProof proof{};
        proof.struct_size = sizeof(proof);
        const DartPlantStatus status = VmAdapterProveCapability(adapter, evidence, &proof);
        if (status != DARTPLANT_OK) return status;
        const uint64_t expected_capability =
            kind == DARTPLANT_VM_EVIDENCE_FUNCTION_CODE ? vm_abi::kCapabilityFunctionCodeLayout
            : kind == DARTPLANT_VM_EVIDENCE_INVOCATION_CALL_ABI
                ? vm_abi::kCapabilityInvocationCallAbi
            : kind == DARTPLANT_VM_EVIDENCE_AOT_ENTRY ? vm_abi::kCapabilityAotEntryLayout
            : kind == DARTPLANT_VM_EVIDENCE_FUNCTION_TYPE
                ? vm_abi::kCapabilityFunctionTypeLayout
                : vm_abi::kCapabilityExceptionBridgeLayout;
        if (proof.capability != expected_capability || proof.profile_version == 0 ||
            proof.artifact_generation == 0 || proof.isolate_generation == 0) {
            SetLastError("VM capability proof returned an invalid binding record");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        if (artifact_generation == 0) {
            artifact_generation = proof.artifact_generation;
            isolate_generation = proof.isolate_generation;
        } else if (artifact_generation != proof.artifact_generation ||
                   isolate_generation != proof.isolate_generation) {
            SetLastError("VM capability proofs crossed an artifact or isolate generation");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        return DARTPLANT_OK;
    };
    if (live_vm) {
        const std::array<DartPlantVmCapabilityEvidenceKind, 3> ordinary_kinds = {
            DARTPLANT_VM_EVIDENCE_FUNCTION_CODE,
            DARTPLANT_VM_EVIDENCE_INVOCATION_CALL_ABI,
            DARTPLANT_VM_EVIDENCE_AOT_ENTRY,
        };
        for (DartPlantVmCapabilityEvidenceKind kind : ordinary_kinds) {
            const DartPlantStatus status = prove(kind);
            if (status != DARTPLANT_OK) return status;
        }
        if (method.function->closure_call_entry_only) {
            const DartPlantStatus status = prove(DARTPLANT_VM_EVIDENCE_FUNCTION_TYPE);
            if (status != DARTPLANT_OK) return status;
        }
    } else if (semantic_receipt) {
        const DartPlantStatus call_status = prove(DARTPLANT_VM_EVIDENCE_INVOCATION_CALL_ABI);
        if (call_status != DARTPLANT_OK) return call_status;
        const DartPlantStatus object_status = prove(DARTPLANT_VM_EVIDENCE_FUNCTION_TYPE);
        if (object_status != DARTPLANT_OK) return object_status;
    }
    const DartPlantStatus exception_status = prove(DARTPLANT_VM_EVIDENCE_EXCEPTION_BRIDGE);
    if (exception_status != DARTPLANT_OK) return exception_status;
    if (live_vm || semantic_receipt) {
        out_binding->call.struct_size = sizeof(out_binding->call);
        const DartPlantStatus call_status =
            VmAdapterGetCapabilityBinding(adapter, DARTPLANT_VM_CAP_INVOCATION_CALL_ABI,
                                          &out_binding->call, &out_binding->call_profile);
        if (call_status != DARTPLANT_OK) return call_status;
    }
    if ((live_vm || semantic_receipt) && method.function->closure_call_entry_only) {
        out_binding->object.struct_size = sizeof(out_binding->object);
        const DartPlantStatus object_status =
            VmAdapterGetCapabilityBinding(adapter, DARTPLANT_VM_CAP_FUNCTION_TYPE_LAYOUT,
                                          &out_binding->object, &out_binding->object_profile);
        if (object_status != DARTPLANT_OK) return object_status;
        if (out_binding->call.artifact_generation != out_binding->object.artifact_generation ||
            out_binding->call.isolate_generation != out_binding->object.isolate_generation) {
            SetLastError("call and object ABI bindings belong to different generations");
            return DARTPLANT_PROFILE_MISMATCH;
        }
    }
    out_binding->exception_bridge.struct_size = sizeof(out_binding->exception_bridge);
    const DartPlantStatus exception_binding_status = VmAdapterGetCapabilityBinding(
        adapter, DARTPLANT_VM_CAP_EXCEPTION_BRIDGE_LAYOUT, &out_binding->exception_bridge,
        &out_binding->exception_profile);
    if (exception_binding_status != DARTPLANT_OK ||
        out_binding->exception_bridge.resolved_target == 0 ||
        ((live_vm || semantic_receipt) && (out_binding->exception_bridge.artifact_generation !=
                                               out_binding->call.artifact_generation ||
                                           out_binding->exception_bridge.isolate_generation !=
                                               out_binding->call.isolate_generation))) {
        SetLastError("VM JumpToFrame capability binding is incomplete or stale");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    return DARTPLANT_OK;
}

DartPlantStatus BindCallLayoutProfile(const DartPlantMethod& method, DartPlantVmAdapter* adapter,
                                      const VmMethodBinding& binding,
                                      std::shared_ptr<const abi::DartCallLayout>* call_layout) {
    if (call_layout == nullptr || *call_layout == nullptr) return DARTPLANT_OK;
    const RuntimeProfileRecord* signature_profile = (*call_layout)->vm_object_profile;
    if (method.function->source == DartFunctionSource::kLiveVm &&
        !VmAdapterSupportsCapabilityProof(adapter)) {
        if ((*call_layout)->has_arguments_descriptor ||
            (*call_layout)->closure_signature.has_value()) {
            SetLastError("live closure layout requires a generation-scoped VM ABI binding");
            return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
        }
        return DARTPLANT_OK;
    }
    const RuntimeProfileRecord* call_profile = nullptr;
    const RuntimeProfileRecord* object_profile = nullptr;
    if (binding.call.profile_version != 0 && VmAdapterSupportsCapabilityProof(adapter)) {
        call_profile = binding.call_profile;
        object_profile =
            binding.object_profile == nullptr ? signature_profile : binding.object_profile;
    } else if ((*call_layout)->vm_call_profile != nullptr &&
               (*call_layout)->vm_object_profile != nullptr) {
        call_profile = (*call_layout)->vm_call_profile;
        object_profile = (*call_layout)->vm_object_profile;
    } else {
        call_profile = FindRuntimeProfileByVersion(method.function->runtime_profile_version);
        object_profile = call_profile;
    }
    if (call_profile == nullptr || call_profile->arguments_descriptor_register >= 31) {
        SetLastError("DartCallLayout has no compatible call/object-domain binding");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    if (binding.call.profile_version != 0 && (*call_layout)->closure_signature.has_value()) {
        if (object_profile == nullptr || signature_profile == nullptr ||
            vm_abi::BuildCapabilityAbiKey(*signature_profile,
                                          vm_abi::kCapabilityFunctionTypeLayout) !=
                vm_abi::BuildCapabilityAbiKey(*object_profile,
                                              vm_abi::kCapabilityFunctionTypeLayout)) {
            SetLastError("retained FunctionType evidence does not match the object ABI binding");
            return DARTPLANT_PROFILE_MISMATCH;
        }
    }
    try {
        auto resolved = std::make_shared<abi::DartCallLayout>(**call_layout);
        resolved->vm_call_profile = call_profile;
        resolved->vm_object_profile = object_profile;
        resolved->vm_artifact_generation = binding.call.artifact_generation;
        resolved->vm_isolate_generation = binding.call.isolate_generation;
        if (resolved->has_arguments_descriptor) {
            resolved->arguments_descriptor_location = {
                .kind = abi::DartAbiLocationKind::kGpRegister,
                .register_index = call_profile->arguments_descriptor_register,
            };
        }
        *call_layout = std::move(resolved);
    } catch (...) {
        SetLastError("failed to bind DartCallLayout to the verified call ABI");
        return DARTPLANT_HOOK_FAILED;
    }
    return DARTPLANT_OK;
}

bool HasSharedCodeEvidence(const DartPlantMethod& method) {
    if (method.function == nullptr || method.function->code_target == nullptr) return false;
    return method.function->code_target->IsShared() &&
           method.function->code_target->HasAlias(method.function->identity);
}

// Bind counters before any listener becomes callable, including ordinary
// method handles. Keep this copy when the physical hook releases its sites.
bool PrepareReturnCounters(const DartPlantHook& hook, DartPlantListenerRecord& record) {
    const auto& sites = hook.payload_return_sites;
    if (sites.empty()) return true;
    record.returns.reset(new (std::nothrow) DartPlantListenerRecord::SiteCounter[sites.size()]);
    if (!record.returns) {
        SetLastError("failed to allocate listener return counters");
        return false;
    }
    record.return_count = sites.size();
    for (size_t i = 0; i < sites.size(); ++i) record.returns[i].pc = sites[i];
    return true;
}

std::shared_ptr<DartPlantListenerRecord> MakeListenerLocked(
    DartPlantHook* hook, const DartPlantMethod* requested_method,
    const DartPlantHookOptions& options, int32_t priority,
    const std::shared_ptr<std::atomic_uint64_t>& runtime_generation = {},
    uint64_t expected_runtime_generation = 0, uint64_t validated_null_value = 0,
    uint64_t validated_bool_true_value = 0, uint64_t validated_bool_false_value = 0,
    std::shared_ptr<const abi::DartCallLayout> call_layout = {},
    DartPlantListenerRecord::ExceptionBridgeBinding exception_bridge_binding = {},
    std::shared_ptr<std::atomic_bool> admission = {}) {
    auto listener = std::make_shared<DartPlantListenerRecord>();
    listener->id = hook->next_listener_id++;
    listener->priority = priority;
    listener->registration_order = hook->next_registration_order++;
    listener->options = options;
    listener->admission = std::move(admission);
    listener->vm_adapter = options.vm_adapter;
    listener->runtime_generation =
        runtime_generation != nullptr
            ? runtime_generation
            : (requested_method == nullptr ? nullptr : requested_method->runtime_generation);
    listener->expected_runtime_generation =
        expected_runtime_generation != 0
            ? expected_runtime_generation
            : (requested_method == nullptr ? 0 : requested_method->expected_runtime_generation);
    listener->validated_null_value = validated_null_value;
    listener->validated_bool_true_value = validated_bool_true_value;
    listener->validated_bool_false_value = validated_bool_false_value;
    listener->call_layout = std::move(call_layout);
    listener->exception_bridge_binding = std::move(exception_bridge_binding);
    if (requested_method != nullptr) {
        listener->requested_method = std::make_shared<DartPlantMethod>(*requested_method);
    }
    if (listener->vm_adapter != nullptr) {
        VmAdapterRetainHook(listener->vm_adapter);
        listener->vm_adapter_retained.store(true, std::memory_order_release);
    }
    return listener;
}

void InsertListenerLocked(DartPlantHook* hook, std::shared_ptr<DartPlantListenerRecord> listener) {
    const auto position =
        std::upper_bound(hook->listeners.begin(), hook->listeners.end(), listener,
                         [](const auto& value, const auto& current) {
                             if (value->priority != current->priority) {
                                 return value->priority > current->priority;
                             }
                             return value->registration_order < current->registration_order;
                         });
    hook->listeners.insert(position, std::move(listener));
}

uintptr_t HookTarget(const DartPlantHook* hook) {
    return hook == nullptr || hook->code_target == nullptr ? 0 : hook->code_target->entry;
}

bool SnapshotEntryTarget(const std::shared_ptr<DartEntryTarget>& code_target,
                         std::vector<uint8_t>* out_bytes) {
    if (out_bytes == nullptr) return false;
    out_bytes->clear();
    if (code_target == nullptr || code_target->entry == 0 || code_target->code_size == 0)
        return true;
    try {
        out_bytes->resize(code_target->code_size);
    } catch (...) {
        return false;
    }
    std::memcpy(out_bytes->data(), reinterpret_cast<const void*>(code_target->entry),
                code_target->code_size);
    return true;
}

bool PrepareManagedPatchSnapshot(DartPlantHook* hook, const std::vector<uint8_t>& pristine) {
    if (hook == nullptr || hook->code_target == nullptr ||
        pristine.size() != hook->code_target->code_size) {
        return false;
    }
    hook->managed_backend_patches.clear();
    if (pristine.empty()) return true;
    try {
        ManagedCodePatch patch;
        patch.address = hook->code_target->entry;
        patch.original_bytes = pristine;
        patch.patched_bytes.resize(pristine.size());
        hook->managed_backend_patches.push_back(std::move(patch));
    } catch (...) {
        hook->managed_backend_patches.clear();
        return false;
    }
    return true;
}

bool CaptureManagedPatchedBytes(DartPlantHook* hook) {
    if (hook == nullptr || hook->code_target == nullptr) return false;
    if (hook->code_target->code_size == 0) return hook->managed_backend_patches.empty();
    if (hook->managed_backend_patches.size() != 1) return false;
    ManagedCodePatch& patch = hook->managed_backend_patches[0];
    if (patch.address != hook->code_target->entry ||
        patch.original_bytes.size() != hook->code_target->code_size ||
        patch.patched_bytes.size() != hook->code_target->code_size) {
        return false;
    }
    std::memcpy(patch.patched_bytes.data(), reinterpret_cast<const void*>(patch.address),
                patch.patched_bytes.size());
    return true;
}

void OverlayOriginalBytes(uintptr_t start, uintptr_t end, const ManagedCodePatch& patch,
                          std::vector<uint8_t>* bytes) {
    if (bytes == nullptr || patch.address >= end || patch.original_bytes.empty() ||
        patch.original_bytes.size() != patch.patched_bytes.size()) {
        return;
    }
    const uintptr_t patch_end = patch.address > UINTPTR_MAX - patch.original_bytes.size()
                                    ? UINTPTR_MAX
                                    : patch.address + patch.original_bytes.size();
    if (patch_end <= start) return;
    const uintptr_t overlap_start = std::max(start, patch.address);
    const uintptr_t overlap_end = std::min(end, patch_end);
    if (overlap_start >= overlap_end) return;
    const size_t destination = static_cast<size_t>(overlap_start - start);
    const size_t source = static_cast<size_t>(overlap_start - patch.address);
    const size_t count = static_cast<size_t>(overlap_end - overlap_start);
    for (size_t index = 0; index < count; ++index) {
        const size_t dst = destination + index;
        const size_t src = source + index;
        if ((*bytes)[dst] == patch.patched_bytes[src]) {
            (*bytes)[dst] = patch.original_bytes[src];
        }
    }
}

bool NormalizeManagedCodeBytesLocked(uintptr_t start, size_t size, std::vector<uint8_t>* bytes) {
    if (bytes == nullptr || start == 0 || size == 0 || start > UINTPTR_MAX - size) return false;
    const uintptr_t end = start + size;
    try {
        bytes->resize(size);
    } catch (...) {
        return false;
    }
    std::memcpy(bytes->data(), reinterpret_cast<const void*>(start), size);

    // Backend patches are entry-local and compose in installation order. Peel
    // all of them first in reverse order. Payload-level RET patches are older
    // than the backend patch for each callback entry and are peeled once after
    // all entry patches, restoring the shared Code body.
    for (auto hook_it = Hooks().rbegin(); hook_it != Hooks().rend(); ++hook_it) {
        const auto& owned_hook = *hook_it;
        std::lock_guard hook_lock(owned_hook->mutex);
        if (owned_hook->state == HookRecordState::kUnhooked) continue;
        for (const ManagedCodePatch& patch : owned_hook->managed_backend_patches) {
            OverlayOriginalBytes(start, end, patch, bytes);
        }
    }

    std::vector<DartCodePayload*> seen_payloads;
    for (auto hook_it = Hooks().rbegin(); hook_it != Hooks().rend(); ++hook_it) {
        const auto& owned_hook = *hook_it;
        std::shared_ptr<DartCodePayload> payload;
        {
            std::lock_guard hook_lock(owned_hook->mutex);
            if (owned_hook->state == HookRecordState::kUnhooked ||
                owned_hook->code_target == nullptr) {
                continue;
            }
            payload = owned_hook->code_target->payload;
        }
        if (payload == nullptr || std::find(seen_payloads.begin(), seen_payloads.end(),
                                            payload.get()) != seen_payloads.end()) {
            continue;
        }
        seen_payloads.push_back(payload.get());
        std::lock_guard payload_lock(payload->mutex);
        for (const Arm64ReturnPatch& patch : payload->return_patches) {
            const ManagedCodePatch return_patch = {
                .address = patch.address,
                .original_bytes =
                    {
                        static_cast<uint8_t>(patch.original_instruction & 0xffU),
                        static_cast<uint8_t>((patch.original_instruction >> 8) & 0xffU),
                        static_cast<uint8_t>((patch.original_instruction >> 16) & 0xffU),
                        static_cast<uint8_t>((patch.original_instruction >> 24) & 0xffU),
                    },
                .patched_bytes =
                    {
                        static_cast<uint8_t>(patch.patched_instruction & 0xffU),
                        static_cast<uint8_t>((patch.patched_instruction >> 8) & 0xffU),
                        static_cast<uint8_t>((patch.patched_instruction >> 16) & 0xffU),
                        static_cast<uint8_t>((patch.patched_instruction >> 24) & 0xffU),
                    },
            };
            OverlayOriginalBytes(start, end, return_patch, bytes);
        }
    }
    return true;
}

bool PreparePayloadPristineLocked(const std::shared_ptr<DartCodePayload>& payload) {
    if (payload == nullptr || payload->start == 0 || payload->instructions_length == 0)
        return false;
    {
        std::lock_guard payload_lock(payload->mutex);
        if (!payload->pristine_bytes.empty()) {
            return payload->pristine_bytes.size() == payload->instructions_length;
        }
    }
    std::vector<uint8_t> normalized;
    if (!NormalizeManagedCodeBytesLocked(payload->start, payload->instructions_length,
                                         &normalized)) {
        return false;
    }
    std::lock_guard payload_lock(payload->mutex);
    if (payload->pristine_bytes.empty()) payload->pristine_bytes = std::move(normalized);
    return payload->pristine_bytes.size() == payload->instructions_length;
}

DartPlantHook* FindHookLocked(uintptr_t target) {
    const auto found = std::find_if(Hooks().begin(), Hooks().end(), [target](const auto& hook) {
        std::lock_guard hook_lock(hook->mutex);
        return HookTarget(hook.get()) == target && hook->state != HookRecordState::kUnhooked;
    });
    return found == Hooks().end() ? nullptr : found->get();
}

bool ValidateProfile(const DartPlantRuntimeProfile& profile) {
    if ((profile.flags & ~kSupportedCallbackProfileFlags) != 0 ||
        (profile.flags & DARTPLANT_PROFILE_RAW_GP_ARGUMENTS) == 0 ||
        (profile.flags & DARTPLANT_PROFILE_RAW_GP_RESULT) == 0 || profile.argument_count > 8 ||
        !IsSupportedLocation(profile.result_location)) {
        SetLastError("callback hook requires a validated ARM64 GP profile");
        return false;
    }
    if (((profile.flags & DARTPLANT_PROFILE_TAGGED_GP_ARGUMENTS) != 0 &&
         (profile.flags & DARTPLANT_PROFILE_RAW_GP_ARGUMENTS) == 0) ||
        ((profile.flags & DARTPLANT_PROFILE_TAGGED_GP_RESULT) != 0 &&
         (profile.flags & DARTPLANT_PROFILE_RAW_GP_RESULT) == 0)) {
        SetLastError("tagged GP profile flags require raw GP location mappings");
        return false;
    }
    for (uint32_t index = 0; index < profile.argument_count; ++index) {
        if (!IsSupportedLocation(profile.argument_locations[index])) {
            SetLastError("callback hook argument register is invalid");
            return false;
        }
    }
    return true;
}

bool HasLegacyCallbackMapping(const DartPlantRuntimeProfile& profile) {
    return (profile.flags & kSupportedCallbackProfileFlags) != 0;
}

DartPlantStatus FinishUnhookLocked(DartPlantHook* hook) {
    if (hook == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    const uintptr_t target = HookTarget(hook);
    const auto* host_binding = hook->host_binding == nullptr
                                   ? State().host.binding.load(std::memory_order_acquire)
                                   : hook->host_binding;

    // Real Dart entry hooks enter logical DRAINING as soon as unhook starts.
    // While draining, recursive/new Dart calls still pass through the dispatcher
    // with listeners suppressed and are counted by HookRecord::in_flight. Once
    // both in_flight and the short gate->dispatcher entrant handoff count are
    // idle, atomically close the gate. A CPU racing that close either pins first
    // (and forces us to defer) or observes CLOSED and cannot cross.
    if (hook->published_entry_hook != nullptr && hook->backend_installed) {
        BeginDrainPublishedHostHook(hook->published_entry_hook.get());
        {
            std::lock_guard hook_lock(hook->mutex);
            if (hook->in_flight != 0) return DARTPLANT_OK;
        }
        if (!ClosePublishedHostHook(hook->published_entry_hook.get())) return DARTPLANT_OK;
        {
            std::lock_guard hook_lock(hook->mutex);
            if (hook->in_flight != 0) {
                ReopenPublishedHostHookDrain(hook->published_entry_hook.get());
                return DARTPLANT_OK;
            }
        }
        const DartPlantStatus uninstall =
            UninstallPublishedHostHook(hook->published_entry_hook.get());
        hook->backend_installed.store(hook->published_entry_hook->backend_installed,
                                      std::memory_order_release);
        if (uninstall != DARTPLANT_OK) {
            std::lock_guard hook_lock(hook->mutex);
            hook->state = HookRecordState::kFailed;
            return uninstall;
        }
    } else if (hook->backend_installed) {
        const DartPlantHostUnhookCallback host_unhook =
            host_binding == nullptr ? nullptr : host_binding->unhook;
        if (target == 0 || host_unhook == nullptr ||
            host_unhook(host_binding->user_data, reinterpret_cast<void*>(target)) != 0) {
            std::lock_guard hook_lock(hook->mutex);
            hook->state = HookRecordState::kFailed;
            SetLastError("host unhook function failed");
            return DARTPLANT_UNHOOK_FAILED;
        }
        hook->backend_installed.store(false, std::memory_order_release);
    }

    hook->active.store(false, std::memory_order_release);
    if (!RestoreArm64ReturnInterception(hook)) {
        // If the physical entry is already restored, the gate is permanently
        // BYPASS_TARGET and cannot start a new backup-dependent invocation.
        // Keep the record failed/retained rather than republishing the backend.
        std::lock_guard hook_lock(hook->mutex);
        hook->state = HookRecordState::kFailed;
        SetLastError("failed to restore Dart return interception");
        return DARTPLANT_UNHOOK_FAILED;
    }
    hook->entry_ready.store(false, std::memory_order_release);
    ReleaseArm64ExceptionBridgeConsumer(hook);
    if (hook->code_target != nullptr) hook->code_target->UnbindHookRecord(hook);
    DartPlantVmAdapter* adapter_to_release = nullptr;
    {
        std::lock_guard hook_lock(hook->mutex);
        hook->state = HookRecordState::kUnhooked;
        if (hook->vm_adapter_retained) {
            adapter_to_release = hook->vm_adapter;
            hook->vm_adapter = nullptr;
            hook->vm_adapter_retained = false;
        }
    }
    VmAdapterReleaseHook(adapter_to_release);
    return DARTPLANT_OK;
}

DartPlantStatus UnhookRecordLocked(DartPlantHook* hook) {
    bool gated_drain = false;
    {
        std::lock_guard hook_lock(hook->mutex);
        if (hook->state == HookRecordState::kUnhooked) return DARTPLANT_OK;
        if (hook->state == HookRecordState::kRetired) {
            SetLastError("hook target mapping is retired and cannot be safely unhooked");
            return DARTPLANT_UNHOOK_FAILED;
        }
        if (hook->state == HookRecordState::kUnhooking) {
            return DARTPLANT_OK;
        }
        hook->state = HookRecordState::kUnhooking;
        hook->active.store(false, std::memory_order_release);
        gated_drain = hook->published_entry_hook != nullptr &&
                      hook->backend_installed.load(std::memory_order_acquire);
        for (const auto& listener : hook->listeners) {
            listener->active.store(false, std::memory_order_release);
            ReleaseListenerVmAdapterIfIdle(listener);
        }
        hook->listeners.clear();
    }
    if (gated_drain) BeginDrainPublishedHostHook(hook->published_entry_hook.get());
    {
        std::lock_guard hook_lock(hook->mutex);
        if (hook->in_flight != 0) return DARTPLANT_OK;
    }
    return FinishUnhookLocked(hook);
}

bool CanDestroyLocked(const DartPlantHook* hook) {
    return hook->state == HookRecordState::kUnhooked && hook->in_flight == 0 &&
           hook->listener_handles == 0;
}

template <typename Predicate>
bool RemoveMatchingListenersLocked(DartPlantHook* hook, Predicate&& predicate) {
    bool matched = false;
    hook->listeners.erase(
        std::remove_if(hook->listeners.begin(), hook->listeners.end(),
                       [&](const std::shared_ptr<DartPlantListenerRecord>& listener) {
                           if (listener == nullptr || !predicate(*listener)) return false;
                           matched = true;
                           listener->active.store(false, std::memory_order_release);
                           ReleaseListenerVmAdapterIfIdle(listener);
                           return true;
                       }),
        hook->listeners.end());
    return matched;
}

}  // namespace

DartPlantStatus CheckPlanTarget(uintptr_t target, const HostApiBinding* binding, bool* existing) {
    std::lock_guard lock(State().mutex);
    const auto* hook = FindHookLocked(target);
    *existing = hook != nullptr;
    if (!hook) return DARTPLANT_OK;
    if (hook->host_binding != binding) {
        SetLastError("hook plan target is owned by a different host binding");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    if (!hook->has_method) {
        SetLastError("hook plan target already has a raw hook");
        return DARTPLANT_ALREADY_HOOKED;
    }
    return DARTPLANT_OK;
}

DartPlantStatus CheckPlanReturnRoots(const DartPlantMethod* method) {
    if (!method || !method->function || !method->native_exception_metadata)
        return DARTPLANT_INVALID_ARGUMENT;
    std::lock_guard lock(State().mutex);
    const auto* hook = FindHookLocked(MethodTarget(method));
    if (!hook) return DARTPLANT_ALREADY_HOOKED;
    std::lock_guard hook_lock(hook->mutex);
    const auto* installed = hook->method_storage.get();
    const auto& graph = hook->exit_inventory;
    if (!installed || !installed->function ||
        installed->function->owner != method->function->owner ||
        !SameLogicalFunctionIdentity(installed->function->identity, method->function->identity) ||
        MethodTarget(installed) != MethodTarget(method) ||
        MethodCodeSize(installed) != MethodCodeSize(method) ||
        installed->handler_offsets != method->handler_offsets || !graph.graph_closed ||
        graph.code_start != MethodTarget(method) || graph.code_size != MethodCodeSize(method) ||
        graph.root_offsets.size() != method->handler_offsets.size() + 1 ||
        graph.root_offsets.empty() || graph.root_offsets.front() != 0)
        return DARTPLANT_ALREADY_HOOKED;
    for (size_t i = 0; i < method->handler_offsets.size(); ++i)
        if (graph.root_offsets[i + 1] != method->handler_offsets[i])
            return DARTPLANT_ALREADY_HOOKED;
    return DARTPLANT_OK;
}

static DartPlantStatus PrepareCallbackBinding(
    const DartPlantMethod* method, const DartPlantRuntimeProfile& profile,
    const DartPlantHookOptions& options, uintptr_t target,
    std::shared_ptr<const abi::DartCallLayout>& call_layout, VmMethodBinding& binding) {
    // SuspendStub can drop the Dart frame without passing a payload RET.
    const bool entry_only = IsSuspendableEntry(options.flags);
    if (entry_only != method->function->is_suspendable ||
        (entry_only && method->function->source != DartFunctionSource::kLiveVm) ||
        (options.flags == DARTPLANT_HOOK_SUSPENDABLE_ENTRY && !call_layout)) {
        SetLastError("suspendable hooks require a live entry and verified ABI for argument writes");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    // A verified per-Function DartCallLayout supersedes the legacy/manual
    // argument_locations[] escape hatch. Keep both paths independent so the
    // normal runtime API can use an otherwise conservative RuntimeProfile.
    // The trampoline itself is a raw instrumentation primitive and does not
    // require typed argument knowledge. Validate the legacy mapping only when
    // the caller explicitly opts into it; otherwise raw register/context APIs
    // remain available while typed argument/result APIs fail closed.
    if (call_layout == nullptr && HasLegacyCallbackMapping(profile) && !ValidateProfile(profile)) {
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if ((profile.flags & ~kSupportedCallbackProfileFlags) != 0) {
        SetLastError("callback profile contains unsupported flags");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (call_layout != nullptr && call_layout->dart_sp_register >= 31) {
        SetLastError("verified DartCallLayout has an invalid Dart SP register");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    if (method->function->code_target->IsShared() && !AllowsSharedCode(options)) {
        SetLastError(
            "method callback target is shared by multiple Dart Functions; explicit shared-code opt-in is required");
        return DARTPLANT_SHARED_CODE_ENTRY;
    }
    if (method->function->code_target->IsShared() && !HasSharedCodeEvidence(*method)) {
        SetLastError("shared-code callback has no complete logical alias evidence");
        return DARTPLANT_SHARED_CODE_ENTRY;
    }
    if (options.vm_adapter != nullptr &&
        method->function->source != DartFunctionSource::kSynthetic) {
        // A real Dart callback may expose the VM adapter only when every tagged
        // live location is known and the host provides both the generated-root
        // lease and the actual Thread generated<->native safepoint transition.
        // Dart_EnterScope alone is not a transition and must never be treated
        // as one.
        if (call_layout == nullptr ||
            !VmAdapterSupportsGeneratedCallbackBridge(options.vm_adapter)) {
            SetLastError(
                "VM-adapter callbacks on Dart code require a verified DartCallLayout and a GC-safe generated/native bridge");
            return DARTPLANT_UNSUPPORTED_ABI;
        }
        const DartPlantStatus proof_status = ProveLiveFunctionBinding(
            *method, options.vm_adapter, call_layout, target, AllowsSharedCode(options), &binding);
        if (proof_status != DARTPLANT_OK) return proof_status;
        const DartPlantStatus layout_status =
            BindCallLayoutProfile(*method, options.vm_adapter, binding, &call_layout);
        if (layout_status != DARTPLANT_OK) return layout_status;
    } else if (call_layout != nullptr) {
        const DartPlantStatus layout_status =
            BindCallLayoutProfile(*method, nullptr, {}, &call_layout);
        if (layout_status != DARTPLANT_OK) return layout_status;
    }
    if (method->function->source != DartFunctionSource::kSynthetic &&
        ((options.vm_adapter != nullptr && binding.exception_bridge.resolved_target == 0) ||
         (options.vm_adapter == nullptr &&
          method->function->thread_jump_to_frame_entry_point_offset == 0))) {
        SetLastError("Dart callback hook requires a generation-bound JumpToFrame capability");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (method->function->code_target->IsShared() && call_layout != nullptr) {
        // A physical shared Code entry cannot prove which logical Function
        // reached it. Shared-code callbacks remain available through the raw
        // profile path, but typed interpretation is deliberately suppressed.
        call_layout.reset();
    }

    return DARTPLANT_OK;
}

DartPlantStatus ValidateCallbackHookPreparation(
    const DartPlantMethod* method, const DartPlantRuntimeProfile& profile,
    const DartPlantHookOptions& options, std::shared_ptr<const abi::DartCallLayout>& layout) {
    const auto target = MethodTarget(method);
    if (!target || !method->function || !method->function->code_target ||
        !ValidCallbackOptions(options))
        return DARTPLANT_INVALID_ARGUMENT;
    if (options.vm_adapter != nullptr && !VmAdapterAdmissionOpen(options.vm_adapter))
        return DARTPLANT_VM_ADAPTER_BUSY;
    VmMethodBinding binding{};
    return PrepareCallbackBinding(method, profile, options, target, layout, binding);
}

RuntimeState& State() {
    static RuntimeState state;
    return state;
}

namespace {
bool ValidHostApi(const DartPlantHostApi* api) {
    return api && api->struct_size >= DARTPLANT_HOST_API_LEGACY_SIZE &&
           api->version >= DARTPLANT_HOST_API_VERSION && api->hook && api->unhook;
}

HostApiBinding CopyHostBinding(const DartPlantHostApi& api, HostPublicationPolicy policy) {
    const auto publish = HostPublicationHook(api);
    if (policy == HostPublicationPolicy::kConservative && publish)
        policy = HostPublicationPolicy::kStrict;
    return {.user_data = api.user_data,
            .hook = api.hook,
            .unhook = api.unhook,
            .hook_with_publication = publish,
            .publication_policy = policy,
            .retains_backup = HostRetainsBackup(api)};
}
}  // namespace

void InstallHostApi(const DartPlantHostApi* api, HostPublicationPolicy policy,
                    const DartPlantHostApi* suspendable) {
    if (!ValidHostApi(api)) {
        State().host.binding.store(nullptr, std::memory_order_release);
        SetLastError("host API version or function pointers are invalid");
        return;
    }
    auto* binding = new HostApiBinding(CopyHostBinding(*api, policy));
    // A local publication gate alone cannot extend a trampoline's lifetime.
    // Attach only a strict, retaining backend expressly supplied by this adapter.
    if (!binding->retains_backup && ValidHostApi(suspendable) &&
        HostPublicationHook(*suspendable) && HostRetainsBackup(*suspendable)) {
        auto* entry =
            new HostApiBinding(CopyHostBinding(*suspendable, HostPublicationPolicy::kStrict));
        entry->resident_entry_only = true;
        binding->suspendable = entry;
    }
    // Bindings are intentionally leaked while any hook may still own the
    // callback ABI. Replacing the default must not invalidate a stale
    // host/unhook function pointer used by an existing hook.
    (void) State().host.binding.exchange(binding, std::memory_order_acq_rel);
    ClearLastError();
}

void ClearHostApi(const HostApiBinding* expected_binding) {
    if (expected_binding == nullptr) return;
    const HostApiBinding* expected = expected_binding;
    (void) State().host.binding.compare_exchange_strong(
        expected, nullptr, std::memory_order_acq_rel, std::memory_order_acquire);
}

void RefreshModules() { ReplaceModules(EnumerateModules()); }

void ReplaceModules(std::vector<ModuleImage> modules) {
    std::lock_guard lock(State().mutex);
    State().modules = std::move(modules);
}

bool ReadCodeWithManagedPatches(const void* address, size_t size, std::vector<uint8_t>* out_bytes) {
    if (out_bytes == nullptr) return false;
    out_bytes->clear();
    if (address == nullptr || size == 0) return false;
    const uintptr_t start = reinterpret_cast<uintptr_t>(address);
    if (start > UINTPTR_MAX - size) return false;
    // Hook installation/unhook and the managed-patch registry are serialized by
    // State().mutex. Copy the live bytes under the same lock so the snapshot and
    // patch overlay describe one coherent DartPlant hook lifecycle state.
    std::lock_guard state_lock(State().mutex);
    std::vector<uint8_t> normalized;
    if (!NormalizeManagedCodeBytesLocked(start, size, &normalized)) return false;
    *out_bytes = std::move(normalized);
    return true;
}

bool Arm64ProofRangeHasManagedCodeLocked(uintptr_t address, size_t size) {
    if (address == 0 || size == 0 || address > UINTPTR_MAX - size) return true;
    const uintptr_t end = address + size;
    const auto overlaps = [address, end](uintptr_t start, size_t length) {
        return length != 0 && start < end &&
               (start > UINTPTR_MAX - length || start + length > address);
    };
    for (const auto& hook : Hooks()) {
        std::lock_guard hook_lock(hook->mutex);
        if (hook->state == HookRecordState::kUnhooked || !hook->code_target) continue;
        const auto& target = *hook->code_target;
        if (overlaps(target.entry, target.code_size)) return true;
        for (const auto& patch : hook->managed_backend_patches)
            if (overlaps(patch.address, patch.original_bytes.size())) return true;
        // State().mutex serializes return consumers with hook installation.
        // Avoid taking a second payload lock: the preparing caller may already
        // hold the same shared payload's mutex through another entry.
        if (hook->payload_return_consumer && target.payload &&
            overlaps(target.payload->start, target.payload->instructions_length))
            return true;
    }
    return false;
}

std::string FingerprintCodeWithManagedPatches(const void* address, size_t size) {
    if (address == nullptr || size == 0) return FingerprintCode(address, size);
    std::vector<uint8_t> normalized;
    if (!ReadCodeWithManagedPatches(address, size, &normalized)) return {};
    return FingerprintCode(normalized.data(), normalized.size());
}

DartPlantStatus InvalidateRuntimeHooks(
    const std::shared_ptr<std::atomic_uint64_t>& runtime_generation) {
    if (runtime_generation == nullptr) return DARTPLANT_OK;
    std::lock_guard lock(State().mutex);
    DartPlantStatus status = DARTPLANT_OK;
    for (const auto& hook : Hooks()) {
        bool matched = false;
        bool empty_after = false;
        {
            std::lock_guard hook_lock(hook->mutex);
            if (hook->state == HookRecordState::kRetired) continue;
            if (hook->listeners.empty()) {
                // Compatibility for raw/internal HookRecords that predate
                // listener-scoped ownership. New callback hooks always carry
                // at least one listener record, so this fallback cannot make a
                // process-wide physical hook depend on its historical first
                // owner again.
                matched = hook->runtime_generation == runtime_generation;
            } else {
                matched = RemoveMatchingListenersLocked(
                    hook.get(), [&](const DartPlantListenerRecord& listener) {
                        return listener.runtime_generation == runtime_generation;
                    });
            }
            empty_after = hook->listeners.empty();
        }
        if (!matched || !empty_after) continue;
        const DartPlantStatus unhook_status = UnhookRecordLocked(hook.get());
        if (unhook_status != DARTPLANT_OK) status = unhook_status;
    }
    return status;
}

void RetireRuntimeHooks(const std::shared_ptr<std::atomic_uint64_t>& runtime_generation) {
    if (runtime_generation == nullptr) return;
    std::lock_guard lock(State().mutex);
    for (const auto& hook : Hooks()) {
        std::lock_guard hook_lock(hook->mutex);
        if (hook->state == HookRecordState::kUnhooked) continue;
        const bool matched = hook->listeners.empty()
                                 ? hook->runtime_generation == runtime_generation
                                 : RemoveMatchingListenersLocked(
                                       hook.get(), [&](const DartPlantListenerRecord& listener) {
                                           return listener.runtime_generation == runtime_generation;
                                       });
        if (!matched) continue;
        if (!hook->listeners.empty()) continue;
        hook->active.store(false, std::memory_order_release);
        hook->state = HookRecordState::kRetired;
        ReleaseArm64ExceptionBridgeConsumer(hook.get());
    }
}

DartPlantStatus InvalidateRuntimeImageHooks(
    const std::shared_ptr<std::atomic_uint64_t>& runtime_generation, uint64_t image_id,
    uint64_t image_incarnation_epoch) {
    if (runtime_generation == nullptr || image_id == 0) return DARTPLANT_OK;
    std::lock_guard lock(State().mutex);
    DartPlantStatus status = DARTPLANT_OK;
    for (const auto& hook : Hooks()) {
        bool matched = false;
        bool empty_after = false;
        {
            std::lock_guard hook_lock(hook->mutex);
            if (hook->state == HookRecordState::kRetired) continue;
            if (hook->listeners.empty()) {
                matched =
                    hook->runtime_generation == runtime_generation &&
                    hook->code_target != nullptr && hook->code_target->image_id == image_id &&
                    (image_incarnation_epoch == 0 ||
                     hook->code_target->owner.image_incarnation_epoch == image_incarnation_epoch);
            } else {
                matched = RemoveMatchingListenersLocked(
                    hook.get(), [&](const DartPlantListenerRecord& listener) {
                        if (listener.runtime_generation != runtime_generation ||
                            listener.requested_method == nullptr ||
                            listener.requested_method->function == nullptr) {
                            return false;
                        }
                        const auto& owner = listener.requested_method->function->owner;
                        return owner.image_id == image_id &&
                               (image_incarnation_epoch == 0 ||
                                owner.image_incarnation_epoch == image_incarnation_epoch);
                    });
            }
            empty_after = hook->listeners.empty();
        }
        if (!matched || !empty_after) continue;
        const DartPlantStatus unhook_status = UnhookRecordLocked(hook.get());
        if (unhook_status != DARTPLANT_OK) status = unhook_status;
    }
    return status;
}

void RetireRuntimeImageHooks(const std::shared_ptr<std::atomic_uint64_t>& runtime_generation,
                             uint64_t image_id, uint64_t image_incarnation_epoch) {
    if (runtime_generation == nullptr || image_id == 0) return;
    std::lock_guard lock(State().mutex);
    for (const auto& hook : Hooks()) {
        std::lock_guard hook_lock(hook->mutex);
        if (hook->state == HookRecordState::kUnhooked) continue;
        const bool matched =
            hook->listeners.empty()
                ? hook->runtime_generation == runtime_generation && hook->code_target != nullptr &&
                      hook->code_target->image_id == image_id &&
                      (image_incarnation_epoch == 0 ||
                       hook->code_target->owner.image_incarnation_epoch == image_incarnation_epoch)
                : std::any_of(hook->listeners.begin(), hook->listeners.end(),
                              [&](const std::shared_ptr<DartPlantListenerRecord>& listener) {
                                  if (listener == nullptr ||
                                      listener->runtime_generation != runtime_generation ||
                                      listener->requested_method == nullptr ||
                                      listener->requested_method->function == nullptr) {
                                      return false;
                                  }
                                  const auto& owner = listener->requested_method->function->owner;
                                  return owner.image_id == image_id &&
                                         (image_incarnation_epoch == 0 ||
                                          owner.image_incarnation_epoch == image_incarnation_epoch);
                              });
        if (!matched) continue;
        hook->active.store(false, std::memory_order_release);
        for (const auto& listener : hook->listeners) {
            listener->active.store(false, std::memory_order_release);
            ReleaseListenerVmAdapterIfIdle(listener);
        }
        hook->listeners.clear();
        hook->state = HookRecordState::kRetired;
        ReleaseArm64ExceptionBridgeConsumer(hook.get());
    }
}

DartPlantStatus QuiesceVmAdapterHooks(DartPlantVmAdapter* adapter) {
    if (adapter == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    // Serialize with callback-hook installation so closing admission and
    // starting logical unhook form one publication boundary. Existing
    // invocations remain pinned by HookRecord::in_flight and finish against
    // the still-valid artifact binding before retirement can complete.
    std::lock_guard lock(State().mutex);
    VmAdapterCloseAdmission(adapter);
    DartPlantStatus status = DARTPLANT_OK;
    for (const auto& hook : Hooks()) {
        bool matched = false;
        bool empty_after = false;
        {
            std::lock_guard hook_lock(hook->mutex);
            if (hook->state == HookRecordState::kRetired ||
                hook->state == HookRecordState::kUnhooked) {
                continue;
            }
            if (hook->listeners.empty()) {
                matched = hook->vm_adapter == adapter && hook->vm_adapter_retained;
            } else {
                matched = RemoveMatchingListenersLocked(
                    hook.get(), [&](const DartPlantListenerRecord& listener) {
                        return listener.vm_adapter == adapter;
                    });
            }
            empty_after = hook->listeners.empty();
        }
        if (!matched || !empty_after) continue;
        const DartPlantStatus unhook_status = UnhookRecordLocked(hook.get());
        if (unhook_status != DARTPLANT_OK) status = unhook_status;
    }
    return status;
}

bool IsTargetHooked(uintptr_t target) {
    DartPlantHook* hook = FindHookLocked(target);
    return hook != nullptr && hook->active.load(std::memory_order_acquire);
}

DartPlantStatus InstallHook(const std::shared_ptr<DartEntryTarget>& code_target, void* replacement,
                            void** backup, DartPlantHook** out_hook) {
    const uintptr_t target = code_target == nullptr ? 0 : code_target->entry;
    if (target == 0 || replacement == nullptr || backup == nullptr || out_hook == nullptr) {
        SetLastError("hook arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(State().mutex);
    const auto* host_binding = State().host.binding.load(std::memory_order_acquire);
    if (host_binding == nullptr || host_binding->hook == nullptr ||
        host_binding->unhook == nullptr) {
        SetLastError("host hook API is not initialized");
        return DARTPLANT_HOST_API_UNAVAILABLE;
    }
    if (FindHookLocked(target) != nullptr) {
        SetLastError("target is already hooked");
        return DARTPLANT_ALREADY_HOOKED;
    }
    try {
        if (Hooks().size() == Hooks().max_size()) throw std::bad_alloc();
        Hooks().reserve(Hooks().size() + 1);
    } catch (...) {
        SetLastError("failed to reserve hook registry ownership");
        return DARTPLANT_HOOK_FAILED;
    }
    std::vector<uint8_t> pristine;
    if (!SnapshotEntryTarget(code_target, &pristine)) {
        SetLastError("failed to snapshot hook target before installation");
        return DARTPLANT_HOOK_FAILED;
    }
    auto hook = std::make_unique<DartPlantHook>();
    hook->code_target = code_target;
    if (!PrepareManagedPatchSnapshot(hook.get(), pristine)) {
        SetLastError("failed to prepare hook patch integrity snapshot");
        return DARTPLANT_HOOK_FAILED;
    }
    void* original = nullptr;
    if (host_binding->hook(host_binding->user_data, reinterpret_cast<void*>(target), replacement,
                           &original) != 0 ||
        original == nullptr) {
        SetLastError("host hook function failed");
        return DARTPLANT_HOOK_FAILED;
    }
    hook->backend_installed = true;
    if (!CaptureManagedPatchedBytes(hook.get())) {
        // All buffers were allocated before calling the backend, so reaching
        // this branch means an internal invariant failed rather than OOM. Keep
        // ownership only if the backend cannot restore its own patch.
        if (host_binding->unhook(host_binding->user_data, reinterpret_cast<void*>(target)) != 0) {
            hook->backup.store(original, std::memory_order_release);
            hook->host_binding = host_binding;
            hook->active.store(false, std::memory_order_release);
            hook->state = HookRecordState::kFailed;
            Hooks().push_back(std::move(hook));
        } else {
            hook->backend_installed = false;
        }
        SetLastError("failed to record hook backend code patches");
        return DARTPLANT_HOOK_FAILED;
    }
    hook->backup.store(original, std::memory_order_release);
    hook->host_binding = host_binding;
    hook->state = HookRecordState::kInstalled;
    hook->code_target->BindHookRecord(hook.get());
    hook->active.store(true, std::memory_order_release);
    *backup = original;
    *out_hook = hook.get();
    Hooks().push_back(std::move(hook));
    return DARTPLANT_OK;
}

DartPlantStatus InstallHook(uintptr_t target, void* replacement, void** backup,
                            DartPlantHook** out_hook) {
    if (target == 0) {
        SetLastError("hook target is invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    auto code_target = std::make_shared<DartEntryTarget>();
    code_target->id = target;
    code_target->entry = target;
    return InstallHook(code_target, replacement, backup, out_hook);
}

DartPlantStatus RemoveHook(DartPlantHook* hook) {
    if (hook == nullptr) {
        SetLastError("hook is null");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::lock_guard lock(State().mutex);
    return UnhookRecordLocked(hook);
}

void ResetHooks() {
    std::lock_guard lock(State().mutex);
    try {
        if (Hooks().size() >
            PublishedCallbackHooks().max_size() - PublishedCallbackHooks().size()) {
            SetLastError("too many published callback hooks to retain");
            return;
        }
        PublishedCallbackHooks().reserve(PublishedCallbackHooks().size() + Hooks().size());
    } catch (...) {
        SetLastError("failed to reserve published callback hook ownership");
        return;
    }
    bool incomplete = false;
    for (auto& hook : Hooks()) {
        if (hook->state != HookRecordState::kUnhooked) {
            if (UnhookRecordLocked(hook.get()) != DARTPLANT_OK) incomplete = true;
        }
    }
    auto& published = PublishedCallbackHooks();
    for (auto it = Hooks().begin(); it != Hooks().end();) {
        DartPlantVmAdapter* adapter_to_release = nullptr;
        std::unique_ptr<DartPlantHook> published_hook;
        {
            auto& hook = *it;
            std::lock_guard hook_lock(hook->mutex);
            if (!CanDestroyLocked(hook.get())) {
                ++it;
                continue;
            }
            if (hook->replacement_entry != nullptr) {
                if (hook->vm_adapter_retained) adapter_to_release = hook->vm_adapter;
                hook->vm_adapter = nullptr;
                hook->vm_adapter_retained = false;
                published_hook = std::move(hook);
            } else {
                DestroyArm64CallbackStub(hook->replacement_entry, hook->replacement_entry_size);
                if (hook->vm_adapter_retained) adapter_to_release = hook->vm_adapter;
                hook->vm_adapter_retained = false;
            }
        }
        it = Hooks().erase(it);
        if (published_hook != nullptr) published.push_back(std::move(published_hook));
        if (adapter_to_release != nullptr) VmAdapterReleaseHook(adapter_to_release);
    }
    if (incomplete) SetLastError("one or more hooks could not be reset");
}

void ReleaseHook(DartPlantHook* hook) {
    if (hook == nullptr) return;
    std::lock_guard lock(State().mutex);
    std::lock_guard hook_lock(hook->mutex);
    hook->release_requested = true;
    // Callback records are reclaimed by ResetHooks once there are no in-flight
    // invocations. Published entry stubs and the hook objects they name are
    // retained by PublishedCallbackHooks for stale instruction fetches.
}

bool BeginInvocation(DartPlantHook* hook,
                     std::vector<std::shared_ptr<DartPlantListenerRecord>>* listeners) {
    if (hook == nullptr || listeners == nullptr) return false;
    std::lock_guard lock(hook->mutex);
    if (!hook->has_method || hook->state == HookRecordState::kRetired ||
        hook->state == HookRecordState::kUnhooked || hook->state == HookRecordState::kInstalling) {
        return false;
    }

    const bool published_passthrough = hook->published_entry_hook != nullptr &&
                                       hook->backend_installed.load(std::memory_order_acquire);
    if (hook->state == HookRecordState::kFailed && !published_passthrough) {
        return false;
    }

    // A gated real-Dart entry remains physically callable while logical unhook
    // is draining. Pin every passthrough original invocation so host unhook can
    // never reclaim its backup trampoline underneath executing Dart code.
    ++hook->in_flight;
    listeners->clear();
    if (hook->state != HookRecordState::kInstalled ||
        !hook->active.load(std::memory_order_acquire)) {
        return true;
    }

    for (const auto& listener : hook->listeners) {
        if (listener == nullptr || !listener->active.load(std::memory_order_acquire)) continue;
        if (listener->admission != nullptr && !listener->admission->load(std::memory_order_acquire))
            continue;
        if (listener->runtime_generation != nullptr &&
            (listener->expected_runtime_generation == 0 ||
             listener->runtime_generation->load(std::memory_order_acquire) !=
                 listener->expected_runtime_generation)) {
            continue;
        }
        if (listener->vm_adapter != nullptr && !VmAdapterAdmissionOpen(listener->vm_adapter)) {
            continue;
        }
        bool abi_binding_current = true;
        if (listener->vm_adapter != nullptr && listener->call_layout != nullptr &&
            listener->call_layout->vm_artifact_generation != 0) {
            DartPlantVmCapabilityProof call_binding{};
            DartPlantVmCapabilityProof object_binding{};
            const RuntimeProfileRecord* call_profile = nullptr;
            const RuntimeProfileRecord* object_profile = nullptr;
            call_binding.struct_size = sizeof(call_binding);
            abi_binding_current =
                VmAdapterGetCapabilityBinding(listener->vm_adapter,
                                              DARTPLANT_VM_CAP_INVOCATION_CALL_ABI, &call_binding,
                                              &call_profile) == DARTPLANT_OK &&
                call_profile == listener->call_layout->vm_call_profile &&
                call_binding.artifact_generation == listener->call_layout->vm_artifact_generation &&
                call_binding.isolate_generation == listener->call_layout->vm_isolate_generation;
            if (abi_binding_current && listener->call_layout->closure_signature.has_value()) {
                object_binding.struct_size = sizeof(object_binding);
                abi_binding_current =
                    VmAdapterGetCapabilityBinding(
                        listener->vm_adapter, DARTPLANT_VM_CAP_FUNCTION_TYPE_LAYOUT,
                        &object_binding, &object_profile) == DARTPLANT_OK &&
                    object_profile == listener->call_layout->vm_object_profile &&
                    object_binding.artifact_generation ==
                        listener->call_layout->vm_artifact_generation &&
                    object_binding.isolate_generation ==
                        listener->call_layout->vm_isolate_generation;
            }
        }
        if (!abi_binding_current) continue;
        listeners->push_back(listener);
        listener->in_flight.fetch_add(1, std::memory_order_acq_rel);
    }
    return true;
}

void InvocationExited(DartPlantHook* hook) {
    if (hook == nullptr) return;
    bool finish_unhook = false;
    {
        std::lock_guard lock(hook->mutex);
        if (hook->in_flight != 0) --hook->in_flight;
        finish_unhook = hook->in_flight == 0 && hook->state == HookRecordState::kUnhooking;
    }
    if (finish_unhook) {
        std::lock_guard state_lock(State().mutex);
        bool still_unhooking = false;
        {
            std::lock_guard hook_lock(hook->mutex);
            still_unhooking = hook->state == HookRecordState::kUnhooking;
        }
        if (still_unhooking) FinishUnhookLocked(hook);
    }
}

DartPlantStatus InstallCallbackHook(
    const DartPlantMethod* method, const DartPlantRuntimeProfile& profile,
    const DartPlantHookOptions& options, int32_t priority, DartPlantHook** out_hook,
    DartPlantListener** out_listener, uint64_t validated_null_value,
    std::shared_ptr<std::atomic_uint64_t> runtime_generation, uint64_t expected_runtime_generation,
    uint64_t validated_bool_true_value, uint64_t validated_bool_false_value,
    std::shared_ptr<const abi::DartCallLayout> call_layout,
    std::shared_ptr<std::atomic_bool> admission, const HostApiBinding* plan_binding) {
    const uintptr_t target = MethodTarget(method);
    if (target == 0 || method == nullptr || method->function == nullptr ||
        method->function->code_target == nullptr ||
        (out_hook == nullptr && out_listener == nullptr) || !ValidCallbackOptions(options)) {
        SetLastError("callback hook arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    VmMethodBinding binding{};
    const auto prepared =
        PrepareCallbackBinding(method, profile, options, target, call_layout, binding);
    if (prepared != DARTPLANT_OK) return prepared;

    std::lock_guard lock(State().mutex);
    const auto* primary = State().host.binding.load(std::memory_order_acquire);
    const auto* host_binding = SelectCallbackHost(primary, options.flags);
    if (plan_binding && host_binding != plan_binding) {
        SetLastError("hook plan host binding changed before installation");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    if (host_binding == nullptr || host_binding->hook == nullptr ||
        host_binding->unhook == nullptr) {
        SetLastError("host hook API is not initialized");
        return DARTPLANT_HOST_API_UNAVAILABLE;
    }
    if (options.vm_adapter != nullptr && !VmAdapterAdmissionOpen(options.vm_adapter)) {
        SetLastError("VM adapter is quiescing and rejects new callback hooks");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    const bool real_dart = method->function->source != DartFunctionSource::kSynthetic;
    if (IsSuspendableEntry(options.flags) && !host_binding->retains_backup) {
        SetLastError("suspendable entry requires a retained original trampoline");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (real_dart && !HostBindingSupportsPublishedHooks(host_binding)) {
        SetLastError(
            "real Dart callback hooks require strict publication or an audited local publication gate host");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (FindHookLocked(target) != nullptr) {
        SetLastError("target is already hooked");
        return DARTPLANT_ALREADY_HOOKED;
    }
    try {
        if (Hooks().size() == Hooks().max_size()) throw std::bad_alloc();
        Hooks().reserve(Hooks().size() + 1);
    } catch (...) {
        SetLastError("failed to reserve hook registry ownership");
        return DARTPLANT_HOOK_FAILED;
    }

    auto hook = std::make_unique<DartPlantHook>();
    hook->code_target = method->function->code_target;
    hook->has_method = true;
    hook->shared_code_opt_in = AllowsSharedCode(options);
    hook->method_storage = std::make_unique<DartPlantMethod>(*method);
    hook->profile = profile;
    hook->options = options;
    hook->vm_adapter = options.vm_adapter;
    hook->validated_null_value = validated_null_value;
    hook->validated_bool_true_value = validated_bool_true_value;
    hook->validated_bool_false_value = validated_bool_false_value;
    hook->call_layout = std::move(call_layout);
    if (method->function->source != DartFunctionSource::kSynthetic &&
        binding.exception_profile != nullptr) {
        hook->exception_bridge_binding = {
            .verified = true,
            .target = binding.exception_bridge.resolved_target,
            .artifact_generation = binding.exception_bridge.artifact_generation,
            .isolate_generation = binding.exception_bridge.isolate_generation,
            .profile_version = binding.exception_bridge.profile_version,
            .abi_domain_key = vm_abi::BuildCapabilityAbiKey(
                *binding.exception_profile, vm_abi::kCapabilityExceptionBridgeLayout),
        };
    } else if (method->function->source != DartFunctionSource::kSynthetic) {
        hook->exception_bridge_binding = {};
        hook->exception_bridge_binding.verified =
            method->function->thread_jump_to_frame_entry_point_offset != 0;
        hook->exception_bridge_binding.thread_offset =
            method->function->thread_jump_to_frame_entry_point_offset;
    }
    hook->host_binding = host_binding;
    hook->runtime_generation = std::move(runtime_generation);
    hook->expected_runtime_generation = expected_runtime_generation;
    hook->state = HookRecordState::kInstalling;
    hook->entry_published.store(false, std::memory_order_relaxed);
    hook->entry_ready.store(false, std::memory_order_relaxed);
    auto first_listener =
        MakeListenerLocked(hook.get(), method, options, priority, hook->runtime_generation,
                           hook->expected_runtime_generation, hook->validated_null_value,
                           hook->validated_bool_true_value, hook->validated_bool_false_value,
                           hook->call_layout, hook->exception_bridge_binding, admission);
    InsertListenerLocked(hook.get(), first_listener);
    std::vector<uint8_t> pristine;
    if (!SnapshotEntryTarget(hook->code_target, &pristine)) {
        SetLastError("failed to snapshot callback target before installation");
        return DARTPLANT_HOOK_FAILED;
    }
    if (!PrepareManagedPatchSnapshot(hook.get(), pristine)) {
        SetLastError("failed to prepare callback patch integrity snapshot");
        return DARTPLANT_HOOK_FAILED;
    }
    std::unique_ptr<DartPlantListener> listener_handle;
    if (out_listener != nullptr) {
        try {
            listener_handle = std::make_unique<DartPlantListener>();
        } catch (...) {
            SetLastError("failed to allocate callback listener handle");
            return DARTPLANT_HOOK_FAILED;
        }
        listener_handle->hook = hook.get();
        listener_handle->record = first_listener;
    }
    // Grouped installation needs a retryable inactive handle even if this
    // target failed after publication. Legacy callers retain their existing
    // success-only output contract; the registry still owns failed hooks.
    const auto retain_failed = [&] {
        if (admission != nullptr && listener_handle != nullptr) {
            first_listener->active.store(false, std::memory_order_release);
            ++hook->listener_handles;
            *out_listener = listener_handle.release();
        }
        Hooks().push_back(std::move(hook));
    };
    if (method->function->source != DartFunctionSource::kSynthetic &&
        !PreparePayloadPristineLocked(hook->code_target->payload)) {
        SetLastError("failed to capture pristine Dart Code payload before return interception");
        return DARTPLANT_HOOK_FAILED;
    }
    hook->replacement_entry =
        CreateArm64CallbackStub(hook.get(), target, &hook->replacement_entry_size);
    if (hook->replacement_entry == nullptr) {
        SetLastError("failed to allocate ARM64 callback stub");
        return DARTPLANT_HOOK_FAILED;
    }

    if (real_dart && !IsSuspendableEntry(options.flags)) {
        DartPlantStatus return_status = InstallArm64ReturnInterception(hook.get());
        if (return_status == DARTPLANT_OK && !PrepareReturnCounters(*hook, *first_listener)) {
            (void) RestoreArm64ReturnInterception(hook.get());
            return_status = DARTPLANT_HOOK_FAILED;
        }
        if (return_status != DARTPLANT_OK) {
            DestroyArm64CallbackStub(hook->replacement_entry, hook->replacement_entry_size);
            hook->replacement_entry = nullptr;
            hook->replacement_entry_size = 0;
            if (hook->payload_return_consumer) {
                hook->active.store(false, std::memory_order_release);
                hook->state = HookRecordState::kFailed;
                hook->listeners.clear();
                retain_failed();
            }
            return return_status;
        }
    }

    // Reserve process-lifetime ownership before either a strict or local-gated
    // backend can publish executable control flow. Published callback/gate
    // pages are never reclaimed without a host-provided instruction-fetch
    // quiescence proof.
    try {
        PublishedCallbackHooks().reserve(PublishedCallbackHooks().size() + 1);
    } catch (...) {
        if (real_dart) (void) RestoreArm64ReturnInterception(hook.get());
        DestroyArm64CallbackStub(hook->replacement_entry, hook->replacement_entry_size);
        hook->replacement_entry = nullptr;
        hook->replacement_entry_size = 0;
        SetLastError("failed to reserve callback entry publication ownership");
        return DARTPLANT_HOOK_FAILED;
    }

    void* original = nullptr;
    if (real_dart) {
        try {
            hook->published_entry_hook = std::make_unique<PublishedHostHook>();
        } catch (...) {
            (void) RestoreArm64ReturnInterception(hook.get());
            DestroyArm64CallbackStub(hook->replacement_entry, hook->replacement_entry_size);
            hook->replacement_entry = nullptr;
            hook->replacement_entry_size = 0;
            SetLastError("failed to allocate Dart entry publication ownership");
            return DARTPLANT_HOOK_FAILED;
        }
        DartPlantStatus published_status = PreparePublishedHostHook(
            hook->published_entry_hook.get(), host_binding, target, hook->replacement_entry, true);
        if (published_status != DARTPLANT_OK) {
            (void) RestoreArm64ReturnInterception(hook.get());
            DestroyArm64CallbackStub(hook->replacement_entry, hook->replacement_entry_size);
            hook->replacement_entry = nullptr;
            hook->replacement_entry_size = 0;
            return published_status;
        }
        // Runtime entry points hold runtime->mutex from their full
        // IsCurrentRuntimeMethod check through installation. HookPlan repeats
        // that current-image/owner check before arming the logical group.
        // Recheck the owner-stamped physical terminal windows at this separate
        // boundary before the host can publish the entry patch.
        if (!ValidateArm64ReturnGraphProofs(hook.get())) {
            SetLastError("ARM64 terminal-call proof changed before entry publication");
            published_status = DARTPLANT_FINGERPRINT_MISMATCH;
        } else {
            published_status =
                InstallPublishedHostHook(hook->published_entry_hook.get(), &original);
        }
        hook->backend_installed.store(hook->published_entry_hook->backend_installed,
                                      std::memory_order_release);
        hook->entry_published.store(hook->published_entry_hook->ever_published,
                                    std::memory_order_release);
        if (published_status != DARTPLANT_OK) {
            hook->active.store(false, std::memory_order_release);
            if (hook->published_entry_hook->ever_published) {
                hook->backup.store(hook->published_entry_hook->gate.backup,
                                   std::memory_order_release);
            }
            const bool returns_restored = RestoreArm64ReturnInterception(hook.get());
            if (hook->published_entry_hook->ever_published || !returns_restored) {
                hook->state = hook->published_entry_hook->ever_published
                                  ? HookRecordState::kFailedAfterPublished
                                  : HookRecordState::kFailed;
                hook->listeners.clear();
                retain_failed();
            } else {
                DestroyPublishedHostHookGate(hook->published_entry_hook.get());
                DestroyArm64CallbackStub(hook->replacement_entry, hook->replacement_entry_size);
                hook->replacement_entry = nullptr;
                hook->replacement_entry_size = 0;
            }
            return published_status;
        }
    } else {
        const int host_status =
            host_binding->hook(host_binding->user_data, reinterpret_cast<void*>(target),
                               hook->replacement_entry, &original);
        if (host_status != 0 || original == nullptr) {
            const bool ever_published =
                host_status == DARTPLANT_HOST_HOOK_FAILED_AFTER_PUBLISHED ||
                host_status == DARTPLANT_HOST_HOOK_FAILED_RECOVERY_REQUIRED ||
                (host_status == 0 && original == nullptr);
            if (ever_published) {
                hook->backup.store(original, std::memory_order_release);
                hook->host_binding = host_binding;
                hook->backend_installed.store(
                    host_status == DARTPLANT_HOST_HOOK_FAILED_RECOVERY_REQUIRED || host_status == 0,
                    std::memory_order_release);
                hook->entry_published.store(true, std::memory_order_release);
                hook->state = HookRecordState::kFailedAfterPublished;
                hook->active.store(false, std::memory_order_release);
                hook->listeners.clear();
                retain_failed();
            } else {
                DestroyArm64CallbackStub(hook->replacement_entry, hook->replacement_entry_size);
                hook->replacement_entry = nullptr;
                hook->replacement_entry_size = 0;
            }
            SetLastError("host hook function failed");
            return DARTPLANT_HOOK_FAILED;
        }
        hook->backend_installed.store(true, std::memory_order_release);
        hook->entry_published.store(true, std::memory_order_release);
    }

    hook->backup.store(original, std::memory_order_release);
    hook->entry_ready.store(true, std::memory_order_release);
    const bool return_proofs_current = ValidateArm64ReturnGraphProofs(hook.get());
    if (!return_proofs_current || !CaptureManagedPatchedBytes(hook.get())) {
        bool backend_restored = false;
        if (real_dart) {
            // The callback was never armed, so close INSTALLING directly before
            // asking the host to restore target. No generated entrant can have
            // crossed this gate.
            (void) ClosePublishedHostHook(hook->published_entry_hook.get());
            backend_restored =
                UninstallPublishedHostHook(hook->published_entry_hook.get()) == DARTPLANT_OK;
            hook->backend_installed.store(hook->published_entry_hook->backend_installed,
                                          std::memory_order_release);
        } else {
            backend_restored =
                host_binding->unhook(host_binding->user_data, reinterpret_cast<void*>(target)) == 0;
            hook->backend_installed.store(!backend_restored, std::memory_order_release);
        }
        const bool returns_restored = RestoreArm64ReturnInterception(hook.get());
        hook->active.store(false, std::memory_order_release);
        hook->state = HookRecordState::kFailed;
        hook->listeners.clear();
        // A real-Dart gate whose target was ever published must retain both the
        // gate cookie and callback veneer even after rollback, because another
        // CPU may have fetched the old backend branch already.
        if (real_dart && !hook->published_entry_hook->ever_published && backend_restored &&
            returns_restored) {
            DestroyPublishedHostHookGate(hook->published_entry_hook.get());
            DestroyArm64CallbackStub(hook->replacement_entry, hook->replacement_entry_size);
            hook->replacement_entry = nullptr;
            hook->replacement_entry_size = 0;
        } else {
            retain_failed();
        }
        SetLastError(return_proofs_current
                         ? "failed to record callback backend code patches"
                         : "ARM64 terminal-call proof changed before callback admission");
        return DARTPLANT_HOOK_FAILED;
    }
    if (real_dart) RegisterArm64ExceptionBridgeConsumer(hook.get());
    hook->state = HookRecordState::kInstalled;
    hook->code_target->BindHookRecord(hook.get());
    // VM adapter ownership is listener-scoped. The physical hook can outlive
    // any one IsolateGroup while listeners from sibling owners continue to
    // share the same process-wide AOT entry patch.
    hook->vm_adapter_retained = false;
    hook->active.store(true, std::memory_order_release);
    if (real_dart && !plan_binding) ArmPublishedHostHook(hook->published_entry_hook.get());
    if (out_hook != nullptr) *out_hook = hook.get();
    if (out_listener != nullptr) {
        ++hook->listener_handles;
        *out_listener = listener_handle.release();
    }
    Hooks().push_back(std::move(hook));
    return DARTPLANT_OK;
}

bool ArmCallbackHook(DartPlantHook* hook) {
    if (hook == nullptr) return false;
    std::lock_guard state_lock(State().mutex);
    std::lock_guard lock(hook->mutex);
    if (hook->state != HookRecordState::kInstalled) {
        return false;
    }
    // Synthetic/raw hooks have no publication gate; their backend entry is
    // already callable once the HookRecord is installed.
    if (hook->published_entry_hook == nullptr) return true;
    if (!hook->entry_ready.load(std::memory_order_acquire) || !ValidateArm64ReturnGraphProofs(hook))
        return false;
    ArmPublishedHostHook(hook->published_entry_hook.get());
    return true;
}

DartPlantStatus AddCallbackListener(DartPlantHook* hook, const DartPlantMethod* requested_method,
                                    const DartPlantHookOptions& options, int32_t priority,
                                    DartPlantListener** out_listener,
                                    const std::shared_ptr<std::atomic_uint64_t>& runtime_generation,
                                    uint64_t expected_runtime_generation,
                                    uint64_t validated_null_value,
                                    uint64_t validated_bool_true_value,
                                    uint64_t validated_bool_false_value,
                                    std::shared_ptr<const abi::DartCallLayout> call_layout,
                                    std::shared_ptr<std::atomic_bool> admission) {
    if (hook == nullptr || requested_method == nullptr || out_listener == nullptr ||
        !ValidCallbackOptions(options)) {
        SetLastError("listener arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    const bool entry_only = IsSuspendableEntry(options.flags);
    if (entry_only != IsSuspendableEntry(hook->options.flags) ||
        entry_only != (requested_method->function && requested_method->function->is_suspendable) ||
        (entry_only && (requested_method->function->source != DartFunctionSource::kLiveVm ||
                        options.flags != hook->options.flags)) ||
        (options.flags == DARTPLANT_HOOK_SUSPENDABLE_ENTRY && !call_layout)) {
        SetLastError("listener and physical entry have incompatible return contracts");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    const uintptr_t requested_target = MethodTarget(requested_method);
    if (requested_target != 0 && requested_target != HookTarget(hook)) {
        SetLastError("listener method does not resolve to the active entry target");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (requested_method->function != nullptr &&
        requested_method->function->code_target != nullptr &&
        requested_method->function->code_target->IsShared() &&
        (!hook->shared_code_opt_in || !AllowsSharedCode(options))) {
        SetLastError(
            "method listener target is shared by multiple Dart Functions; both the physical hook and listener require explicit shared-code opt-in");
        return DARTPLANT_SHARED_CODE_ENTRY;
    }
    if (runtime_generation != nullptr &&
        (expected_runtime_generation == 0 ||
         runtime_generation->load(std::memory_order_acquire) != expected_runtime_generation)) {
        SetLastError("listener runtime generation is stale");
        return DARTPLANT_RUNTIME_NOT_READY;
    }

    VmMethodBinding binding{};
    if (requested_method->function != nullptr &&
        requested_method->function->source != DartFunctionSource::kSynthetic) {
        // Listener admission must enforce the same generated/native bridge
        // contract as first-install. A process-wide physical HookRecord can
        // host listeners from multiple IsolateGroups, but each real-Dart
        // listener still owns its own VM transition/rooting capability.
        //
        // In particular, accepting a new owner merely because the physical
        // entry is already patched must never downgrade that listener to the
        // legacy Dart_EnterScope-only path: tagged arguments/results can move
        // at the safepoint transition and require a verified DartCallLayout
        // plus the generated-root/generated-transition callbacks.
        if (options.vm_adapter != nullptr &&
            (call_layout == nullptr ||
             !VmAdapterSupportsGeneratedCallbackBridge(options.vm_adapter))) {
            SetLastError(
                "VM-adapter listeners on Dart code require a verified DartCallLayout and a GC-safe generated/native bridge");
            return DARTPLANT_UNSUPPORTED_ABI;
        }
    }
    if (options.vm_adapter != nullptr && !VmAdapterAdmissionOpen(options.vm_adapter)) {
        SetLastError("VM adapter is quiescing and rejects new callback listeners");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (requested_method->function != nullptr &&
        requested_method->function->source != DartFunctionSource::kSynthetic) {
        const DartPlantStatus proof_status =
            ProveLiveFunctionBinding(*requested_method, options.vm_adapter, call_layout,
                                     HookTarget(hook), AllowsSharedCode(options), &binding);
        if (proof_status != DARTPLANT_OK) return proof_status;
        const DartPlantStatus layout_status =
            BindCallLayoutProfile(*requested_method, options.vm_adapter, binding, &call_layout);
        if (layout_status != DARTPLANT_OK) return layout_status;
        if (requested_method->function->code_target != nullptr &&
            requested_method->function->code_target->IsShared()) {
            // A shared physical entry cannot identify one logical Function at
            // dispatch time. Preserve raw callbacks but suppress typed ABI
            // interpretation for this listener exactly as first-install does.
            call_layout.reset();
        }
    }

    DartPlantListenerRecord::ExceptionBridgeBinding exception_bridge_binding{};
    if (requested_method->function != nullptr &&
        requested_method->function->source != DartFunctionSource::kSynthetic) {
        if (binding.exception_profile != nullptr) {
            exception_bridge_binding = {
                .verified = true,
                .target = binding.exception_bridge.resolved_target,
                .artifact_generation = binding.exception_bridge.artifact_generation,
                .isolate_generation = binding.exception_bridge.isolate_generation,
                .profile_version = binding.exception_bridge.profile_version,
                .abi_domain_key = vm_abi::BuildCapabilityAbiKey(
                    *binding.exception_profile, vm_abi::kCapabilityExceptionBridgeLayout),
            };
        } else {
            exception_bridge_binding.verified =
                requested_method->function->thread_jump_to_frame_entry_point_offset != 0;
            exception_bridge_binding.thread_offset =
                requested_method->function->thread_jump_to_frame_entry_point_offset;
        }
    }

    std::lock_guard lock(hook->mutex);
    if (hook->state != HookRecordState::kInstalled ||
        !hook->active.load(std::memory_order_acquire)) {
        SetLastError("hook is not active");
        return DARTPLANT_UNHOOK_FAILED;
    }
    auto record = MakeListenerLocked(
        hook, requested_method, options, priority, runtime_generation, expected_runtime_generation,
        validated_null_value, validated_bool_true_value, validated_bool_false_value,
        std::move(call_layout), std::move(exception_bridge_binding), std::move(admission));
    // Dispatch selects one execution binding after filtering by isolate group.
    // A plan must never claim coverage for a listener that this would drop.
    for (const auto& other : hook->listeners) {
        if (!other->active || (!record->admission && !other->admission)) continue;
        const auto group = [](const DartPlantListenerRecord& listener) {
            const auto& method = listener.requested_method;
            return method && method->function ? method->function->isolate_group_identity : 0;
        };
        if (group(*record) && group(*other) && group(*record) != group(*other)) continue;
        if (!SameExecutionBinding(*record, *other)) {
            SetLastError("hook plan conflicts with an existing listener execution binding");
            return DARTPLANT_UNSUPPORTED_ABI;
        }
    }
    if (!PrepareReturnCounters(*hook, *record)) return DARTPLANT_HOOK_FAILED;
    InsertListenerLocked(hook, record);
    auto* listener = new DartPlantListener;
    listener->hook = hook;
    listener->record = std::move(record);
    ++hook->listener_handles;
    *out_listener = listener;
    return DARTPLANT_OK;
}

DartPlantStatus AddCallbackListenerForMethod(
    const DartPlantMethod* method, const DartPlantHookOptions& options, int32_t priority,
    DartPlantListener** out_listener,
    const std::shared_ptr<std::atomic_uint64_t>& runtime_generation,
    uint64_t expected_runtime_generation, uint64_t validated_null_value,
    uint64_t validated_bool_true_value, uint64_t validated_bool_false_value,
    std::shared_ptr<const abi::DartCallLayout> call_layout,
    std::shared_ptr<std::atomic_bool> admission) {
    if (method == nullptr) {
        SetLastError("listener method is null");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    const uintptr_t target = MethodTarget(method);
    std::lock_guard lock(State().mutex);
    DartPlantHook* hook = FindHookLocked(target);
    if (hook == nullptr || !hook->has_method) {
        SetLastError("method does not have an active callback hook");
        return DARTPLANT_NOT_INITIALIZED;
    }
    return AddCallbackListener(hook, method, options, priority, out_listener, runtime_generation,
                               expected_runtime_generation, validated_null_value,
                               validated_bool_true_value, validated_bool_false_value,
                               std::move(call_layout), std::move(admission));
}

}  // namespace dartplant
