// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "interceptor/hook_plan.h"

#include <algorithm>

#include "runtime/default_runtime.h"
#include "runtime/runtime_internal.h"

namespace {

DartPlantHookCoverageReceipt EmptyCoverage(uint32_t mask) {
    DartPlantHookCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    receipt.requested_entry_mask = mask;
    receipt.direct_callsite_coverage = DARTPLANT_COVERAGE_UNSUPPORTED;
    receipt.inline_coverage = DARTPLANT_COVERAGE_UNSUPPORTED;
    for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
        receipt.entry_status[kind] = DARTPLANT_METHOD_NOT_FOUND;
        receipt.target_indices[kind] = UINT32_MAX;
    }
    return receipt;
}

void CompleteCoverage(DartPlantHookCoverageReceipt* receipt) {
    bool complete = receipt->installed_entry_mask != 0;
    for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
        if ((receipt->requested_entry_mask & (1u << kind)) == 0) continue;
        complete &= receipt->entries[kind] == DARTPLANT_COVERAGE_HOOKED ||
                    receipt->entries[kind] == DARTPLANT_COVERAGE_ABSENT;
    }
    receipt->requested_coverage_complete = complete;
    receipt->all_entries_covered =
        complete && receipt->requested_entry_mask == DARTPLANT_ENTRY_MASK_ALL;
}

bool ProvenAbsent(const DartPlantRuntime* runtime, const DartPlantMethod& method, uint32_t kind) {
    // An artifact sidecar may list only selected entries. A lookup miss there
    // is UNKNOWN, never proof of absence. Only the complete live family can
    // prove that an entry kind does not exist.
    const auto& index = dartplant::RuntimeIsolateGroup(runtime).live_snapshot_index;
    if (!index.has_value()) return false;
    const DartPlantLiveVmFunctionInfo* family = nullptr;
    const auto& owner = method.function->owner;
    for (const auto& info : index->live_function_infos) {
        if (method.record.library_uri != info.library_uri ||
            method.record.class_name != info.class_name ||
            method.record.function_name != info.function_name ||
            owner.runtime_generation != info.runtime_generation ||
            owner.engine_incarnation_epoch != info.engine_incarnation_epoch ||
            owner.isolate_group_incarnation_epoch != info.isolate_group_incarnation_epoch ||
            owner.image_id != info.runtime_image_id ||
            owner.image_incarnation_epoch != info.runtime_image_incarnation_epoch)
            continue;
        if (family != nullptr) return false;
        family = &info;
    }
    return family != nullptr && family->entry_kind_mask != 0 &&
           (family->entry_kind_mask & (1u << kind)) == 0;
}

bool ValidMethod(DartPlantRuntime* runtime, const DartPlantMethod* method) {
    return method != nullptr && method->function != nullptr &&
           method->function->code_target != nullptr && runtime->profile_matched &&
           dartplant::RuntimeReadyForMethodOperation(runtime, method) &&
           dartplant::IsCurrentRuntimeMethod(runtime, method);
}

bool MissingArtifactEntry(DartPlantRuntime* runtime, const DartPlantMethod* method,
                          const DartPlantMethodQuery& query) {
    // IMAGES_READY maps a lookup miss to NOT_READY because a live lookup
    // could still succeed later. Do not hide a missing owner or invalid index.
    if (runtime->state != DARTPLANT_RUNTIME_IMAGES_READY ||
        !dartplant::IsArtifactRuntimeMethod(method) || !ValidMethod(runtime, method))
        return false;
    const auto& group = dartplant::RuntimeIsolateGroup(runtime);
    if (!group.snapshot || !group.app_module || !group.artifact_snapshot_index) return false;
    bool ambiguous = false;
    return group.artifact_snapshot_index->FindSnapshotFunction(
               query.library_uri, query.class_name, query.function_name, query.signature,
               query.entry_kind, &ambiguous) == nullptr &&
           !ambiguous;
}

}  // namespace

extern "C" DartPlantStatus dartplant_runtime_build_hook_plan(DartPlantRuntime* runtime,
                                                             const DartPlantMethod* method,
                                                             uint32_t requested_entry_mask,
                                                             DartPlantHookPlan** out_plan) {
    if (out_plan != nullptr) *out_plan = nullptr;
    if (runtime == nullptr || method == nullptr || out_plan == nullptr ||
        requested_entry_mask == 0 || (requested_entry_mask & ~DARTPLANT_ENTRY_MASK_ALL) != 0) {
        dartplant::SetLastError("hook plan arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
    std::lock_guard lock(runtime->mutex);
    if (!ValidMethod(runtime, method)) {
        dartplant::SetLastError("hook plan method belongs to a stale or different runtime owner");
        return DARTPLANT_RUNTIME_NOT_READY;
    }
    auto plan = std::make_unique<DartPlantHookPlan>();
    plan->method = std::make_shared<DartPlantMethod>(*method);
    plan->coverage = EmptyCoverage(requested_entry_mask);
    for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
        if ((requested_entry_mask & (1u << kind)) == 0) continue;
        const DartPlantMethodQuery query = {
            .struct_size = sizeof(DartPlantMethodQuery),
            .library_uri = method->record.library_uri.c_str(),
            .class_name = method->record.class_name.c_str(),
            .function_name = method->record.function_name.c_str(),
            .signature = method->record.signature.c_str(),
            .entry_kind = static_cast<DartPlantEntryKind>(kind),
        };
        DartPlantMethod* resolved = nullptr;
        const auto status = dartplant_runtime_find_method(runtime, &query, &resolved);
        std::shared_ptr<DartPlantMethod> entry(resolved);
        plan->coverage.entry_status[kind] = status;
        auto& coverage = plan->coverage.entries[kind];
        if (status == DARTPLANT_RUNTIME_NOT_READY && MissingArtifactEntry(runtime, method, query))
            continue;
        if (status == DARTPLANT_METHOD_NOT_FOUND) {
            coverage = ProvenAbsent(runtime, *method, kind) ? DARTPLANT_COVERAGE_ABSENT
                                                            : DARTPLANT_COVERAGE_UNKNOWN;
            continue;
        }
        if (status == DARTPLANT_AMBIGUOUS_METHOD || status == DARTPLANT_SHARED_CODE_ENTRY) {
            coverage = DARTPLANT_COVERAGE_AMBIGUOUS;
            continue;
        }
        if (status == DARTPLANT_UNSUPPORTED_ABI) {
            coverage = DARTPLANT_COVERAGE_UNSUPPORTED;
            continue;
        }
        if (status != DARTPLANT_OK) return status;
        if (!ValidMethod(runtime, entry.get()) ||
            !(entry->function->owner == method->function->owner) ||
            (query.entry_kind == method->record.entry_kind &&
             dartplant::MethodTarget(entry.get()) != dartplant::MethodTarget(method)) ||
            !dartplant::SameLogicalFunctionIdentity(entry->function->identity,
                                                    method->function->identity) ||
            entry->function->code_target->Payload() != method->function->code_target->Payload()) {
            dartplant::SetLastError(
                "hook plan entry family disagrees with the Function owner/payload");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        plan->entries[kind] = std::move(entry);
        coverage = DARTPLANT_COVERAGE_PROVEN;
    }
    // Resolution may discover another logical alias on an earlier target.
    // Classify only after the complete family has been collected.
    for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
        const auto& entry = plan->entries[kind];
        if (entry == nullptr) continue;
        if (entry->function->code_target->IsShared()) {
            plan->coverage.entries[kind] = DARTPLANT_COVERAGE_AMBIGUOUS;
            plan->coverage.entry_status[kind] = DARTPLANT_SHARED_CODE_ENTRY;
            continue;
        }
        if (dartplant::IsArtifactRuntimeMethod(entry.get()) &&
            !entry->function->code_target->HasProvenUniqueIdentity()) {
            plan->coverage.entries[kind] = DARTPLANT_COVERAGE_UNKNOWN;
            plan->coverage.entry_status[kind] = DARTPLANT_METHOD_NOT_FOUND;
            continue;
        }
        if (kind >= DARTPLANT_ENTRY_MONOMORPHIC) {
            bool normal_alias = false;
            for (uint32_t normal = 0; normal < DARTPLANT_ENTRY_MONOMORPHIC; ++normal) {
                normal_alias |= (plan->coverage.proven_entry_mask & (1u << normal)) != 0 &&
                                dartplant::MethodTarget(plan->entries[normal].get()) ==
                                    dartplant::MethodTarget(entry.get());
            }
            if (!normal_alias) {
                // Dart's distinct monomorphic entry starts before the receiver
                // guard (Assembler::MonomorphicCheckedEntryAOT). A cache miss
                // leaves this Code without executing its body/RET. Treating it
                // as a Function entry would report a wrong-target callback and
                // leak a return frame. Post-guard coverage needs a separate proof.
                plan->coverage.entries[kind] = DARTPLANT_COVERAGE_UNSUPPORTED;
                plan->coverage.entry_status[kind] = DARTPLANT_UNSUPPORTED_ABI;
                continue;
            }
        }
        plan->coverage.proven_entry_mask |= 1u << kind;
        uint32_t target_index = plan->coverage.physical_target_count;
        for (uint32_t earlier = 0; earlier < kind; ++earlier) {
            if ((plan->coverage.proven_entry_mask & (1u << earlier)) != 0 &&
                dartplant::MethodTarget(plan->entries[earlier].get()) ==
                    dartplant::MethodTarget(entry.get())) {
                target_index = plan->coverage.target_indices[earlier];
                break;
            }
        }
        if (target_index == plan->coverage.physical_target_count)
            ++plan->coverage.physical_target_count;
        plan->coverage.target_indices[kind] = target_index;
    }
    *out_plan = plan.release();
    dartplant::ClearLastError();
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_plan_get_coverage(
    const DartPlantHookPlan* plan, DartPlantHookCoverageReceipt* out_receipt) {
    if (plan == nullptr || out_receipt == nullptr ||
        out_receipt->struct_size < sizeof(*out_receipt))
        return DARTPLANT_INVALID_ARGUMENT;
    *out_receipt = plan->coverage;
    return DARTPLANT_OK;
}

extern "C" void dartplant_release_hook_plan(DartPlantHookPlan* plan) { delete plan; }

extern "C" DartPlantStatus dartplant_runtime_install_hook_plan(DartPlantRuntime* runtime,
                                                               const DartPlantHookPlan* plan,
                                                               const DartPlantHookOptions* options,
                                                               DartPlantHookCoveragePolicy policy,
                                                               DartPlantHookHandle** out_handle) {
    if (out_handle != nullptr) *out_handle = nullptr;
    if (runtime == nullptr || plan == nullptr || options == nullptr || out_handle == nullptr ||
        options->struct_size < sizeof(*options) || options->flags != 0 ||
        (options->on_enter == nullptr && options->on_leave == nullptr) ||
        (policy != DARTPLANT_HOOK_REQUIRE_ALL_PROVEN &&
         policy != DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE)) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
    std::lock_guard lock(runtime->mutex);
    if (!ValidMethod(runtime, plan->method.get())) {
        dartplant::SetLastError("hook plan owner is no longer current");
        return DARTPLANT_RUNTIME_NOT_READY;
    }
    if (plan->coverage.proven_entry_mask == 0) {
        dartplant::SetLastError("hook plan has no proven targets");
        return DARTPLANT_METHOD_NOT_FOUND;
    }
    std::array<std::shared_ptr<const dartplant::abi::DartCallLayout>, DARTPLANT_ENTRY_KIND_COUNT>
        layouts;
    for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
        if ((plan->coverage.requested_entry_mask & (1u << kind)) == 0) continue;
        const auto coverage = plan->coverage.entries[kind];
        if (coverage != DARTPLANT_COVERAGE_PROVEN) {
            if (policy == DARTPLANT_HOOK_REQUIRE_ALL_PROVEN &&
                coverage != DARTPLANT_COVERAGE_ABSENT) {
                dartplant::SetLastError("hook plan contains an unproven requested entry");
                return plan->coverage.entry_status[kind];
            }
            continue;
        }
        const auto& method = plan->entries[kind];
        if (!ValidMethod(runtime, method.get())) return DARTPLANT_RUNTIME_NOT_READY;
        if (method->function->code_target->IsShared()) return DARTPLANT_SHARED_CODE_ENTRY;
        const auto status =
            dartplant::BindRegisteredCompilerEvidenceIfPresent(runtime, method.get());
        if (status != DARTPLANT_OK) return status;
        layouts[kind] = dartplant::FindRuntimeCallLayoutLocked(runtime, method.get());
    }
    auto handle = std::make_unique<DartPlantHookHandle>();
    handle->coverage = plan->coverage;
    handle->admission = std::make_shared<std::atomic_bool>(false);
    handle->listeners.reserve(plan->coverage.physical_target_count);
    handle->entry_masks.reserve(plan->coverage.physical_target_count);
    const auto* binding = dartplant::State().host.binding.load(std::memory_order_acquire);
    DartPlantStatus status = DARTPLANT_OK;
    for (uint32_t target = 0; target < plan->coverage.physical_target_count; ++target) {
        uint32_t first = 0;
        while (plan->coverage.target_indices[first] != target) ++first;
        uint32_t mask = 0;
        auto layout = layouts[first];
        for (uint32_t kind = first; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
            if (plan->coverage.target_indices[kind] != target) continue;
            mask |= 1u << kind;
            // One physical callback cannot select different typed transports
            // for aliased entries. Keep raw invocation when any proof is missing.
            if (layout != nullptr && (layouts[kind] == nullptr ||
                                      !dartplant::abi::SameCallLayout(*layout, *layouts[kind])))
                layout.reset();
        }
        const auto& method = plan->entries[first];
        DartPlantListener* listener = nullptr;
        status = dartplant::AttachRuntimeListenerLocked(runtime, method.get(), *options, 0,
                                                        &listener, layout, handle->admission);
        if (listener != nullptr) {
            handle->listeners.push_back(listener);
            handle->entry_masks.push_back(mask);
        }
        if (status != DARTPLANT_OK) break;
        if (listener->hook->host_binding != binding ||
            dartplant::State().host.binding.load(std::memory_order_acquire) != binding) {
            dartplant::SetLastError("hook plan host binding changed during installation");
            status = DARTPLANT_PROFILE_MISMATCH;
            break;
        }
    }
    if (status == DARTPLANT_OK) {
        for (const auto* listener : handle->listeners) {
            if (!listener->record->active.load(std::memory_order_acquire) ||
                !ValidMethod(runtime, listener->record->requested_method.get()) ||
                listener->record->requested_method->function->code_target->IsShared()) {
                dartplant::SetLastError("hook plan target changed before publication");
                status = DARTPLANT_RUNTIME_NOT_READY;
                break;
            }
        }
    }
    if (status != DARTPLANT_OK) {
        const std::string error = dartplant::LastError();
        if (!handle->listeners.empty()) {
            const auto rollback = dartplant_unhook_handle(handle.get());
            if (rollback != DARTPLANT_OK || !dartplant_hook_handle_is_idle(handle.get())) {
                *out_handle = handle.release();
                dartplant::SetLastError(error +
                                        "; inactive hook plan handle retained for recovery");
                return status;
            }
            dartplant_release_hook_handle(handle.release());
        }
        dartplant::SetLastError(error);
        return status;
    }
    handle->admission->store(true, std::memory_order_release);
    *out_handle = handle.release();
    dartplant::ClearLastError();
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_handle_get_coverage(
    const DartPlantHookHandle* handle, DartPlantHookCoverageReceipt* out_receipt) {
    if (handle == nullptr || handle->listeners.empty() || out_receipt == nullptr ||
        out_receipt->struct_size < sizeof(*out_receipt))
        return DARTPLANT_INVALID_ARGUMENT;
    auto receipt = handle->coverage;
    // Preserve the ordinary one-entry facade without a second handle model.
    if (receipt.struct_size == 0) {
        const auto& method = handle->listeners.front()->record->requested_method;
        if (method == nullptr) return DARTPLANT_INVALID_ARGUMENT;
        const auto kind = static_cast<uint32_t>(method->record.entry_kind);
        receipt = EmptyCoverage(1u << kind);
        receipt.proven_entry_mask = 1u << kind;
        receipt.entries[kind] = DARTPLANT_COVERAGE_PROVEN;
        receipt.entry_status[kind] = DARTPLANT_OK;
        receipt.target_indices[kind] = 0;
        receipt.physical_target_count = 1;
    }
    for (size_t target = 0; target < handle->listeners.size(); ++target) {
        const auto* listener = handle->listeners[target];
        const uint32_t mask =
            handle->entry_masks.empty() ? receipt.proven_entry_mask : handle->entry_masks[target];
        const bool shared = listener->record->requested_method->function->code_target->IsShared();
        for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
            if ((mask & (1u << kind)) == 0) continue;
            if (shared) {
                receipt.entries[kind] = DARTPLANT_COVERAGE_AMBIGUOUS;
                receipt.proven_entry_mask &= ~(1u << kind);
                receipt.entry_status[kind] = DARTPLANT_SHARED_CODE_ENTRY;
            } else if (!handle->removed && dartplant_listener_is_active(listener)) {
                receipt.entries[kind] = DARTPLANT_COVERAGE_HOOKED;
                receipt.installed_entry_mask |= 1u << kind;
            }
        }
    }
    CompleteCoverage(&receipt);
    *out_receipt = receipt;
    return DARTPLANT_OK;
}
