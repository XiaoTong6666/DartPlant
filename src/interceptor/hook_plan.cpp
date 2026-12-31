// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "interceptor/hook_plan.h"

#include <algorithm>
#include <cstring>
#include <vector>

#include "interceptor/jit_plan.h"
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

void CompleteCoverage(DartPlantHookCoverageReceipt* receipt, bool installed) {
    bool complete = !installed || receipt->installed_entry_mask != 0;
    for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
        if ((receipt->requested_entry_mask & (1u << kind)) == 0) continue;
        const auto complete_entry =
            installed ? DARTPLANT_COVERAGE_HOOKED : DARTPLANT_COVERAGE_PROVEN;
        complete &= receipt->entries[kind] == complete_entry ||
                    receipt->entries[kind] == DARTPLANT_COVERAGE_ABSENT;
    }
    receipt->requested_coverage_complete = complete;
    receipt->all_entries_covered =
        complete && receipt->requested_entry_mask == DARTPLANT_ENTRY_MASK_ALL;
}

struct PreparedTarget {
    uint32_t first_kind = 0;
    uint32_t entry_mask = 0;
    bool existing = false;
    std::shared_ptr<const dartplant::abi::DartCallLayout> layout;
};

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

bool SiteCurrent(DartPlantRuntime* runtime, const DartPlantHookPlan& plan) {
    const auto& site = *plan.site;
    const auto* image =
        dartplant::RuntimeIsolateGroup(runtime).image_set.FindById(site.owner.image_id);
    return image && image->IsActive() && image->OwnerIdentity() == site.owner &&
           site.owner == plan.method->function->owner &&
           image->ContainsRuntimeRange(site.start, site.size) &&
           dartplant::FingerprintCodeWithManagedPatches(reinterpret_cast<const void*>(site.start),
                                                        site.size) == site.fingerprint;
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
    CompleteCoverage(&plan->coverage, false);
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

extern "C" DartPlantStatus dartplant_runtime_bind_hook_plan_exception_handlers(
    DartPlantRuntime* runtime, DartPlantHookPlan* plan,
    const DartPlantExceptionHandlerEvidence* proof) {
    if (!runtime || !plan || !proof || proof->struct_size < sizeof(*proof) || !proof->build_id ||
        !*proof->build_id || !proof->snapshot_hash || !*proof->snapshot_hash ||
        !proof->library_uri || !proof->class_name || !proof->function_name || !proof->fingerprint ||
        !proof->entry_va || !proof->offsets || !proof->offset_count ||
        proof->offset_count > proof->code_size / sizeof(uint32_t))
        return DARTPLANT_INVALID_ARGUMENT;
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
    std::lock_guard lock(runtime->mutex);
    auto& entry = plan->entries[DARTPLANT_ENTRY_DEFAULT];
    if (plan->site || plan->coverage.requested_entry_mask != 1 ||
        plan->coverage.proven_entry_mask != 1 || !entry || !entry->handler_offsets.empty() ||
        entry->function->is_suspendable)
        return DARTPLANT_UNSUPPORTED_ABI;
    if (!ValidMethod(runtime, entry.get())) return DARTPLANT_RUNTIME_NOT_READY;
    if (entry->function->code_target->IsShared()) return DARTPLANT_SHARED_CODE_ENTRY;
    const auto& owner = entry->function->owner;
    const auto* image = dartplant::RuntimeIsolateGroup(runtime).image_set.FindById(owner.image_id);
    if (!image || !image->IsActive() || image->OwnerIdentity() != owner)
        return DARTPLANT_RUNTIME_NOT_READY;
    if (image->snapshot.module_build_id != proof->build_id ||
        image->snapshot.snapshot_hash != proof->snapshot_hash)
        return DARTPLANT_BUILD_ID_MISMATCH;
    const auto start = dartplant::MethodTarget(entry.get());
    if (entry->record.library_uri != proof->library_uri ||
        entry->record.class_name != proof->class_name ||
        entry->record.function_name != proof->function_name ||
        image->RuntimeAddressToElfVa(start) != proof->entry_va ||
        dartplant::MethodCodeSize(entry.get()) != proof->code_size ||
        !image->ContainsRuntimeRange(start, proof->code_size))
        return DARTPLANT_PROFILE_MISMATCH;
    if (dartplant::FingerprintCodeWithManagedPatches(reinterpret_cast<const void*>(start),
                                                     proof->code_size) != proof->fingerprint)
        return DARTPLANT_FINGERPRINT_MISMATCH;
    const std::span offsets(proof->offsets, proof->offset_count);
    for (const auto offset : offsets)
        if (offset == 0 || offset >= proof->code_size || (offset & 3u))
            return DARTPLANT_INVALID_ARGUMENT;
    auto bound = std::make_shared<DartPlantMethod>(*entry);
    bound->handler_offsets.assign(offsets.begin(), offsets.end());
    bound->record.fingerprint = proof->fingerprint;
    entry = std::move(bound);
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_runtime_install_hook_plan(DartPlantRuntime* runtime,
                                                               const DartPlantHookPlan* plan,
                                                               const DartPlantHookOptions* options,
                                                               DartPlantHookCoveragePolicy policy,
                                                               DartPlantHookHandle** out_handle) {
    if (out_handle != nullptr) *out_handle = nullptr;
    if (runtime == nullptr || plan == nullptr || options == nullptr || out_handle == nullptr ||
        options->struct_size < sizeof(*options) ||
        (options->flags != 0 && !dartplant::IsSuspendableEntry(options->flags)) ||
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
    // Resolve policy failures before any per-entry ABI proof. A strict plan
    // with an unsupported/ambiguous family must return that coverage status,
    // rather than failing early on a different proven entry's bridge check.
    if (policy == DARTPLANT_HOOK_REQUIRE_ALL_PROVEN) {
        for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
            if ((plan->coverage.requested_entry_mask & (1u << kind)) == 0) continue;
            const auto coverage = plan->coverage.entries[kind];
            if (coverage != DARTPLANT_COVERAGE_PROVEN && coverage != DARTPLANT_COVERAGE_ABSENT) {
                dartplant::SetLastError("hook plan contains an unproven requested entry");
                return plan->coverage.entry_status[kind];
            }
        }
    }
    if ((plan->continuation && !dartplant::IsSuspendableEntry(options->flags)) ||
        (plan->transform_int64 && options->flags != DARTPLANT_HOOK_SUSPENDABLE_ENTRY))
        return DARTPLANT_UNSUPPORTED_ABI;
    if (plan->site && !SiteCurrent(runtime, *plan)) return DARTPLANT_PROFILE_MISMATCH;
    std::array<std::shared_ptr<const dartplant::abi::DartCallLayout>, DARTPLANT_ENTRY_KIND_COUNT>
        layouts;
    for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
        if ((plan->coverage.requested_entry_mask & (1u << kind)) == 0) continue;
        const auto coverage = plan->coverage.entries[kind];
        if (coverage != DARTPLANT_COVERAGE_PROVEN) {
            continue;
        }
        const auto& method = plan->entries[kind];
        if (!ValidMethod(runtime, method.get())) return DARTPLANT_RUNTIME_NOT_READY;
        if (method->function->code_target->IsShared()) return DARTPLANT_SHARED_CODE_ENTRY;
        const auto status =
            dartplant::BindRegisteredCompilerEvidenceIfPresent(runtime, method.get());
        if (status != DARTPLANT_OK) return status;
        layouts[kind] = dartplant::FindRuntimeCallLayoutLocked(runtime, method.get());
        const auto preparation_status = dartplant::ValidateCallbackHookPreparation(
            method.get(), runtime->profile.profile, *options, layouts[kind]);
        if (preparation_status != DARTPLANT_OK) return preparation_status;
    }

    // Prepare the complete physical target set before mutating any executable
    // entry. Every target must use the same current host binding, and every
    // requested entry must still belong to the plan's owner/payload. The
    // admission gate remains closed during the commit below.
    const auto* primary = dartplant::State().host.binding.load(std::memory_order_acquire);
    const auto* binding = dartplant::SelectCallbackHost(primary, options->flags);
    if (binding == nullptr || binding->hook == nullptr || binding->unhook == nullptr) {
        dartplant::SetLastError("hook plan host API is not initialized");
        return DARTPLANT_HOST_API_UNAVAILABLE;
    }
    if (dartplant::IsSuspendableEntry(options->flags) &&
        (!binding->retains_backup || plan->coverage.physical_target_count != 1)) {
        dartplant::SetLastError(
            "suspendable entry requires one physical target and a retained backup");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    bool real_dart = false;
    for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
        if ((plan->coverage.proven_entry_mask & (1u << kind)) == 0) continue;
        const auto& entry = plan->entries[kind];
        real_dart |= entry->function->source != dartplant::DartFunctionSource::kSynthetic;
    }
    if (real_dart && !dartplant::HostBindingSupportsPublishedHooks(binding)) {
        dartplant::SetLastError(
            "real Dart hook plans require strict publication or an audited local publication gate host");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    std::vector<PreparedTarget> prepared;
    prepared.reserve(plan->coverage.physical_target_count);
    for (uint32_t target_index = 0; target_index < plan->coverage.physical_target_count;
         ++target_index) {
        uint32_t first = DARTPLANT_ENTRY_KIND_COUNT;
        uint32_t mask = 0;
        auto layout = std::shared_ptr<const dartplant::abi::DartCallLayout>{};
        for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
            if ((plan->coverage.proven_entry_mask & (1u << kind)) == 0 ||
                plan->coverage.target_indices[kind] != target_index)
                continue;
            if (first == DARTPLANT_ENTRY_KIND_COUNT) {
                first = kind;
                layout = layouts[kind];
            } else if (layout != nullptr &&
                       (layouts[kind] == nullptr ||
                        !dartplant::abi::SameCallLayout(*layout, *layouts[kind]))) {
                layout.reset();
            }
            mask |= 1u << kind;
        }
        if (first == DARTPLANT_ENTRY_KIND_COUNT || mask == 0 || plan->entries[first] == nullptr) {
            dartplant::SetLastError("hook plan physical target receipt is inconsistent");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        const uintptr_t target = dartplant::MethodTarget(plan->entries[first].get());
        bool existing = false;
        const auto target_status = dartplant::CheckPlanTarget(target, binding, &existing);
        if (target_status != DARTPLANT_OK) return target_status;
        const auto& method = plan->entries[first];
        if (!method->handler_offsets.empty()) {
            if (existing) return DARTPLANT_ALREADY_HOOKED;
            if (dartplant::FingerprintCodeWithManagedPatches(
                    reinterpret_cast<const void*>(target),
                    dartplant::MethodCodeSize(method.get())) != method->record.fingerprint)
                return DARTPLANT_FINGERPRINT_MISMATCH;
        }
        if (!layout && options->vm_adapter &&
            plan->entries[first]->function->source != dartplant::DartFunctionSource::kSynthetic) {
            dartplant::SetLastError("aliased VM callback entries require a common verified layout");
            return DARTPLANT_UNSUPPORTED_ABI;
        }
        prepared.push_back({first, mask, existing, std::move(layout)});
    }
    if (dartplant::State().host.binding.load(std::memory_order_acquire) != primary) {
        dartplant::SetLastError("hook plan host binding changed during preparation");
        return DARTPLANT_PROFILE_MISMATCH;
    }

    // Stage listeners on existing hooks first, with admission closed. Incompatible
    // execution bindings must fail before we patch any new entry.
    std::stable_partition(prepared.begin(), prepared.end(),
                          [](const PreparedTarget& target) { return target.existing; });
    auto handle = std::make_unique<DartPlantHookHandle>();
    handle->coverage = plan->coverage;
    handle->site = plan->site;
    handle->transform_int64 = plan->transform_int64;
    handle->continuation = plan->continuation;
    handle->continuation_data = plan->continuation_data;
    handle->admission = std::make_shared<std::atomic_bool>(false);
    handle->listeners.reserve(plan->coverage.physical_target_count);
    handle->entry_masks.reserve(plan->coverage.physical_target_count);
    DartPlantStatus status = DARTPLANT_OK;
    for (const auto& prepared_target : prepared) {
        const auto& method = plan->entries[prepared_target.first_kind];
        DartPlantListener* listener = nullptr;
        const auto& group = dartplant::RuntimeIsolateGroup(runtime);
        if (prepared_target.existing) {
            status = dartplant::AddCallbackListenerForMethod(
                method.get(), *options, 0, &listener, runtime->generation,
                method->expected_runtime_generation, group.live_vm_null_value,
                group.live_vm_bool_true_value, group.live_vm_bool_false_value,
                prepared_target.layout, handle->admission);
        } else {
            status = dartplant::InstallCallbackHook(
                method.get(), runtime->profile.profile, *options, 0, nullptr, &listener,
                group.live_vm_null_value, runtime->generation, method->expected_runtime_generation,
                group.live_vm_bool_true_value, group.live_vm_bool_false_value,
                prepared_target.layout, handle->admission, binding);
        }
        if (listener != nullptr) {
            if (plan->site) listener->record->required_return_pc = plan->site->return_pc;
            handle->listeners.push_back(listener);
            handle->entry_masks.push_back(prepared_target.entry_mask);
        }
        if (status != DARTPLANT_OK) break;
        if (listener->hook->host_binding != binding ||
            dartplant::State().host.binding.load(std::memory_order_acquire) != primary) {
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
    if (status == DARTPLANT_OK && plan->site && !SiteCurrent(runtime, *plan))
        status = DARTPLANT_PROFILE_MISMATCH;
    if (status == DARTPLANT_OK &&
        dartplant::State().host.binding.load(std::memory_order_acquire) != primary) {
        dartplant::SetLastError("hook plan host binding changed before arm");
        status = DARTPLANT_PROFILE_MISMATCH;
    }
    if (status == DARTPLANT_OK) {
        for (size_t i = 0; i < prepared.size(); ++i) {
            if (!prepared[i].existing && !dartplant::ArmCallbackHook(handle->listeners[i]->hook)) {
                dartplant::SetLastError("hook plan physical target was not ready to arm");
                status = DARTPLANT_HOOK_FAILED;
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
    if (handle->site && receipt.direct_callsite_coverage == DARTPLANT_COVERAGE_PROVEN &&
        receipt.installed_entry_mask != 0)
        receipt.direct_callsite_coverage = DARTPLANT_COVERAGE_HOOKED;
    CompleteCoverage(&receipt, true);
    *out_receipt = receipt;
    return DARTPLANT_OK;
}

namespace {
// The site binds the plan's original proven targets. A surviving entry must
// not hide a newly ambiguous sibling or a partially detached subscription.
DartPlantEntryCoverage SiteCoverage(const DartPlantHookHandle& handle,
                                    const DartPlantHookCoverageReceipt& entries) {
    const auto bound = handle.coverage.proven_entry_mask;
    if (!bound || (entries.proven_entry_mask & bound) != bound) return DARTPLANT_COVERAGE_AMBIGUOUS;
    return (entries.installed_entry_mask & bound) == bound ? DARTPLANT_COVERAGE_HOOKED
                                                           : DARTPLANT_COVERAGE_PROVEN;
}
}  // namespace

extern "C" DartPlantStatus dartplant_hook_handle_get_semantic_coverage(
    const DartPlantHookHandle* handle, DartPlantSemanticCoverageReceipt* out) {
    if (!out || out->struct_size < sizeof(*out)) return DARTPLANT_INVALID_ARGUMENT;
    DartPlantHookCoverageReceipt entries{};
    entries.struct_size = sizeof(entries);
    const auto status = dartplant_hook_handle_get_coverage(handle, &entries);
    if (status != DARTPLANT_OK) return status;

    DartPlantSemanticCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    receipt.installed_entry_mask = entries.installed_entry_mask;
    receipt.eliminated_boundary_coverage = DARTPLANT_COVERAGE_UNSUPPORTED;
    for (unsigned kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
        receipt.entry_evidence[kind] = entries.entries[kind] == DARTPLANT_COVERAGE_HOOKED
                                           ? DARTPLANT_COVERAGE_PROVEN
                                           : entries.entries[kind];
    }
    // Existing targets are staged first, so listener order can differ from
    // the physical target indices assigned at plan construction.
    for (size_t i = 0; i < handle->listeners.size(); ++i) {
        const auto& listener = *handle->listeners[i]->record;
        const auto kind = listener.requested_method->record.entry_kind;
        const auto index = entries.target_indices[kind];
        if (index >= DARTPLANT_ENTRY_KIND_COUNT) return DARTPLANT_PROFILE_MISMATCH;
        if ((entries.installed_entry_mask & (1u << kind)) && listener.call_layout)
            receipt.typed_layout_target_mask |= 1u << index;
        receipt.target_hits[index] = listener.entry_hits.load(std::memory_order_relaxed);
        receipt.leave_count += listener.leave_count.load(std::memory_order_relaxed);
        receipt.exception_count += listener.exception_count.load(std::memory_order_relaxed);
    }
    for (unsigned i = 0; i <= DARTPLANT_CONTINUATION_CANCEL; ++i)
        receipt.continuation_events[i] =
            handle->continuation_events[i].load(std::memory_order_relaxed);
    receipt.transformed_values = handle->transformed_values.load(std::memory_order_relaxed);
    if (handle->site) {
        receipt.has_site = 1;
        receipt.site_kind = handle->site->kind;
        const auto site = SiteCoverage(*handle, entries);
        receipt.site_installed = site == DARTPLANT_COVERAGE_HOOKED;
        receipt.site_evidence = receipt.site_installed ? DARTPLANT_COVERAGE_PROVEN : site;
        for (auto hits : receipt.target_hits) receipt.site_hits += hits;
        if (receipt.site_kind == DARTPLANT_SITE_INLINE_LEAF)
            receipt.inline_attribution = entries.inline_coverage;
    }
    *out = receipt;
    return DARTPLANT_OK;
}

namespace {

const dartplant::DartPlantListenerRecord* TargetRecord(const DartPlantHookHandle* handle,
                                                       size_t target) {
    if (!handle || handle->listeners.empty()) return nullptr;
    // Same single-target projection as dartplant_hook_handle_get_coverage.
    if (!handle->coverage.struct_size)
        return target == 0 ? handle->listeners.front()->record.get() : nullptr;
    if (target >= handle->coverage.physical_target_count) return nullptr;
    for (const auto* listener : handle->listeners) {
        auto kind = listener->record->requested_method->record.entry_kind;
        if (handle->coverage.target_indices[kind] == target) return listener->record.get();
    }
    return nullptr;
}
}  // namespace

extern "C" DartPlantStatus dartplant_hook_handle_get_target_receipt(
    const DartPlantHookHandle* handle, size_t target, DartPlantTargetReceipt* out) {
    const auto* record = TargetRecord(handle, target);
    if (!record || !out || out->struct_size < sizeof(*out)) return DARTPLANT_INVALID_ARGUMENT;
    *out = {};
    out->struct_size = sizeof(*out);
    out->entries = record->entry_hits.load();
    out->leaves = record->leave_count.load();
    out->unwinds = record->exception_count.load();
    out->exits_accounted = out->entries && out->entries == out->leaves + out->unwinds;
    out->unclassified_callers = record->unclassified_callers.load();
    for (const auto& site : record->callers) out->observed_callers += site.pc.load() != 0;
    out->return_sites = record->return_count;
    for (size_t i = 0; i < record->return_count; ++i) {
        const auto hits = record->returns[i].hits.load();
        out->physical_returns += hits;
        out->observed_returns += hits != 0;
    }
    out->all_known_returns_observed =
        out->return_sites && out->return_sites == out->observed_returns;
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_handle_get_return_site(const DartPlantHookHandle* handle,
                                                                 size_t target, size_t index,
                                                                 DartPlantSiteHits* out) {
    const auto* record = TargetRecord(handle, target);
    if (!record || !out || index >= record->return_count) return DARTPLANT_INVALID_ARGUMENT;
    const auto& site = record->returns[index];
    *out = {site.pc.load(), site.hits.load()};
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_handle_get_observed_caller(
    const DartPlantHookHandle* handle, size_t target, size_t index, DartPlantSiteHits* out) {
    const auto* record = TargetRecord(handle, target);
    if (!record || !out || index >= std::size(record->callers)) return DARTPLANT_INVALID_ARGUMENT;
    const auto& site = record->callers[index];
    *out = {site.pc.load(), site.hits.load()};
    return out->pc ? DARTPLANT_OK : DARTPLANT_INVALID_ARGUMENT;
}

extern "C" DartPlantStatus dartplant_runtime_resolve_observed_caller(
    DartPlantRuntime* runtime, const DartPlantHookHandle* handle, size_t target, size_t index,
    DartPlantCallerIdentity* out) {
    if (!runtime || !out || out->struct_size < sizeof(*out)) return DARTPLANT_INVALID_ARGUMENT;
    *out = {};
    out->struct_size = sizeof(*out);
    DartPlantSiteHits observed{};
    if (dartplant_hook_handle_get_observed_caller(handle, target, index, &observed) !=
            DARTPLANT_OK ||
        observed.pc < 4 || observed.pc % 4 || !observed.hits)
        return DARTPLANT_INVALID_ARGUMENT;
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
    std::lock_guard lock(runtime->mutex);
    const auto* method = TargetRecord(handle, target)->requested_method.get();
    if (!ValidMethod(runtime, method)) return DARTPLANT_RUNTIME_NOT_READY;
    if (method->function->code_target->IsShared()) return DARTPLANT_SHARED_CODE_ENTRY;
    const auto& owner = method->function->owner;
    const auto& group = dartplant::RuntimeIsolateGroup(runtime);
    const auto* image = group.image_set.FindById(owner.image_id);
    if (!image || !image->IsActive() || image->OwnerIdentity() != owner)
        return DARTPLANT_RUNTIME_NOT_READY;
    if (!image->live_entry_count || !group.live_snapshot_index) return DARTPLANT_METHOD_NOT_FOUND;
    const auto pc = observed.pc - 4;
    if (!image->ContainsRuntimeRange(pc, 4)) return DARTPLANT_ADDRESS_OUTSIDE_EXECUTABLE;
    const dartplant::SnapshotFunction* match = nullptr;
    uint32_t kinds = 0;
    for (const auto& fn : group.live_snapshot_index->functions) {
        if (!fn.live || owner.runtime_generation != fn.runtime_generation ||
            owner.engine_incarnation_epoch != fn.engine_incarnation_epoch ||
            owner.isolate_group_incarnation_epoch != fn.isolate_group_incarnation_epoch ||
            owner.image_id != fn.runtime_image_id ||
            owner.image_incarnation_epoch != fn.runtime_image_incarnation_epoch ||
            fn.code_instructions_length < 4 || pc < fn.code_payload_start ||
            pc - fn.code_payload_start > fn.code_instructions_length - 4)
            continue;
        if (fn.entry_alias_count > 1) return DARTPLANT_SHARED_CODE_ENTRY;
        if (!image->ContainsRuntimeRange(fn.code_payload_start, fn.code_instructions_length))
            return DARTPLANT_ADDRESS_OUTSIDE_EXECUTABLE;
        // Only sibling entry kinds of one logical Function can share a body.
        if (static_cast<unsigned>(fn.entry_kind) >= DARTPLANT_ENTRY_KIND_COUNT ||
            (kinds & (1u << fn.entry_kind)) ||
            (match &&
             (fn.code_payload_start != match->code_payload_start ||
              fn.code_instructions_length != match->code_instructions_length ||
              fn.owner_class_id != match->owner_class_id ||
              fn.owner_function_index != match->owner_function_index ||
              fn.function_object != match->function_object ||
              fn.library_uri != match->library_uri || fn.class_name != match->class_name ||
              fn.function_name != match->function_name || fn.signature != match->signature)))
            return DARTPLANT_AMBIGUOUS_METHOD;
        kinds |= 1u << fn.entry_kind;
        match = &fn;
    }
    if (!match || match->library_uri.empty() || match->function_name.empty() ||
        match->library_uri.size() >= sizeof(out->library_uri) ||
        match->class_name.size() >= sizeof(out->class_name) ||
        match->function_name.size() >= sizeof(out->function_name))
        return DARTPLANT_METHOD_NOT_FOUND;
    out->observed = observed;
    out->runtime_generation = owner.runtime_generation;
    out->engine_incarnation_epoch = owner.engine_incarnation_epoch;
    out->isolate_group_incarnation_epoch = owner.isolate_group_incarnation_epoch;
    out->image_id = owner.image_id;
    out->image_incarnation_epoch = owner.image_incarnation_epoch;
    out->call_offset = static_cast<uint32_t>(pc - match->code_payload_start);
    std::memcpy(out->library_uri, match->library_uri.data(), match->library_uri.size());
    std::memcpy(out->class_name, match->class_name.data(), match->class_name.size());
    std::memcpy(out->function_name, match->function_name.data(), match->function_name.size());
    return DARTPLANT_OK;
}

namespace {
DartPlantStatus RejectRelation(DartPlantCallRelationDiagnostics& result,
                               DartPlantResolveStage stage, DartPlantResolveRejectReason reason,
                               DartPlantStatus status) {
    result.stage = stage;
    result.reject_reason = reason;
    return result.status = status;
}

bool ValidSiteDescriptor(const DartPlantCallSite& site) {
    return site.struct_size >= sizeof(site) && site.build_id && *site.build_id &&
           site.snapshot_hash && *site.snapshot_hash && site.caller && *site.caller &&
           site.fingerprint && site.caller_size >= 4 && site.offset <= site.caller_size - 4 &&
           (site.offset | site.caller_va | site.caller_size) % 4 == 0 &&
           static_cast<unsigned>(site.kind) <= DARTPLANT_SITE_DYNAMIC;
}

// Both construction and read-only preflight check the same caller descriptor
// against the parent. Only the builder keeps the validated binding.
DartPlantStatus CheckCallSite(DartPlantRuntime* runtime, const DartPlantHookPlan& parent,
                              const DartPlantCallSite& site,
                              DartPlantCallRelationDiagnostics& result,
                              std::shared_ptr<const dartplant::BoundCallSite>* binding) {
    const auto& fn = *parent.method->function;
    if (fn.is_suspendable || !parent.coverage.physical_target_count ||
        (parent.coverage.physical_target_count != 1 && site.kind != DARTPLANT_SITE_DYNAMIC &&
         site.kind != DARTPLANT_SITE_DISPATCH))
        return RejectRelation(result, DARTPLANT_RESOLVE_ENTRY_KIND,
                              DARTPLANT_REJECT_ENTRY_KIND_UNSUPPORTED, DARTPLANT_UNSUPPORTED_ABI);
    const auto* image =
        dartplant::RuntimeIsolateGroup(runtime).image_set.FindById(fn.owner.image_id);
    if (!image || !image->IsActive() || image->OwnerIdentity() != fn.owner)
        return RejectRelation(result, DARTPLANT_RESOLVE_FUNCTION_IDENTITY,
                              DARTPLANT_REJECT_STALE_GENERATION, DARTPLANT_RUNTIME_NOT_READY);
    if (image->snapshot.module_build_id != site.build_id ||
        image->snapshot.snapshot_hash != site.snapshot_hash)
        return RejectRelation(result, DARTPLANT_RESOLVE_SNAPSHOT_IDENTITY,
                              DARTPLANT_REJECT_SNAPSHOT_MISMATCH, DARTPLANT_BUILD_ID_MISMATCH);
    const uint32_t entry_evidence = result.evidence_mask;
    result.evidence_mask |= DARTPLANT_RELATION_CALLER_IMAGE;
    const auto start = image->snapshot.ResolveInstructionVa(image->module, site.caller_va);
    if (!start || !image->ContainsRuntimeRange(*start, site.caller_size))
        return RejectRelation(result, DARTPLANT_RESOLVE_ARTIFACT_BINDING,
                              DARTPLANT_REJECT_ARTIFACT_MISMATCH,
                              DARTPLANT_ADDRESS_OUTSIDE_EXECUTABLE);
    result.evidence_mask |= DARTPLANT_RELATION_CALLER_RANGE;
    if (dartplant::FingerprintCodeWithManagedPatches(reinterpret_cast<const void*>(*start),
                                                     site.caller_size) != site.fingerprint)
        return RejectRelation(result, DARTPLANT_RESOLVE_ARTIFACT_BINDING,
                              DARTPLANT_REJECT_ARTIFACT_MISMATCH, DARTPLANT_FINGERPRINT_MISMATCH);
    result.evidence_mask |= DARTPLANT_RELATION_CALLER_FINGERPRINT;
    const auto conflict = [&] {
        return RejectRelation(result, DARTPLANT_RESOLVE_STRUCTURAL_EVIDENCE,
                              DARTPLANT_REJECT_STRUCTURAL_CONFLICT, DARTPLANT_PROFILE_MISMATCH);
    };
    const uintptr_t pc = *start + site.offset;
    uint32_t word;
    std::memcpy(&word, reinterpret_cast<const void*>(pc), sizeof(word));
    if (site.kind == DARTPLANT_SITE_DIRECT || site.kind == DARTPLANT_SITE_INLINE_LEAF) {
        if ((word >> 26) != 0x25) return conflict();
        result.evidence_mask |= DARTPLANT_RELATION_CALL_INSTRUCTION;
        const int64_t delta = static_cast<int32_t>(word << 6) >> 4;
        const uintptr_t target = pc + delta;
        if (!site.target_va || image->RuntimeAddressToElfVa(target) != site.target_va)
            return conflict();
        for (uint32_t i = 0; i < DARTPLANT_ENTRY_KIND_COUNT; ++i)
            if ((parent.coverage.proven_entry_mask & (1u << i)) &&
                dartplant::MethodTarget(parent.entries[i].get()) != target)
                return conflict();
        result.evidence_mask |= DARTPLANT_RELATION_DIRECT_TARGET;
        if (site.kind == DARTPLANT_SITE_INLINE_LEAF)
            result.evidence_mask |= DARTPLANT_RELATION_INLINE_ATTRIBUTION;
    } else {
        if ((word & 0xfffffc1f) != 0xd63f0000) return conflict();
        result.evidence_mask |= DARTPLANT_RELATION_CALL_INSTRUCTION;
        if (site.target_va) return conflict();
        result.evidence_mask |= DARTPLANT_RELATION_DISPATCH_FILTER;
    }
    if (binding)
        *binding = std::make_shared<dartplant::BoundCallSite>(dartplant::BoundCallSite{
            site.kind, fn.owner, *start, site.caller_size, site.fingerprint, pc + 4,
            result.evidence_mask & ~entry_evidence});
    return DARTPLANT_OK;
}

DartPlantStatus CheckPlanEntries(DartPlantRuntime* runtime, const DartPlantHookPlan& plan,
                                 DartPlantCallRelationDiagnostics& result) {
    const auto& fn = *plan.method->function;
    const auto& owner = fn.owner;
    result.runtime_generation = owner.runtime_generation;
    result.engine_incarnation_epoch = owner.engine_incarnation_epoch;
    result.isolate_group_incarnation_epoch = owner.isolate_group_incarnation_epoch;
    result.image_id = owner.image_id;
    result.image_incarnation_epoch = owner.image_incarnation_epoch;
    result.requested_entry_mask = plan.coverage.requested_entry_mask;
    const auto stale = [&] {
        return RejectRelation(result, DARTPLANT_RESOLVE_FUNCTION_IDENTITY,
                              DARTPLANT_REJECT_STALE_GENERATION, DARTPLANT_RUNTIME_NOT_READY);
    };
    const auto* image = dartplant::RuntimeIsolateGroup(runtime).image_set.FindById(owner.image_id);
    if (!ValidMethod(runtime, plan.method.get()) || !image || image->OwnerIdentity() != owner ||
        (plan.site && plan.site->owner != owner))
        return stale();
    result.evidence_mask |= DARTPLANT_RELATION_CURRENT_OWNER;
    uint32_t targets = 0;
    bool shared = fn.code_target->IsShared();
    for (uint32_t i = 0; i < DARTPLANT_ENTRY_KIND_COUNT; ++i) {
        const auto bit = 1u << i;
        if (plan.coverage.entries[i] == DARTPLANT_COVERAGE_AMBIGUOUS) {
            result.ambiguous_entry_mask |= bit;
            shared |= plan.coverage.entry_status[i] == DARTPLANT_SHARED_CODE_ENTRY;
        }
        if (!(plan.coverage.proven_entry_mask & bit)) continue;
        const auto* entry = plan.entries[i].get();
        if (!ValidMethod(runtime, entry) || entry->function->owner != owner) return stale();
        if (entry->function->code_target->IsShared()) {
            result.ambiguous_entry_mask |= bit;
            shared = true;
            continue;
        }
        result.proven_entry_mask |= bit;
        if (entry->function->source == dartplant::DartFunctionSource::kLiveVm)
            result.evidence_mask |= DARTPLANT_RELATION_LIVE_ENTRY;
        if (dartplant::IsArtifactRuntimeMethod(entry))
            result.evidence_mask |= DARTPLANT_RELATION_ARTIFACT_ENTRY;
        const auto index = plan.coverage.target_indices[i];
        if (!(targets & (1u << index))) ++result.physical_target_count;
        targets |= 1u << index;
    }
    if (shared)
        return RejectRelation(result, DARTPLANT_RESOLVE_CODE_TARGET,
                              DARTPLANT_REJECT_CODE_TARGET_AMBIGUOUS, DARTPLANT_SHARED_CODE_ENTRY);
    if (result.ambiguous_entry_mask)
        return RejectRelation(result, DARTPLANT_RESOLVE_FUNCTION_IDENTITY,
                              DARTPLANT_REJECT_FUNCTION_AMBIGUOUS, DARTPLANT_AMBIGUOUS_METHOD);
    if (!result.proven_entry_mask)
        return RejectRelation(result, DARTPLANT_RESOLVE_ENTRY_KIND,
                              DARTPLANT_REJECT_STRUCTURAL_INCOMPLETE, DARTPLANT_METHOD_NOT_FOUND);
    return DARTPLANT_OK;
}

}  // namespace

extern "C" DartPlantStatus dartplant_runtime_diagnose_call_relation(
    DartPlantRuntime* runtime, const DartPlantHookPlan* plan, const DartPlantCallSite* site,
    DartPlantCallRelationDiagnostics* out) {
    if (!out || out->struct_size < sizeof(*out)) return DARTPLANT_INVALID_ARGUMENT;
    *out = {};
    out->struct_size = sizeof(*out);
    out->eliminated_boundary_coverage = DARTPLANT_COVERAGE_UNSUPPORTED;
    if (!runtime || !plan || !plan->method || !plan->method->function ||
        (site && (plan->site || !ValidSiteDescriptor(*site))))
        return RejectRelation(*out, DARTPLANT_RESOLVE_NOT_STARTED,
                              DARTPLANT_REJECT_INVALID_ARGUMENT, DARTPLANT_INVALID_ARGUMENT);
    out->has_site = site || plan->site;
    if (out->has_site) out->site_kind = site ? site->kind : plan->site->kind;
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation)
        return RejectRelation(*out, DARTPLANT_RESOLVE_NOT_STARTED,
                              DARTPLANT_REJECT_LIVE_VM_UNAVAILABLE, DARTPLANT_RUNTIME_NOT_READY);
    std::lock_guard lock(runtime->mutex);
    if (CheckPlanEntries(runtime, *plan, *out) != DARTPLANT_OK) return out->status;
    if (site) {
        if (CheckCallSite(runtime, *plan, *site, *out, nullptr) != DARTPLANT_OK) return out->status;
    } else if (plan->site) {
        // The immutable relation is valid only for the same caller bytes
        // under the same physical owner. Never replay a stale site receipt.
        if (!SiteCurrent(runtime, *plan))
            return RejectRelation(*out, DARTPLANT_RESOLVE_ARTIFACT_BINDING,
                                  DARTPLANT_REJECT_ARTIFACT_MISMATCH,
                                  DARTPLANT_FINGERPRINT_MISMATCH);
        out->evidence_mask |= plan->site->evidence_mask;
    }
    out->stage = DARTPLANT_RESOLVE_COMPLETE;
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_runtime_build_site_hook_plan(DartPlantRuntime* runtime,
                                                                  const DartPlantHookPlan* parent,
                                                                  const DartPlantCallSite* site,
                                                                  DartPlantHookPlan** out) {
    if (out) *out = nullptr;
    if (!out || !runtime || !parent || !site || parent->site || !ValidSiteDescriptor(*site))
        return DARTPLANT_INVALID_ARGUMENT;
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
    std::lock_guard lock(runtime->mutex);
    DartPlantCallRelationDiagnostics result{};
    if (CheckPlanEntries(runtime, *parent, result) != DARTPLANT_OK) return result.status;
    std::shared_ptr<const dartplant::BoundCallSite> binding;
    const auto status = CheckCallSite(runtime, *parent, *site, result, &binding);
    if (status != DARTPLANT_OK) return status;
    auto plan = std::make_unique<DartPlantHookPlan>(*parent);
    plan->site = std::move(binding);
    if (result.evidence_mask & DARTPLANT_RELATION_DIRECT_TARGET)
        plan->coverage.direct_callsite_coverage = DARTPLANT_COVERAGE_PROVEN;
    if (result.evidence_mask & DARTPLANT_RELATION_INLINE_ATTRIBUTION)
        plan->coverage.inline_coverage = DARTPLANT_COVERAGE_PROVEN;
    *out = plan.release();
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_handle_get_site_coverage(
    const DartPlantHookHandle* handle, DartPlantCallSiteKind* kind,
    DartPlantEntryCoverage* coverage) {
    if (!handle || !handle->site || !kind || !coverage) return DARTPLANT_INVALID_ARGUMENT;
    DartPlantHookCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    auto status = dartplant_hook_handle_get_coverage(handle, &receipt);
    if (status != DARTPLANT_OK) return status;
    *kind = handle->site->kind;
    *coverage = SiteCoverage(*handle, receipt);
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_plan_observe_continuations(
    DartPlantHookPlan* plan, DartPlantContinuationCallback callback, void* data) {
    if (!plan || !callback || !plan->method || !plan->method->function)
        return DARTPLANT_INVALID_ARGUMENT;
    const auto& fn = *plan->method->function;
    if (!fn.is_suspendable || fn.source != dartplant::DartFunctionSource::kLiveVm ||
        plan->coverage.physical_target_count != 1)
        return DARTPLANT_UNSUPPORTED_ABI;
    plan->continuation = callback;
    plan->continuation_data = data;
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_plan_transform_continuation_int64(
    DartPlantHookPlan* plan, DartPlantContinuationInt64Callback callback) {
    if (!plan || !plan->continuation || !callback) return DARTPLANT_INVALID_ARGUMENT;
    plan->transform_int64 = callback;
    return DARTPLANT_OK;
}

static bool ContinuationActive(const DartPlantHookHandle* handle) {
    return dartplant_hook_handle_is_active(handle) &&
           !handle->listeners.front()->record->requested_method->function->code_target->IsShared();
}

extern "C" DartPlantStatus dartplant_hook_handle_begin_continuation(DartPlantHookHandle* handle,
                                                                    uint64_t* ticket) {
    if (ticket) *ticket = 0;
    if (!handle || !handle->continuation || !ticket) return DARTPLANT_INVALID_ARGUMENT;
    if (!ContinuationActive(handle)) return DARTPLANT_RUNTIME_NOT_READY;
    static std::atomic_uint64_t next{1};
    *ticket = next.fetch_add(1, std::memory_order_relaxed);
    handle->suspended[*ticket].ticket = *ticket;
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_handle_get_continuation_receipt(
    const DartPlantHookHandle* handle, uint64_t ticket, DartPlantContinuationReceipt* out) {
    if (!handle || !ticket || !out) return DARTPLANT_INVALID_ARGUMENT;
    const auto it = handle->suspended.find(ticket);
    if (it != handle->suspended.end()) {
        *out = it->second;
        return DARTPLANT_OK;
    }
    for (const auto& receipt : handle->completed) {
        if (receipt.ticket == ticket) {
            *out = receipt;
            return DARTPLANT_OK;
        }
    }
    return DARTPLANT_INVALID_INVOCATION_PHASE;
}

static DartPlantStatus ReportContinuation(DartPlantHookHandle* handle, uint64_t ticket,
                                          DartPlantContinuationEvent event, int64_t* value) {
    if (!handle || !handle->continuation || !ticket) return DARTPLANT_INVALID_ARGUMENT;
    if (!ContinuationActive(handle)) return DARTPLANT_RUNTIME_NOT_READY;
    auto it = handle->suspended.find(ticket);
    if (it == handle->suspended.end()) return DARTPLANT_INVALID_INVOCATION_PHASE;
    switch (event) {
    case DARTPLANT_CONTINUATION_SUSPEND:
    case DARTPLANT_CONTINUATION_RESUME:
        if (it->second.suspended == (event == DARTPLANT_CONTINUATION_SUSPEND))
            return DARTPLANT_INVALID_INVOCATION_PHASE;
        it->second.suspended = !it->second.suspended;
        break;
    case DARTPLANT_CONTINUATION_COMPLETE:
        if (it->second.suspended) return DARTPLANT_INVALID_INVOCATION_PHASE;
        [[fallthrough]];
    case DARTPLANT_CONTINUATION_ERROR:
    case DARTPLANT_CONTINUATION_CANCEL:
        it->second.terminal = true;
        it->second.suspended = false;
        break;
    default:
        return DARTPLANT_INVALID_ARGUMENT;
    }
    ++it->second.events[event];
    if (value) ++it->second.transformed;
    if (it->second.terminal) {
        handle->completed[handle->completed_cursor++ % std::size(handle->completed)] = it->second;
        handle->suspended.erase(it);
    }
    ++handle->continuation_callbacks;
    handle->continuation_events[event].fetch_add(1, std::memory_order_relaxed);
    if (value) {
        *value = handle->transform_int64(ticket, event, *value, handle->continuation_data);
        handle->transformed_values.fetch_add(1, std::memory_order_relaxed);
    }
    handle->continuation(ticket, event, handle->continuation_data);
    --handle->continuation_callbacks;
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_handle_report_continuation(
    DartPlantHookHandle* handle, uint64_t ticket, DartPlantContinuationEvent event) {
    return ReportContinuation(handle, ticket, event, nullptr);
}

extern "C" DartPlantStatus dartplant_hook_handle_report_continuation_int64(
    DartPlantHookHandle* handle, uint64_t ticket, DartPlantContinuationEvent event,
    int64_t* value) {
    if (!handle || !handle->transform_int64 || !value ||
        (event != DARTPLANT_CONTINUATION_SUSPEND && event != DARTPLANT_CONTINUATION_COMPLETE))
        return DARTPLANT_INVALID_ARGUMENT;
    return ReportContinuation(handle, ticket, event, value);
}

namespace dartplant {

JitPlanSubscription::JitPlanSubscription(JitPublication initial, Producer producer,
                                         Callback callback, void* data)
    : current_(std::move(initial)), producer_(producer), callback_(callback), data_(data) {
    current_.epoch = current_.code_id = 0;
    plan_.coverage = EmptyCoverage(3);
}

DartPlantStatus JitPlanSubscription::Publish(const JitPublication& next) {
    if (retired_ || updating_ || depth_ || next.owner != current_.owner ||
        !SameLogicalFunctionIdentity(next.function, current_.function) ||
        !next.owner.runtime_generation || !next.owner.engine_incarnation_epoch ||
        !next.owner.isolate_group_incarnation_epoch || !next.code_id ||
        next.function.library_uri.empty() || next.function.function_name.empty() || !callback_ ||
        !producer_.attach || !producer_.detach)
        return DARTPLANT_RUNTIME_NOT_READY;
    if (next.epoch == current_.epoch && current_.code_id == next.code_id) return DARTPLANT_OK;
    if (next.epoch <= current_.epoch || current_.code_id == next.code_id)
        return DARTPLANT_PROFILE_MISMATCH;
    updating_ = true;
    // Publication supersedes the old Code even if staging fails. Never admit
    // the old producer again. This backend's detach is synchronous/infallible.
    if (plan_.coverage.installed_entry_mask) {
        producer_.detach(producer_.data, current_.epoch, DARTPLANT_ENTRY_UNCHECKED);
        producer_.detach(producer_.data, current_.epoch, DARTPLANT_ENTRY_DEFAULT);
    }
    current_ = next;
    auto& coverage = plan_.coverage;
    coverage = EmptyCoverage(3);
    for (unsigned i = 0; i < 2; ++i) {
        const auto kind = static_cast<DartPlantEntryKind>(i);
        if (!producer_.attach(producer_.data, next.epoch, kind)) {
            if (i) producer_.detach(producer_.data, next.epoch, DARTPLANT_ENTRY_DEFAULT);
            coverage.entry_status[i] = DARTPLANT_HOOK_FAILED;
            current_.code_id = 0;
            updating_ = false;
            return DARTPLANT_HOOK_FAILED;
        }
    }
    for (unsigned i = 0; i < 2; ++i) {
        coverage.entries[i] = DARTPLANT_COVERAGE_HOOKED;
        coverage.entry_status[i] = DARTPLANT_OK;
        coverage.target_indices[i] = i;
    }
    coverage.physical_target_count = 2;
    coverage.proven_entry_mask = coverage.installed_entry_mask = 3;
    CompleteCoverage(&coverage, true);
    updating_ = false;
    return DARTPLANT_OK;
}

bool JitPlanSubscription::Enter(uint64_t epoch, DartPlantEntryKind entry) const {
    if (retired_ || updating_ || epoch != current_.epoch || !plan_.coverage.installed_entry_mask ||
        (entry != DARTPLANT_ENTRY_DEFAULT && entry != DARTPLANT_ENTRY_UNCHECKED))
        return false;
    ++depth_;
    callback_(epoch, entry, data_);
    --depth_;
    return true;
}

void JitPlanSubscription::Retire() {
    if (retired_ || updating_) return;
    retired_ = true;
    auto& receipt = plan_.coverage;
    if (receipt.installed_entry_mask) {
        for (auto kind : {DARTPLANT_ENTRY_UNCHECKED, DARTPLANT_ENTRY_DEFAULT}) {
            producer_.detach(producer_.data, current_.epoch, kind);
            receipt.entries[kind] = DARTPLANT_COVERAGE_PROVEN;
        }
        receipt.installed_entry_mask = 0;
        CompleteCoverage(&receipt, true);
    }
}
}  // namespace dartplant
