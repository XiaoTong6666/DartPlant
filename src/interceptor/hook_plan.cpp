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

extern "C" DartPlantStatus dartplant_runtime_install_hook_plan(DartPlantRuntime* runtime,
                                                               const DartPlantHookPlan* plan,
                                                               const DartPlantHookOptions* options,
                                                               DartPlantHookCoveragePolicy policy,
                                                               DartPlantHookHandle** out_handle) {
    if (out_handle != nullptr) *out_handle = nullptr;
    if (runtime == nullptr || plan == nullptr || options == nullptr || out_handle == nullptr ||
        options->struct_size < sizeof(*options) ||
        (options->flags != 0 && options->flags != DARTPLANT_HOOK_OBSERVE_ENTRY) ||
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
    if (plan->continuation && options->flags != DARTPLANT_HOOK_OBSERVE_ENTRY)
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
    const auto* binding = dartplant::State().host.binding.load(std::memory_order_acquire);
    if (binding == nullptr || binding->hook == nullptr || binding->unhook == nullptr) {
        dartplant::SetLastError("hook plan host API is not initialized");
        return DARTPLANT_HOST_API_UNAVAILABLE;
    }
    if (options->flags == DARTPLANT_HOOK_OBSERVE_ENTRY &&
        (!binding->retains_backup || plan->coverage.physical_target_count != 1)) {
        dartplant::SetLastError(
            "entry observation requires one physical target and a retained backup");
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
        if (!layout && options->vm_adapter &&
            plan->entries[first]->function->source != dartplant::DartFunctionSource::kSynthetic) {
            dartplant::SetLastError("aliased VM callback entries require a common verified layout");
            return DARTPLANT_UNSUPPORTED_ABI;
        }
        prepared.push_back({first, mask, existing, std::move(layout)});
    }
    if (dartplant::State().host.binding.load(std::memory_order_acquire) != binding) {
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
    if (status == DARTPLANT_OK && plan->site && !SiteCurrent(runtime, *plan))
        status = DARTPLANT_PROFILE_MISMATCH;
    if (status == DARTPLANT_OK &&
        dartplant::State().host.binding.load(std::memory_order_acquire) != binding) {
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

extern "C" DartPlantStatus dartplant_runtime_build_site_hook_plan(DartPlantRuntime* runtime,
                                                                  const DartPlantHookPlan* parent,
                                                                  const DartPlantCallSite* site,
                                                                  DartPlantHookPlan** out) {
    if (out) *out = nullptr;
    if (!out || !runtime || !parent || !site || site->struct_size < sizeof(*site) ||
        !site->build_id || !*site->build_id || !site->snapshot_hash || !*site->snapshot_hash ||
        !site->caller || !*site->caller || !site->fingerprint || parent->site ||
        site->caller_size < 4 || site->offset > site->caller_size - 4 ||
        (site->offset | site->caller_va | site->caller_size) % 4 ||
        static_cast<unsigned>(site->kind) > DARTPLANT_SITE_DYNAMIC)
        return DARTPLANT_INVALID_ARGUMENT;
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
    std::lock_guard lock(runtime->mutex);
    if (!ValidMethod(runtime, parent->method.get())) return DARTPLANT_RUNTIME_NOT_READY;
    const auto& fn = *parent->method->function;
    if (fn.code_target->IsShared()) return DARTPLANT_SHARED_CODE_ENTRY;
    if (fn.is_suspendable || parent->coverage.physical_target_count != 1)
        return DARTPLANT_UNSUPPORTED_ABI;
    const auto* image =
        dartplant::RuntimeIsolateGroup(runtime).image_set.FindById(fn.owner.image_id);
    if (!image || !image->IsActive() || image->OwnerIdentity() != fn.owner)
        return DARTPLANT_RUNTIME_NOT_READY;
    if (image->snapshot.module_build_id != site->build_id ||
        image->snapshot.snapshot_hash != site->snapshot_hash)
        return DARTPLANT_BUILD_ID_MISMATCH;
    auto start = image->snapshot.ResolveInstructionVa(image->module, site->caller_va);
    if (!start || !image->ContainsRuntimeRange(*start, site->caller_size))
        return DARTPLANT_ADDRESS_OUTSIDE_EXECUTABLE;
    auto plan = std::make_unique<DartPlantHookPlan>(*parent);
    uintptr_t pc = *start + site->offset;
    plan->site = std::make_shared<dartplant::BoundCallSite>(dartplant::BoundCallSite{
        site->kind, fn.owner, *start, site->caller_size, site->fingerprint, pc + 4});
    if (!SiteCurrent(runtime, *plan)) return DARTPLANT_FINGERPRINT_MISMATCH;
    uint32_t word;
    std::memcpy(&word, reinterpret_cast<const void*>(pc), sizeof(word));
    if (site->kind == DARTPLANT_SITE_DIRECT || site->kind == DARTPLANT_SITE_INLINE_LEAF) {
        if ((word >> 26) != 0x25) return DARTPLANT_PROFILE_MISMATCH;
        const int64_t delta = static_cast<int32_t>(word << 6) >> 4;
        const uintptr_t target = pc + delta;
        if (!site->target_va || image->RuntimeAddressToElfVa(target) != site->target_va)
            return DARTPLANT_PROFILE_MISMATCH;
        for (uint32_t i = 0; i < DARTPLANT_ENTRY_KIND_COUNT; ++i)
            if ((plan->coverage.proven_entry_mask & (1u << i)) &&
                dartplant::MethodTarget(plan->entries[i].get()) != target)
                return DARTPLANT_PROFILE_MISMATCH;
        plan->coverage.direct_callsite_coverage = DARTPLANT_COVERAGE_PROVEN;
        if (site->kind == DARTPLANT_SITE_INLINE_LEAF)
            plan->coverage.inline_coverage = DARTPLANT_COVERAGE_PROVEN;
    } else if (site->target_va || (word & 0xfffffc1f) != 0xd63f0000) {
        return DARTPLANT_PROFILE_MISMATCH;
    }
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
    *coverage = receipt.proven_entry_mask == 0 ? DARTPLANT_COVERAGE_AMBIGUOUS
                : receipt.installed_entry_mask ? DARTPLANT_COVERAGE_HOOKED
                                               : DARTPLANT_COVERAGE_PROVEN;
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
    handle->suspended.emplace(*ticket, false);
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_handle_report_continuation(
    DartPlantHookHandle* handle, uint64_t ticket, DartPlantContinuationEvent event) {
    if (!handle || !handle->continuation || !ticket) return DARTPLANT_INVALID_ARGUMENT;
    if (!ContinuationActive(handle)) return DARTPLANT_RUNTIME_NOT_READY;
    auto it = handle->suspended.find(ticket);
    if (it == handle->suspended.end()) return DARTPLANT_INVALID_INVOCATION_PHASE;
    switch (event) {
    case DARTPLANT_CONTINUATION_SUSPEND:
    case DARTPLANT_CONTINUATION_RESUME:
        if (it->second == (event == DARTPLANT_CONTINUATION_SUSPEND))
            return DARTPLANT_INVALID_INVOCATION_PHASE;
        it->second = !it->second;
        break;
    case DARTPLANT_CONTINUATION_COMPLETE:
        if (it->second) return DARTPLANT_INVALID_INVOCATION_PHASE;
        [[fallthrough]];
    case DARTPLANT_CONTINUATION_ERROR:
    case DARTPLANT_CONTINUATION_CANCEL:
        handle->suspended.erase(it);
        break;
    default:
        return DARTPLANT_INVALID_ARGUMENT;
    }
    ++handle->continuation_callbacks;
    handle->continuation(ticket, event, handle->continuation_data);
    --handle->continuation_callbacks;
    return DARTPLANT_OK;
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
