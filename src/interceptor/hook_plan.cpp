// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "interceptor/hook_plan.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <vector>

#include "interceptor/jit_plan.h"
#include "runtime/default_runtime.h"
#include "runtime/runtime_internal.h"

struct DartPlantCallRelationSet {
    struct Relation {
        DartPlantDiscoveredCallRelation receipt{};
        dartplant::LiveCallerBinding caller;
        std::string fingerprint;
    };
    DartPlantHookPlan parent;
    DartPlantCallRelationSetReceipt receipt{};
    std::string build_id;
    std::string snapshot_hash;
    std::vector<Relation> relations;
};

namespace {

bool LiveCallerCurrent(DartPlantRuntime* runtime, const dartplant::LiveCallerBinding& caller);
bool DispatchMemberCurrent(DartPlantRuntime* runtime,
                           const dartplant::DispatchTargetMemberBinding& member);

bool ExpectedTypeRootCurrent(const dartplant::DispatchTargetMemberBinding& member,
                             const DartPlantVmAdapter* required_adapter = nullptr) {
    const auto* handle = member.expected_type.get();
    if (!handle || !handle->adapter || (required_adapter && handle->adapter != required_adapter))
        return false;
    const auto* adapter = handle->adapter;
    std::lock_guard lock(adapter->mutex);
    return adapter->attached && adapter->admission_open.load(std::memory_order_acquire) &&
           !handle->released && handle->strength == DARTPLANT_OBJECT_STRONG &&
           handle->adapter_version == adapter->callbacks.adapter_version &&
           handle->backend_handle && handle->backend_lease &&
           handle->backend_lease->backend_handle == handle->backend_handle &&
           handle->isolate.isolate == adapter->isolate.isolate &&
           handle->isolate.isolate_group == adapter->isolate.isolate_group &&
           handle->isolate.generation == adapter->isolate.generation;
}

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
    struct Subscription {
        std::shared_ptr<DartPlantMethod> method;
        uint32_t entry_mask = 0;
        size_t member_index = SIZE_MAX;
        std::shared_ptr<const dartplant::BoundCallSite> site;
        std::shared_ptr<const dartplant::abi::DartCallLayout> layout;
    };
    bool existing = false;
    DartPlantHook* installed_hook = nullptr;
    std::vector<Subscription> subscriptions;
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
           (!site.live_caller || LiveCallerCurrent(runtime, *site.live_caller)) &&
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

bool NativeExceptionMetadataCurrent(DartPlantRuntime* runtime, const DartPlantMethod& method) {
    const auto& evidence = method.native_exception_metadata;
    if (!evidence || !ValidMethod(runtime, &method)) return false;
    const auto& fn = *method.function;
    const auto& owner = fn.owner;
    const auto payload = fn.code_target->Payload();
    const auto& group = dartplant::RuntimeIsolateGroup(runtime);
    if (!group.live_snapshot_index) return false;
    const dartplant::LiveFunctionExceptionSnapshot* current = nullptr;
    for (const auto& candidate : group.live_snapshot_index->live_function_exceptions) {
        if (candidate.runtime_generation != owner.runtime_generation ||
            candidate.engine_incarnation_epoch != owner.engine_incarnation_epoch ||
            candidate.isolate_group_incarnation_epoch != owner.isolate_group_incarnation_epoch ||
            candidate.runtime_image_id != owner.image_id ||
            candidate.runtime_image_incarnation_epoch != owner.image_incarnation_epoch ||
            candidate.library_uri != method.record.library_uri ||
            candidate.class_name != method.record.class_name ||
            candidate.function_name != method.record.function_name)
            continue;
        // A retained installation snapshot cannot override a missing,
        // ambiguous or semantically changed current VM directory observation.
        if (current) return false;
        current = &candidate;
    }
    if (!current || current->owner_class_id != evidence->owner_class_id ||
        current->owner_function_index != evidence->owner_function_index ||
        current->profile_version != evidence->profile_version ||
        current->abi_key != evidence->abi_key ||
        current->payload_start != evidence->payload_start ||
        current->payload_size != evidence->payload_size ||
        current->metadata.state != evidence->metadata.state ||
        current->metadata.has_async_handler != evidence->metadata.has_async_handler ||
        current->metadata.synchronous_roots_supported !=
            evidence->metadata.synchronous_roots_supported ||
        current->metadata.handler_roots != evidence->metadata.handler_roots ||
        current->metadata.pc_relations.size() != evidence->metadata.pc_relations.size())
        return false;
    for (size_t i = 0; i < current->metadata.pc_relations.size(); ++i) {
        const auto& left = current->metadata.pc_relations[i];
        const auto& right = evidence->metadata.pc_relations[i];
        if (left.pc_offset != right.pc_offset || left.try_index != right.try_index ||
            left.yield_index != right.yield_index || left.kind != right.kind)
            return false;
    }
    const auto* binding = group.capability_bindings.FindForOwner(
        dartplant::vm_abi::kCapabilityExceptionMetadataLayout,
        dartplant::RuntimeCapabilityOwner(runtime));
    return binding && binding->bound() && binding->representative && payload &&
           fn.source == dartplant::DartFunctionSource::kLiveVm && fn.live_observation_receipt &&
           !fn.is_suspendable && !fn.code_target->IsShared() &&
           evidence->runtime_generation == owner.runtime_generation &&
           evidence->engine_incarnation_epoch == owner.engine_incarnation_epoch &&
           evidence->isolate_group_incarnation_epoch == owner.isolate_group_incarnation_epoch &&
           evidence->runtime_image_id == owner.image_id &&
           evidence->runtime_image_incarnation_epoch == owner.image_incarnation_epoch &&
           evidence->library_uri == method.record.library_uri &&
           evidence->class_name == method.record.class_name &&
           evidence->function_name == method.record.function_name &&
           evidence->payload_start == payload->start &&
           evidence->payload_size == payload->instructions_length &&
           evidence->abi_key == dartplant::vm_abi::BuildCapabilityAbiKey(
                                    *binding->representative,
                                    dartplant::vm_abi::kCapabilityExceptionMetadataLayout) &&
           evidence->metadata.synchronous_roots_supported &&
           (evidence->metadata.state == dartplant::ExceptionMetadataState::kValid ||
            evidence->metadata.state == dartplant::ExceptionMetadataState::kValidEmpty);
}

DartPlantStatus BindNativeExceptionMetadata(DartPlantRuntime* runtime, DartPlantMethod* method) {
    if (method->native_exception_metadata) {
        method->native_exception_metadata.reset();
        method->handler_offsets.clear();
    }
    const auto& index = dartplant::RuntimeIsolateGroup(runtime).live_snapshot_index;
    if (!index || method->function->is_suspendable ||
        method->function->source != dartplant::DartFunctionSource::kLiveVm ||
        method->function->code_target->IsShared())
        return DARTPLANT_OK;
    const auto& owner = method->function->owner;
    const dartplant::LiveFunctionExceptionSnapshot* selected = nullptr;
    for (const auto& evidence : index->live_function_exceptions) {
        if (evidence.runtime_image_id != owner.image_id ||
            evidence.runtime_image_incarnation_epoch != owner.image_incarnation_epoch ||
            evidence.engine_incarnation_epoch != owner.engine_incarnation_epoch ||
            evidence.isolate_group_incarnation_epoch != owner.isolate_group_incarnation_epoch ||
            evidence.runtime_generation != owner.runtime_generation ||
            evidence.library_uri != method->record.library_uri ||
            evidence.class_name != method->record.class_name ||
            evidence.function_name != method->record.function_name)
            continue;
        if (selected) return DARTPLANT_AMBIGUOUS_METHOD;
        selected = &evidence;
    }
    if (!selected) return DARTPLANT_OK;
    if (selected->metadata.state == dartplant::ExceptionMetadataState::kMalformed)
        return DARTPLANT_PROFILE_MISMATCH;
    if (!selected->metadata.synchronous_roots_supported) return DARTPLANT_OK;
    const auto start = dartplant::MethodTarget(method);
    const auto size = dartplant::MethodCodeSize(method);
    if (start < selected->payload_start || start - selected->payload_start > UINT32_MAX)
        return DARTPLANT_PROFILE_MISMATCH;
    const auto offset = static_cast<uint32_t>(start - selected->payload_start);
    std::vector<uint32_t> roots;
    for (const auto root : selected->metadata.handler_roots) {
        if (root <= offset || root - offset >= size) return DARTPLANT_OK;
        roots.push_back(root - offset);
    }
    method->native_exception_metadata =
        std::make_shared<const dartplant::LiveFunctionExceptionSnapshot>(*selected);
    if (!NativeExceptionMetadataCurrent(runtime, *method)) {
        method->native_exception_metadata.reset();
        return DARTPLANT_PROFILE_MISMATCH;
    }
    method->handler_offsets = std::move(roots);
    if (!method->handler_offsets.empty())
        method->record.fingerprint = dartplant::FingerprintCodeWithManagedPatches(
            reinterpret_cast<const void*>(start), size);
    return DARTPLANT_OK;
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
        const auto exception_status = BindNativeExceptionMetadata(runtime, entry.get());
        if (exception_status != DARTPLANT_OK) return exception_status;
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
    if (!plan->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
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
    if (!plan->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
    std::lock_guard lock(runtime->mutex);
    auto& entry = plan->entries[DARTPLANT_ENTRY_DEFAULT];
    if (plan->site || plan->coverage.requested_entry_mask != 1 ||
        plan->coverage.proven_entry_mask != 1 || !entry || !entry->handler_offsets.empty() ||
        entry->native_exception_metadata || entry->function->is_suspendable)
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
         policy != DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE))
        return DARTPLANT_INVALID_ARGUMENT;
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
    std::lock_guard lock(runtime->mutex);
    const bool dispatch_set = !plan->dispatch_members.empty();
    if (dispatch_set && (options->flags != 0 || !options->vm_adapter))
        return DARTPLANT_UNSUPPORTED_ABI;
    if (!dispatch_set) {
        if (!ValidMethod(runtime, plan->method.get())) {
            dartplant::SetLastError("hook plan owner is no longer current");
            return DARTPLANT_RUNTIME_NOT_READY;
        }
        if (plan->coverage.proven_entry_mask == 0) {
            dartplant::SetLastError("hook plan has no proven targets");
            return DARTPLANT_METHOD_NOT_FOUND;
        }
        // Reject incomplete strict coverage before any bridge or executable mutation.
        if (policy == DARTPLANT_HOOK_REQUIRE_ALL_PROVEN) {
            for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
                if (!(plan->coverage.requested_entry_mask & (1u << kind))) continue;
                const auto coverage = plan->coverage.entries[kind];
                if (coverage != DARTPLANT_COVERAGE_PROVEN &&
                    coverage != DARTPLANT_COVERAGE_ABSENT) {
                    dartplant::SetLastError("hook plan contains an unproven requested entry");
                    return plan->coverage.entry_status[kind];
                }
            }
        }
        if ((plan->continuation && !dartplant::IsSuspendableEntry(options->flags)) ||
            (plan->transform_int64 && options->flags != DARTPLANT_HOOK_SUSPENDABLE_ENTRY))
            return DARTPLANT_UNSUPPORTED_ABI;
        if (plan->site && !SiteCurrent(runtime, *plan)) return DARTPLANT_PROFILE_MISMATCH;
    }

    // Flatten both Function families and observed dispatch members into the
    // same transaction. A target owns one physical patch and one or more
    // independently conditioned subscriptions, all sharing closed admission.
    std::vector<PreparedTarget> prepared;
    const size_t physical_count =
        dispatch_set ? plan->dispatch_physical_target_count : plan->coverage.physical_target_count;
    if (!physical_count) return DARTPLANT_METHOD_NOT_FOUND;
    prepared.resize(physical_count);
    if (dispatch_set) {
        for (size_t index = 0; index < plan->dispatch_members.size(); ++index) {
            const auto& member = plan->dispatch_members[index];
            if (!member || !DispatchMemberCurrent(runtime, *member))
                return DARTPLANT_PROFILE_MISMATCH;
            if (member->physical_target_index >= prepared.size()) return DARTPLANT_PROFILE_MISMATCH;
            if (!ExpectedTypeRootCurrent(*member, options->vm_adapter))
                return DARTPLANT_VM_ISOLATE_MISMATCH;
            prepared[member->physical_target_index].subscriptions.push_back(
                {member->method, 1u << member->relation.entry_kind, index, member->site, {}});
        }
    } else {
        for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
            if (!(plan->coverage.proven_entry_mask & (1u << kind))) continue;
            const auto index = plan->coverage.target_indices[kind];
            if (index >= prepared.size() || !plan->entries[kind]) return DARTPLANT_PROFILE_MISMATCH;
            prepared[index].subscriptions.push_back(
                {plan->entries[kind], 1u << kind, SIZE_MAX, plan->site, {}});
        }
    }
    bool real_dart = false;
    for (auto& target : prepared) {
        if (target.subscriptions.empty()) return DARTPLANT_PROFILE_MISMATCH;
        const auto& first = target.subscriptions.front().method;
        for (auto& subscription : target.subscriptions) {
            const auto& method = subscription.method;
            if (!ValidMethod(runtime, method.get())) return DARTPLANT_RUNTIME_NOT_READY;
            if (method->native_exception_metadata &&
                !NativeExceptionMetadataCurrent(runtime, *method))
                return DARTPLANT_PROFILE_MISMATCH;
            if (method->function->code_target->IsShared()) return DARTPLANT_SHARED_CODE_ENTRY;
            if (method->function->owner != first->function->owner ||
                dartplant::MethodTarget(method.get()) != dartplant::MethodTarget(first.get()))
                return DARTPLANT_PROFILE_MISMATCH;
            auto status = dartplant::BindRegisteredCompilerEvidenceIfPresent(runtime, method.get());
            if (status != DARTPLANT_OK) return status;
            subscription.layout = dartplant::FindRuntimeCallLayoutLocked(runtime, method.get());
            status = dartplant::ValidateCallbackHookPreparation(
                method.get(), runtime->profile.profile, *options, subscription.layout);
            if (status != DARTPLANT_OK) return status;
            real_dart |= method->function->source != dartplant::DartFunctionSource::kSynthetic;
        }
        if (!dispatch_set) {
            // Aliased entry kinds share one logical Function listener. Preserve
            // its common layout or the established raw-only ambiguity behavior.
            auto merged = target.subscriptions.front();
            for (size_t index = 1; index < target.subscriptions.size(); ++index) {
                const auto& sibling = target.subscriptions[index];
                merged.entry_mask |= sibling.entry_mask;
                if (merged.layout && (!sibling.layout || !dartplant::abi::SameCallLayout(
                                                             *merged.layout, *sibling.layout)))
                    merged.layout.reset();
            }
            target.subscriptions.assign(1, std::move(merged));
        } else {
            const auto& common = target.subscriptions.front().layout;
            for (const auto& subscription : target.subscriptions) {
                if (!common || !subscription.layout ||
                    !dartplant::abi::SameCallLayout(*common, *subscription.layout)) {
                    dartplant::SetLastError(
                        "dispatch members sharing an entry require one verified layout");
                    return DARTPLANT_UNSUPPORTED_ABI;
                }
            }
        }
    }
    const auto* primary = dartplant::State().host.binding.load(std::memory_order_acquire);
    const auto* binding = dartplant::SelectCallbackHost(primary, options->flags);
    if (!binding || !binding->hook || !binding->unhook) {
        dartplant::SetLastError("hook plan host API is not initialized");
        return DARTPLANT_HOST_API_UNAVAILABLE;
    }
    if (dartplant::IsSuspendableEntry(options->flags) &&
        (!binding->retains_backup || physical_count != 1)) {
        dartplant::SetLastError(
            "suspendable entry requires one physical target and a retained backup");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (real_dart && !dartplant::HostBindingSupportsPublishedHooks(binding)) {
        dartplant::SetLastError("real Dart hook plans require an audited publication host");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    for (auto& target : prepared) {
        const auto& method = target.subscriptions.front().method;
        const auto address = dartplant::MethodTarget(method.get());
        const auto status = dartplant::CheckPlanTarget(address, binding, &target.existing);
        if (status != DARTPLANT_OK) return status;
        if (target.existing && method->native_exception_metadata) {
            const auto compatible = dartplant::CheckPlanReturnRoots(method.get());
            if (compatible != DARTPLANT_OK) return compatible;
        }
        if (!method->handler_offsets.empty()) {
            if (target.existing && !method->native_exception_metadata)
                return DARTPLANT_ALREADY_HOOKED;
            if (dartplant::FingerprintCodeWithManagedPatches(
                    reinterpret_cast<const void*>(address),
                    dartplant::MethodCodeSize(method.get())) != method->record.fingerprint)
                return DARTPLANT_FINGERPRINT_MISMATCH;
        }
        for (const auto& subscription : target.subscriptions)
            if (!subscription.layout && options->vm_adapter && real_dart)
                return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (dartplant::State().host.binding.load(std::memory_order_acquire) != primary)
        return DARTPLANT_PROFILE_MISMATCH;
    std::stable_partition(prepared.begin(), prepared.end(),
                          [](const PreparedTarget& target) { return target.existing; });
    auto handle = std::make_unique<DartPlantHookHandle>();
    handle->coverage = plan->coverage;
    handle->site = plan->site;
    handle->transform_int64 = plan->transform_int64;
    handle->continuation = plan->continuation;
    handle->continuation_data = plan->continuation_data;
    handle->dispatch_members = plan->dispatch_members;
    handle->dispatch_physical_target_count = plan->dispatch_physical_target_count;
    handle->admission = std::make_shared<std::atomic_bool>(false);
    const size_t subscriptions = dispatch_set ? plan->dispatch_members.size() : physical_count;
    handle->listeners.reserve(subscriptions);
    handle->entry_masks.reserve(subscriptions);
    handle->dispatch_member_indices.reserve(subscriptions);
    DartPlantStatus status = DARTPLANT_OK;
    for (auto& target : prepared) {
        bool attach = target.existing;
        for (const auto& subscription : target.subscriptions) {
            const auto& method = subscription.method;
            DartPlantListener* listener = nullptr;
            const auto& group = dartplant::RuntimeIsolateGroup(runtime);
            if (attach) {
                status = dartplant::AddCallbackListenerForMethod(
                    method.get(), *options, 0, &listener, runtime->generation,
                    method->expected_runtime_generation, group.live_vm_null_value,
                    group.live_vm_bool_true_value, group.live_vm_bool_false_value,
                    subscription.layout, handle->admission);
            } else {
                status = dartplant::InstallCallbackHook(
                    method.get(), runtime->profile.profile, *options, 0, nullptr, &listener,
                    group.live_vm_null_value, runtime->generation,
                    method->expected_runtime_generation, group.live_vm_bool_true_value,
                    group.live_vm_bool_false_value, subscription.layout, handle->admission,
                    binding);
            }
            if (listener) {
                if (subscription.site)
                    listener->record->required_return_pc = subscription.site->return_pc;
                if (dispatch_set)
                    listener->record->dispatch_member =
                        plan->dispatch_members[subscription.member_index];
                handle->listeners.push_back(listener);
                handle->entry_masks.push_back(subscription.entry_mask);
                handle->dispatch_member_indices.push_back(subscription.member_index);
                target.installed_hook = listener->hook;
            }
            if (status != DARTPLANT_OK) break;
            attach = true;
            if (listener->hook->host_binding != binding ||
                dartplant::State().host.binding.load(std::memory_order_acquire) != primary) {
                dartplant::SetLastError("hook plan host binding changed during installation");
                status = DARTPLANT_PROFILE_MISMATCH;
                break;
            }
        }
        if (status != DARTPLANT_OK) break;
    }
    if (status == DARTPLANT_OK) {
        for (const auto* listener : handle->listeners) {
            const auto& record = *listener->record;
            if (!record.active.load(std::memory_order_acquire) ||
                !ValidMethod(runtime, record.requested_method.get()) ||
                (record.requested_method->native_exception_metadata &&
                 !NativeExceptionMetadataCurrent(runtime, *record.requested_method)) ||
                record.requested_method->function->code_target->IsShared()) {
                dartplant::SetLastError("hook plan target changed before publication");
                status = DARTPLANT_RUNTIME_NOT_READY;
                break;
            }
        }
    }
    if (status == DARTPLANT_OK && dispatch_set) {
        for (const auto& member : plan->dispatch_members)
            if (!DispatchMemberCurrent(runtime, *member)) {
                dartplant::SetLastError("dispatch relation changed before publication");
                status = DARTPLANT_PROFILE_MISMATCH;
                break;
            }
    }
    if (status == DARTPLANT_OK && plan->site && !SiteCurrent(runtime, *plan))
        status = DARTPLANT_PROFILE_MISMATCH;
    if (status == DARTPLANT_OK &&
        dartplant::State().host.binding.load(std::memory_order_acquire) != primary)
        status = DARTPLANT_PROFILE_MISMATCH;
    if (status == DARTPLANT_OK) {
        for (const auto& target : prepared)
            if (!target.existing && !dartplant::ArmCallbackHook(target.installed_hook)) {
                dartplant::SetLastError("hook plan physical target was not ready to arm");
                status = DARTPLANT_HOOK_FAILED;
                break;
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
    if (!handle->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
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
    if (handle->site) receipt.all_entries_covered = false;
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

extern "C" DartPlantStatus dartplant_runtime_get_function_completeness(
    DartPlantRuntime* runtime, const DartPlantHookHandle* handle,
    const DartPlantFunctionCompletenessRequest* request,
    DartPlantFunctionCompletenessReceipt* out) {
    constexpr uint32_t operations =
        DARTPLANT_FUNCTION_OBSERVE | DARTPLANT_FUNCTION_TYPED_READ | DARTPLANT_FUNCTION_TYPED_WRITE;
    if (!runtime || !handle || !request || !out || request->struct_size < sizeof(*request) ||
        out->struct_size < sizeof(*out) || !request->operations ||
        (request->operations & ~operations) || handle->listeners.empty())
        return DARTPLANT_INVALID_ARGUMENT;
    if (handle->site || !handle->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
    std::lock_guard lock(runtime->mutex);
    const auto& first = handle->listeners.front()->record->requested_method;
    if (!ValidMethod(runtime, first.get())) return DARTPLANT_PROFILE_MISMATCH;
    for (const auto* listener : handle->listeners) {
        const auto& method = listener->record->requested_method;
        if (!ValidMethod(runtime, method.get()) ||
            method->function->owner != first->function->owner ||
            !dartplant::SameLogicalFunctionIdentity(method->function->identity,
                                                    first->function->identity))
            return DARTPLANT_PROFILE_MISMATCH;
    }
    DartPlantHookCoverageReceipt entries{};
    entries.struct_size = sizeof(entries);
    const auto status = dartplant_hook_handle_get_coverage(handle, &entries);
    if (status != DARTPLANT_OK) return status;
    DartPlantFunctionCompletenessReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    receipt.operations = request->operations;
    receipt.required_proofs = ((1u << 10) - 1) | DARTPLANT_FUNCTION_PROOF_EXCEPTION_UNWIND;
    const auto& owner = first->function->owner;
    receipt.runtime_generation = owner.runtime_generation;
    receipt.engine_incarnation_epoch = owner.engine_incarnation_epoch;
    receipt.isolate_group_incarnation_epoch = owner.isolate_group_incarnation_epoch;
    receipt.runtime_image_id = owner.image_id;
    receipt.runtime_image_incarnation_epoch = owner.image_incarnation_epoch;
    receipt.selected_entry = dartplant::MethodTarget(first.get());
    receipt.sample_quiescent = dartplant_hook_handle_is_idle(handle);
    // Report raw immutable availability independently from capability-checked
    // proof promotion. The owner/name lookup cannot turn an unsupported or
    // absent snapshot into a verified empty handler table.
    const auto& index = dartplant::RuntimeIsolateGroup(runtime).live_snapshot_index;
    const dartplant::LiveFunctionExceptionSnapshot* metadata = nullptr;
    bool ambiguous_metadata = false;
    if (index) {
        for (const auto& candidate : index->live_function_exceptions) {
            if (candidate.runtime_generation != owner.runtime_generation ||
                candidate.engine_incarnation_epoch != owner.engine_incarnation_epoch ||
                candidate.isolate_group_incarnation_epoch !=
                    owner.isolate_group_incarnation_epoch ||
                candidate.runtime_image_id != owner.image_id ||
                candidate.runtime_image_incarnation_epoch != owner.image_incarnation_epoch ||
                candidate.library_uri != first->record.library_uri ||
                candidate.class_name != first->record.class_name ||
                candidate.function_name != first->record.function_name)
                continue;
            if (metadata) ambiguous_metadata = true;
            metadata = &candidate;
        }
    }
    receipt.exception_metadata = DARTPLANT_EXCEPTION_METADATA_UNAVAILABLE;
    if (ambiguous_metadata) {
        receipt.exception_metadata = DARTPLANT_EXCEPTION_METADATA_AMBIGUOUS;
    } else if (metadata) {
        switch (metadata->metadata.state) {
        case dartplant::ExceptionMetadataState::kUnavailable:
            break;
        case dartplant::ExceptionMetadataState::kValidEmpty:
            receipt.exception_metadata = DARTPLANT_EXCEPTION_METADATA_VALID_EMPTY;
            break;
        case dartplant::ExceptionMetadataState::kValid:
            receipt.exception_metadata = DARTPLANT_EXCEPTION_METADATA_VALID;
            break;
        case dartplant::ExceptionMetadataState::kUnsupported:
            receipt.exception_metadata = DARTPLANT_EXCEPTION_METADATA_UNSUPPORTED;
            break;
        case dartplant::ExceptionMetadataState::kMalformed:
            receipt.exception_metadata = DARTPLANT_EXCEPTION_METADATA_MALFORMED;
            break;
        }
    }
    receipt.proven_proofs = DARTPLANT_FUNCTION_PROOF_OWNER;
    bool retained = true;
    bool synchronous = true;
    // Pairing is a per-Invocation token proof. HookRecord/bridge quiescence is
    // a separate lifetime condition and can lag behind the final token close.
    bool paired = true;
    bool graph_closed = true;
    bool native_roots = !ambiguous_metadata;
    bool graphs_match_native_roots = !ambiguous_metadata;
    for (const auto* listener : handle->listeners) {
        const auto& function = *listener->record->requested_method->function;
        retained &= function.source == dartplant::DartFunctionSource::kLiveVm &&
                    function.live_observation_receipt && !function.code_target->IsShared();
        synchronous &= !function.is_suspendable;
        const auto entries_before = listener->record->entry_hits.load(std::memory_order_acquire);
        const auto pairing = listener->record->invocation_pairing.Read();
        const auto entries_after = listener->record->entry_hits.load(std::memory_order_acquire);
        const auto terminal =
            pairing.returned + pairing.skipped + pairing.unwound + pairing.abandoned;
        paired &= entries_before == entries_after && pairing.started == entries_after &&
                  terminal == pairing.started && pairing.Verified();
        const auto& method = *listener->record->requested_method;
        const auto& graph = listener->hook->exit_inventory;
        graph_closed &= graph.graph_closed;
        const bool current = NativeExceptionMetadataCurrent(runtime, method);
        native_roots &= current;
        if (!current) {
            graphs_match_native_roots = false;
            continue;
        }
        const auto start = dartplant::MethodTarget(&method);
        const auto size = dartplant::MethodCodeSize(&method);
        const auto& metadata = *method.native_exception_metadata;
        bool roots_in_range =
            start >= metadata.payload_start && start - metadata.payload_start <= UINT32_MAX;
        const auto offset = start - metadata.payload_start;
        const auto& handlers = metadata.metadata.handler_roots;
        bool roots_match = graph.root_offsets.size() == handlers.size() + 1 &&
                           !graph.root_offsets.empty() && graph.root_offsets.front() == 0;
        // Native metadata roots are already sorted and deduplicated. Compare
        // without allocating across this C diagnostic boundary.
        for (size_t i = 0; i < handlers.size(); ++i) {
            const auto root = handlers[i];
            if (!roots_in_range || root <= offset || root - offset >= size) {
                roots_in_range = false;
                break;
            }
            roots_match &=
                i + 1 < graph.root_offsets.size() && graph.root_offsets[i + 1] == root - offset;
        }
        native_roots &= roots_in_range;
        graphs_match_native_roots &= roots_in_range && roots_match && graph.graph_closed &&
                                     graph.code_start == start && graph.code_size == size;
    }
    receipt.supplied_root_graph_closed = graph_closed;
    if (retained) receipt.proven_proofs |= DARTPLANT_FUNCTION_PROOF_RETAINED_IDENTITY;
    if (entries.all_entries_covered && !handle->removed)
        receipt.proven_proofs |= DARTPLANT_FUNCTION_PROOF_ENTRY_FAMILY;
    if (request->operations == DARTPLANT_FUNCTION_OBSERVE)
        receipt.not_applicable_proofs |= DARTPLANT_FUNCTION_PROOF_OPERATION_ABI;
    if (synchronous) {
        receipt.not_applicable_proofs |= DARTPLANT_FUNCTION_PROOF_CONTINUATION;
        if (paired) receipt.proven_proofs |= DARTPLANT_FUNCTION_PROOF_INVOCATION_PAIRING;
    }
    if (native_roots)
        receipt.proven_proofs |=
            DARTPLANT_FUNCTION_PROOF_CODE_RANGE | DARTPLANT_FUNCTION_PROOF_HANDLER_ROOTS;
    // A graph over one supplied entry is not the complete Function root set.
    // Reused physical hooks must match the exact current native root inventory;
    // adding native metadata later cannot upgrade an older, narrower graph.
    if (native_roots && graphs_match_native_roots && entries.all_entries_covered &&
        !handle->removed)
        receipt.proven_proofs |=
            DARTPLANT_FUNCTION_PROOF_ENTRY_ROOTS | DARTPLANT_FUNCTION_PROOF_EXIT_INVENTORY;
    // Handler roots describe the in-body CFG. They do not prove that every
    // exceptional escape is paired through the runtime unwind bridge. Keep
    // that independent obligation blocked until its complete receipt exists.
    receipt.blocked_proofs =
        receipt.required_proofs & ~(receipt.proven_proofs | receipt.not_applicable_proofs);
    receipt.complete = receipt.blocked_proofs == 0;
    *out = receipt;
    return DARTPLANT_OK;
}

namespace {

const dartplant::DartPlantListenerRecord* TargetRecord(const DartPlantHookHandle* handle,
                                                       size_t target) {
    if (!handle || handle->listeners.empty() || !handle->dispatch_members.empty()) return nullptr;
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
    if (handle && !handle->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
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
    if (handle && !handle->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
    const auto* record = TargetRecord(handle, target);
    if (!record || !out || index >= record->return_count) return DARTPLANT_INVALID_ARGUMENT;
    const auto& site = record->returns[index];
    *out = {site.pc.load(), site.hits.load()};
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_handle_get_observed_caller(
    const DartPlantHookHandle* handle, size_t target, size_t index, DartPlantSiteHits* out) {
    if (handle && !handle->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
    const auto* record = TargetRecord(handle, target);
    if (!record || !out || index >= std::size(record->callers)) return DARTPLANT_INVALID_ARGUMENT;
    const auto& site = record->callers[index];
    *out = {site.pc.load(), site.hits.load()};
    return out->pc ? DARTPLANT_OK : DARTPLANT_INVALID_ARGUMENT;
}

extern "C" DartPlantStatus dartplant_runtime_resolve_observed_caller(
    DartPlantRuntime* runtime, const DartPlantHookHandle* handle, size_t target, size_t index,
    DartPlantCallerIdentity* out) {
    if (handle && !handle->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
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
        (parent.coverage.physical_target_count != 1 && site.kind != DARTPLANT_SITE_DIRECT &&
         site.kind != DARTPLANT_SITE_DYNAMIC && site.kind != DARTPLANT_SITE_DISPATCH))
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
        uint32_t matched = 0;
        for (uint32_t i = 0; i < DARTPLANT_ENTRY_KIND_COUNT; ++i)
            if ((parent.coverage.proven_entry_mask & (1u << i)) &&
                dartplant::MethodTarget(parent.entries[i].get()) == target)
                matched |= 1u << i;
        if (!matched) return conflict();
        if (site.kind == DARTPLANT_SITE_DIRECT) {
            // A direct site reaches one physical entry, rather than every entry
            // exposed by the Function. Preserve every proven kind at that address.
            result.requested_entry_mask = matched;
            result.proven_entry_mask = matched;
            result.physical_target_count = 1;
            result.evidence_mask &=
                ~(DARTPLANT_RELATION_LIVE_ENTRY | DARTPLANT_RELATION_ARTIFACT_ENTRY);
            for (uint32_t i = 0; i < DARTPLANT_ENTRY_KIND_COUNT; ++i) {
                if (!(matched & (1u << i))) continue;
                const auto* entry = parent.entries[i].get();
                if (entry->function->source == dartplant::DartFunctionSource::kLiveVm)
                    result.evidence_mask |= DARTPLANT_RELATION_LIVE_ENTRY;
                if (dartplant::IsArtifactRuntimeMethod(entry))
                    result.evidence_mask |= DARTPLANT_RELATION_ARTIFACT_ENTRY;
            }
        }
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
            result.evidence_mask & ~entry_evidence, nullptr});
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

constexpr uint32_t kDiscoveryMaxDirectoryEntries = 262144;
constexpr uint32_t kDiscoveryMaxCallers = 65536;
constexpr uint32_t kDiscoveryMaxCodeBytes = 256u * 1024u * 1024u;
constexpr uint32_t kDiscoveryMaxRelations = 65536;

bool FunctionHasOwner(const dartplant::SnapshotFunction& fn,
                      const dartplant::DartRuntimeOwnerIdentity& owner) {
    return fn.live && fn.runtime_generation == owner.runtime_generation &&
           fn.engine_incarnation_epoch == owner.engine_incarnation_epoch &&
           fn.isolate_group_incarnation_epoch == owner.isolate_group_incarnation_epoch &&
           fn.runtime_image_id == owner.image_id &&
           fn.runtime_image_incarnation_epoch == owner.image_incarnation_epoch;
}

bool SameCallerFamily(const dartplant::LiveCallerBinding& a,
                      const dartplant::LiveCallerBinding& b) {
    return a.owner == b.owner && a.start == b.start && a.size == b.size &&
           a.owner_class_id == b.owner_class_id &&
           a.owner_function_index == b.owner_function_index && a.library_uri == b.library_uri &&
           a.class_name == b.class_name && a.function_name == b.function_name &&
           a.signature == b.signature;
}

struct CallerCandidate {
    dartplant::LiveCallerBinding identity;
    uintptr_t range_end = 0;
    bool shared = false;
    bool unsupported = false;
    std::vector<const dartplant::SnapshotFunction*> records;
};

// First inspect every directory record, including records excluded from the
// executable scan. Otherwise a budget or unsupported entry could hide a
// second logical Function owning an overlapping caller body.
DartPlantStatus CollectCallerCandidates(DartPlantRuntime* runtime,
                                        const dartplant::DartRuntimeOwnerIdentity& owner,
                                        std::vector<CallerCandidate>* out) {
    const auto& group = dartplant::RuntimeIsolateGroup(runtime);
    const auto* image = group.image_set.FindById(owner.image_id);
    if (!image || !image->IsActive() || image->OwnerIdentity() != owner)
        return DARTPLANT_RUNTIME_NOT_READY;
    if (!image->live_entry_count || !group.live_snapshot_index) return DARTPLANT_METHOD_NOT_FOUND;
    const auto& functions = group.live_snapshot_index->functions;
    if (functions.size() > kDiscoveryMaxDirectoryEntries) return DARTPLANT_UNSUPPORTED_ABI;
    std::map<uintptr_t, CallerCandidate> grouped;
    std::map<std::pair<uint32_t, uint32_t>, uintptr_t> bodies_by_slot;
    for (const auto& fn : functions) {
        if (!FunctionHasOwner(fn, owner)) continue;
        if (!fn.code_payload_start || fn.code_payload_start % 4 ||
            fn.code_instructions_length < 4 || fn.code_instructions_length % 4 ||
            !image->ContainsRuntimeRange(fn.code_payload_start, fn.code_instructions_length))
            return DARTPLANT_ADDRESS_OUTSIDE_EXECUTABLE;
        dartplant::LiveCallerBinding identity{};
        identity.owner = owner;
        identity.start = fn.code_payload_start;
        identity.size = fn.code_instructions_length;
        identity.owner_class_id = fn.owner_class_id;
        identity.owner_function_index = fn.owner_function_index;
        identity.library_uri = fn.library_uri;
        identity.class_name = fn.class_name;
        identity.function_name = fn.function_name;
        identity.signature = fn.signature;
        const auto [it, inserted] = grouped.try_emplace(identity.start);
        auto& candidate = it->second;
        if (inserted) candidate.identity = identity;
        if (!SameCallerFamily(candidate.identity, identity)) candidate.shared = true;
        candidate.range_end = std::max(candidate.range_end, identity.start + identity.size);
        candidate.shared |= fn.entry_alias_count > 1 || fn.physical_entry_alias_count > 1 ||
                            fn.code_identity_proof == DARTPLANT_CODE_IDENTITY_SHARED;
        candidate.unsupported |= !fn.code_owner_matches_function || fn.entry_alias_count == 0 ||
                                 fn.library_uri.empty() || fn.function_name.empty() ||
                                 fn.library_uri.size() >= DARTPLANT_LIVE_VM_LIBRARY_URI_MAX ||
                                 fn.class_name.size() >= DARTPLANT_LIVE_VM_CLASS_NAME_MAX ||
                                 fn.function_name.size() >= DARTPLANT_LIVE_VM_FUNCTION_NAME_MAX;
        const auto kind = static_cast<uint32_t>(fn.entry_kind);
        if (kind >= DARTPLANT_ENTRY_KIND_COUNT || fn.runtime_entry < identity.start ||
            fn.runtime_entry - identity.start > identity.size - 4 || fn.runtime_entry % 4) {
            candidate.unsupported = true;
        } else {
            const uint32_t bit = 1u << kind;
            if (candidate.identity.entry_mask & bit) candidate.shared = true;
            candidate.identity.entry_mask |= bit;
            candidate.identity.entries[kind] = fn.runtime_entry;
        }
        candidate.records.push_back(&fn);
        const auto [slot, new_slot] = bodies_by_slot.try_emplace(
            std::make_pair(fn.owner_class_id, fn.owner_function_index), identity.start);
        if (!new_slot && slot->second != identity.start) {
            // One stable owner/class/function slot cannot independently
            // authorize two Code bodies. Keep both out of positive proofs.
            candidate.shared = true;
            grouped.at(slot->second).shared = true;
        }
    }
    out->clear();
    out->reserve(grouped.size());
    size_t active = 0;
    for (auto& [start, candidate] : grouped) {
        if (!out->empty() && start < (*out)[active].range_end) {
            candidate.shared = true;
            (*out)[active].shared = true;
        }
        if (out->empty() || candidate.range_end > (*out)[active].range_end) active = out->size();
        out->push_back(std::move(candidate));
    }
    return DARTPLANT_OK;
}

bool LiveCallerCurrent(DartPlantRuntime* runtime, const dartplant::LiveCallerBinding& caller) {
    try {
        std::vector<CallerCandidate> candidates;
        if (CollectCallerCandidates(runtime, caller.owner, &candidates) != DARTPLANT_OK)
            return false;
        for (const auto& candidate : candidates) {
            if (candidate.identity.start != caller.start) continue;
            if (candidate.shared || candidate.unsupported ||
                !SameCallerFamily(candidate.identity, caller) ||
                candidate.identity.entry_mask != caller.entry_mask ||
                candidate.identity.entries != caller.entries)
                return false;
            uint32_t instruction = 0;
            if (caller.call_pc < caller.start || caller.call_pc - caller.start > caller.size - 4)
                return false;
            std::vector<uint8_t> bytes;
            if (!dartplant::ReadCodeWithManagedPatches(reinterpret_cast<const void*>(caller.start),
                                                       caller.size, &bytes))
                return false;
            std::memcpy(&instruction, bytes.data() + caller.call_pc - caller.start, 4);
            if (caller.observed_dispatch)
                return instruction == caller.instruction &&
                       (instruction & 0xfffffc1f) == 0xd63f0000;
            return instruction == caller.instruction && instruction >> 26 == 0x25 &&
                   caller.call_pc + (static_cast<int32_t>(instruction << 6) >> 4) ==
                       caller.target_entry;
        }
    } catch (...) {
        return false;
    }
    return false;
}

void FillDiscoveredCaller(const dartplant::LiveCallerBinding& caller,
                          DartPlantCallerIdentity* out) {
    *out = {};
    out->struct_size = sizeof(*out);
    out->observed.pc = caller.call_pc + 4;
    out->runtime_generation = caller.owner.runtime_generation;
    out->engine_incarnation_epoch = caller.owner.engine_incarnation_epoch;
    out->isolate_group_incarnation_epoch = caller.owner.isolate_group_incarnation_epoch;
    out->image_id = caller.owner.image_id;
    out->image_incarnation_epoch = caller.owner.image_incarnation_epoch;
    out->call_offset = static_cast<uint32_t>(caller.call_pc - caller.start);
    std::memcpy(out->library_uri, caller.library_uri.data(), caller.library_uri.size());
    std::memcpy(out->class_name, caller.class_name.data(), caller.class_name.size());
    std::memcpy(out->function_name, caller.function_name.data(), caller.function_name.size());
}

bool InstanceFunctionCurrent(DartPlantRuntime* runtime, const DartPlantMethod& method,
                             dartplant::LiveCallerBinding* identity) {
    if (!ValidMethod(runtime, &method)) return false;
    const auto& fn = *method.function;
    const auto* profile = dartplant::FindRuntimeProfileByVersion(fn.runtime_profile_version);
    const auto payload = fn.code_target->Payload();
    if (fn.source != dartplant::DartFunctionSource::kLiveVm || !fn.live_observation_receipt ||
        fn.is_suspendable || fn.closure_call_entry_only || !profile ||
        fn.function_kind != profile->function_kind.regular || fn.code_target->IsShared() ||
        !payload || !payload->HasExactIdentity() || payload->owner != fn.owner ||
        fn.code_target->owner != fn.owner)
        return false;
    std::vector<CallerCandidate> candidates;
    if (CollectCallerCandidates(runtime, fn.owner, &candidates) != DARTPLANT_OK) return false;
    const CallerCandidate* selected = nullptr;
    for (const auto& candidate : candidates) {
        if (candidate.identity.start != payload->start) continue;
        if (candidate.shared || candidate.unsupported ||
            candidate.identity.size != payload->instructions_length ||
            candidate.identity.library_uri != method.record.library_uri ||
            candidate.identity.class_name != method.record.class_name ||
            candidate.identity.function_name != method.record.function_name ||
            candidate.identity.signature != method.record.signature)
            return false;
        selected = &candidate;
    }
    const auto kind = static_cast<uint32_t>(method.record.entry_kind);
    if (!selected || kind >= DARTPLANT_ENTRY_KIND_COUNT ||
        !(selected->identity.entry_mask & (1u << kind)) ||
        selected->identity.entries[kind] != dartplant::MethodTarget(&method))
        return false;
    // A distinct monomorphic entry executes a receiver guard before the body;
    // a miss is not evidence that this Function was invoked.
    if (kind >= DARTPLANT_ENTRY_MONOMORPHIC) {
        bool normal_alias = false;
        for (uint32_t normal = 0; normal < DARTPLANT_ENTRY_MONOMORPHIC; ++normal)
            normal_alias |= (selected->identity.entry_mask & (1u << normal)) &&
                            selected->identity.entries[normal] == selected->identity.entries[kind];
        if (!normal_alias) return false;
    }
    const auto& index = *dartplant::RuntimeIsolateGroup(runtime).live_snapshot_index;
    const auto* semantic = index.FindLiveFunctionSemanticSnapshot(
        fn.owner.image_id, method.record.library_uri, method.record.class_name,
        method.record.function_name);
    if (!semantic || semantic->signature.struct_size < sizeof(semantic->signature) ||
        !dartplant::LiveFunctionSemanticMatchesOwner(*semantic, fn.owner) ||
        semantic->owner_class_id != selected->identity.owner_class_id ||
        semantic->owner_function_index != selected->identity.owner_function_index ||
        !dartplant::ResolveLiveFunctionSemanticProfile(*semantic) ||
        (!index.function_type_abi_key.empty() &&
         semantic->function_type_abi_key != index.function_type_abi_key) ||
        semantic->signature.implicit_parameter_count != 1 ||
        semantic->signature.parameter_count == 0 || semantic->parameters.empty() ||
        semantic->parameters[0].struct_size < sizeof(DartPlantDartParameterInfo) ||
        semantic->parameters[0].index != 0 ||
        semantic->parameters[0].kind != DARTPLANT_DART_PARAMETER_IMPLICIT)
        return false;
    std::vector<uint8_t> bytes;
    if (!dartplant::ReadCodeWithManagedPatches(reinterpret_cast<const void*>(payload->start),
                                               payload->instructions_length, &bytes))
        return false;
    for (const auto* record : selected->records) {
        if (record->function_kind != profile->function_kind.regular || record->is_suspendable ||
            record->closure_call_entry_only)
            return false;
        if (!record->fingerprint.empty()) {
            const size_t offset = record->runtime_entry - payload->start;
            if (!record->code_size || record->code_size > bytes.size() - offset ||
                dartplant::FingerprintCode(bytes.data() + offset, record->code_size) !=
                    record->fingerprint)
                return false;
        }
    }
    if (identity) *identity = selected->identity;
    return true;
}

bool DispatchMemberCurrent(DartPlantRuntime* runtime,
                           const dartplant::DispatchTargetMemberBinding& member) {
    if (!member.method || !member.site || !member.expected_type || !member.site->live_caller ||
        !member.site->live_caller->observed_dispatch || !member.relation.receiver.exact_match ||
        !ExpectedTypeRootCurrent(member))
        return false;
    dartplant::LiveCallerBinding target;
    if (!InstanceFunctionCurrent(runtime, *member.method, &target) ||
        !SameCallerFamily(target, member.target_identity) ||
        target.entry_mask != member.target_identity.entry_mask ||
        target.entries != member.target_identity.entries ||
        !LiveCallerCurrent(runtime, *member.site->live_caller) ||
        member.site->owner != member.method->function->owner ||
        dartplant::FingerprintCodeWithManagedPatches(
            reinterpret_cast<const void*>(member.site->start), member.site->size) !=
            member.site->fingerprint ||
        dartplant::FingerprintCodeWithManagedPatches(reinterpret_cast<const void*>(target.start),
                                                     target.size) != member.target_fingerprint)
        return false;
    return true;
}

DartPlantCallSite DiscoveredSiteDescriptor(const DartPlantCallRelationSet& set,
                                           const DartPlantCallRelationSet::Relation& relation,
                                           const dartplant::RuntimeImage& image) {
    return {
        .struct_size = sizeof(DartPlantCallSite),
        .kind = DARTPLANT_SITE_DIRECT,
        .build_id = set.build_id.c_str(),
        .snapshot_hash = set.snapshot_hash.c_str(),
        .caller = relation.caller.function_name.c_str(),
        .caller_va = image.RuntimeAddressToElfVa(relation.caller.start).value_or(0),
        .caller_size = relation.caller.size,
        .fingerprint = relation.fingerprint.c_str(),
        .offset = relation.receipt.caller.call_offset,
        .target_va = image.RuntimeAddressToElfVa(relation.receipt.target_entry).value_or(0),
    };
}

}  // namespace

extern "C" DartPlantStatus dartplant_runtime_capture_dispatch_relation(
    DartPlantRuntime* runtime, DartPlantInvocation* invocation, uint32_t receiver_argument_index,
    const DartPlantObjectHandle* expected_type, DartPlantDispatchRelationProof** out_proof) {
    if (out_proof) *out_proof = nullptr;
    if (!runtime || !invocation || !expected_type || !out_proof) return DARTPLANT_INVALID_ARGUMENT;
    if (invocation->phase != DARTPLANT_INVOCATION_ENTER) return DARTPLANT_INVALID_INVOCATION_PHASE;
    if (receiver_argument_index != 0 || invocation->entry_context_tainted ||
        !invocation->entry_thread || invocation->entry_return_pc < 4 ||
        invocation->entry_return_pc % 4)
        return DARTPLANT_UNSUPPORTED_ABI;
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
    std::lock_guard lock(runtime->mutex);
    try {
        const auto* method = invocation->requested_method;
        if (!method || !ValidMethod(runtime, method) ||
            invocation->runtime_generation != runtime->generation ||
            invocation->expected_runtime_generation != method->expected_runtime_generation)
            return DARTPLANT_RUNTIME_NOT_READY;
        if (invocation->identity_ambiguous || method->function->code_target->IsShared())
            return DARTPLANT_SHARED_CODE_ENTRY;
        dartplant::LiveCallerBinding target;
        if (!InstanceFunctionCurrent(runtime, *method, &target)) return DARTPLANT_UNSUPPORTED_ABI;
        const auto* image =
            dartplant::RuntimeIsolateGroup(runtime).image_set.FindById(target.owner.image_id);
        const uintptr_t call_pc = invocation->entry_return_pc - 4;
        if (!image || !image->ContainsRuntimeRange(call_pc, 4))
            return DARTPLANT_ADDRESS_OUTSIDE_EXECUTABLE;
        std::vector<CallerCandidate> candidates;
        auto status = CollectCallerCandidates(runtime, target.owner, &candidates);
        if (status != DARTPLANT_OK) return status;
        const CallerCandidate* caller = nullptr;
        for (const auto& candidate : candidates) {
            if (call_pc < candidate.identity.start ||
                call_pc - candidate.identity.start >= candidate.identity.size)
                continue;
            if (caller || candidate.shared) return DARTPLANT_SHARED_CODE_ENTRY;
            if (candidate.unsupported) return DARTPLANT_UNSUPPORTED_ABI;
            caller = &candidate;
        }
        if (!caller) return DARTPLANT_METHOD_NOT_FOUND;
        std::vector<uint8_t> bytes;
        if (!dartplant::ReadCodeWithManagedPatches(
                reinterpret_cast<const void*>(caller->identity.start), caller->identity.size,
                &bytes))
            return DARTPLANT_FINGERPRINT_MISMATCH;
        for (const auto* record : caller->records) {
            if (record->fingerprint.empty()) continue;
            const size_t offset = record->runtime_entry - caller->identity.start;
            if (!record->code_size || record->code_size > bytes.size() - offset ||
                dartplant::FingerprintCode(bytes.data() + offset, record->code_size) !=
                    record->fingerprint)
                return DARTPLANT_FINGERPRINT_MISMATCH;
        }
        uint32_t instruction = 0;
        std::memcpy(&instruction, bytes.data() + call_pc - caller->identity.start, 4);
        if ((instruction & 0xfffffc1f) != 0xd63f0000) return DARTPLANT_UNSUPPORTED_ABI;
        DartPlantReceiverTypeProof receiver{};
        receiver.struct_size = sizeof(receiver);
        status =
            dartplant_runtime_prove_receiver_type(runtime, invocation, 0, expected_type, &receiver);
        if (status != DARTPLANT_OK) return status;
        if (!receiver.exact_match) return DARTPLANT_UNSUPPORTED_ABI;
        DartPlantObjectHandle* retained = nullptr;
        status = dartplant::VmAdapterCloneStrongHandle(expected_type, invocation->entry_thread,
                                                       &retained);
        if (status != DARTPLANT_OK) return status;
        std::shared_ptr<DartPlantObjectHandle> expected_root(
            retained, dartplant::VmAdapterReleaseOwnedHandle);
        auto member = std::make_shared<dartplant::DispatchTargetMemberBinding>();
        member->expected_type = std::move(expected_root);
        member->method = std::make_shared<DartPlantMethod>(*method);
        member->target_identity = target;
        member->target_fingerprint = dartplant::FingerprintCodeWithManagedPatches(
            reinterpret_cast<const void*>(target.start), target.size);
        auto live_caller = std::make_shared<dartplant::LiveCallerBinding>(caller->identity);
        live_caller->call_pc = call_pc;
        live_caller->target_entry = dartplant::MethodTarget(method);
        live_caller->instruction = instruction;
        live_caller->observed_dispatch = true;
        const uint32_t evidence =
            DARTPLANT_RELATION_CURRENT_OWNER | DARTPLANT_RELATION_LIVE_ENTRY |
            DARTPLANT_RELATION_CALLER_IMAGE | DARTPLANT_RELATION_CALLER_RANGE |
            DARTPLANT_RELATION_CALLER_FINGERPRINT | DARTPLANT_RELATION_CALL_INSTRUCTION |
            DARTPLANT_RELATION_DISPATCH_FILTER | DARTPLANT_RELATION_CALLER_LIVE_IDENTITY |
            DARTPLANT_RELATION_CALLER_UNIQUE_CODE | DARTPLANT_RELATION_OBSERVED_FUNCTION_ENTRY |
            DARTPLANT_RELATION_NATIVE_EXACT_RECEIVER;
        member->site = std::make_shared<dartplant::BoundCallSite>(dartplant::BoundCallSite{
            DARTPLANT_SITE_DISPATCH, target.owner, live_caller->start, live_caller->size,
            dartplant::FingerprintCode(bytes.data(), bytes.size()), invocation->entry_return_pc,
            evidence, live_caller});
        auto& info = member->relation;
        info.struct_size = sizeof(info);
        info.receiver = receiver;
        FillDiscoveredCaller(*live_caller, &info.caller);
        info.caller.observed.hits = 1;
        info.caller_payload_start = live_caller->start;
        info.caller_payload_size = live_caller->size;
        info.call_instruction = instruction;
        info.entry_kind = method->record.entry_kind;
        info.target_entry = dartplant::MethodTarget(method);
        info.target_payload_start = target.start;
        info.target_payload_size = target.size;
        std::memcpy(info.target_library_uri, target.library_uri.data(), target.library_uri.size());
        std::memcpy(info.target_class_name, target.class_name.data(), target.class_name.size());
        std::memcpy(info.target_function_name, target.function_name.data(),
                    target.function_name.size());
        info.evidence_mask = evidence;
        if (member->target_fingerprint.empty() || !DispatchMemberCurrent(runtime, *member))
            return DARTPLANT_PROFILE_MISMATCH;
        auto proof = std::make_unique<DartPlantDispatchRelationProof>();
        proof->member = std::move(member);
        *out_proof = proof.release();
        dartplant::ClearLastError();
        return DARTPLANT_OK;
    } catch (...) {
        dartplant::SetLastError("dispatch relation allocation failed");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
}

extern "C" DartPlantStatus dartplant_dispatch_relation_proof_get_info(
    const DartPlantDispatchRelationProof* proof, DartPlantDispatchRelationInfo* out) {
    if (!proof || !proof->member || !out || out->struct_size < sizeof(*out))
        return DARTPLANT_INVALID_ARGUMENT;
    *out = proof->member->relation;
    return DARTPLANT_OK;
}

extern "C" void dartplant_release_dispatch_relation_proof(DartPlantDispatchRelationProof* proof) {
    delete proof;
}

extern "C" DartPlantStatus dartplant_runtime_build_dispatch_target_set(
    DartPlantRuntime* runtime, const DartPlantDispatchRelationProof* const* proofs, size_t count,
    DartPlantHookPlan** out) {
    if (out) *out = nullptr;
    if (!runtime || !proofs || !count || !out) return DARTPLANT_INVALID_ARGUMENT;
    if (count > kDiscoveryMaxRelations) return DARTPLANT_UNSUPPORTED_ABI;
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
    std::lock_guard lock(runtime->mutex);
    try {
        auto plan = std::make_unique<DartPlantHookPlan>();
        plan->dispatch_members.reserve(count);
        for (size_t index = 0; index < count; ++index) {
            if (!proofs[index] || !proofs[index]->member) return DARTPLANT_INVALID_ARGUMENT;
            const auto& observed = *proofs[index]->member;
            if (!DispatchMemberCurrent(runtime, observed)) return DARTPLANT_PROFILE_MISMATCH;
            auto member = std::make_shared<dartplant::DispatchTargetMemberBinding>(observed);
            size_t target_index = plan->dispatch_physical_target_count;
            for (const auto& earlier : plan->dispatch_members) {
                if (earlier->method->function->owner == member->method->function->owner &&
                    dartplant::MethodTarget(earlier->method.get()) ==
                        dartplant::MethodTarget(member->method.get())) {
                    if (!dartplant::SameLogicalFunctionIdentity(earlier->method->function->identity,
                                                                member->method->function->identity))
                        return DARTPLANT_SHARED_CODE_ENTRY;
                    target_index = earlier->physical_target_index;
                    break;
                }
            }
            if (target_index == plan->dispatch_physical_target_count)
                ++plan->dispatch_physical_target_count;
            member->physical_target_index = target_index;
            plan->dispatch_members.push_back(std::move(member));
        }
        *out = plan.release();
        dartplant::ClearLastError();
        return DARTPLANT_OK;
    } catch (...) {
        dartplant::SetLastError("dispatch target set allocation failed");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
}

extern "C" DartPlantStatus dartplant_hook_plan_get_dispatch_target_set_receipt(
    const DartPlantHookPlan* plan, DartPlantDispatchTargetSetReceipt* out) {
    if (!plan || !out || out->struct_size < sizeof(*out)) return DARTPLANT_INVALID_ARGUMENT;
    if (plan->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
    *out = {};
    out->struct_size = sizeof(*out);
    out->member_count = plan->dispatch_members.size();
    out->physical_target_count = plan->dispatch_physical_target_count;
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_plan_get_dispatch_target_member(
    const DartPlantHookPlan* plan, size_t index, DartPlantDispatchTargetMember* out) {
    if (!plan || !out || out->struct_size < sizeof(*out)) return DARTPLANT_INVALID_ARGUMENT;
    if (plan->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
    if (index >= plan->dispatch_members.size()) return DARTPLANT_INVALID_ARGUMENT;
    *out = {};
    out->struct_size = sizeof(*out);
    out->relation = plan->dispatch_members[index]->relation;
    out->physical_target_index = plan->dispatch_members[index]->physical_target_index;
    out->coverage = DARTPLANT_COVERAGE_PROVEN;
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_handle_get_dispatch_target_member(
    const DartPlantHookHandle* handle, size_t index, DartPlantDispatchTargetMember* out) {
    if (!handle || !out || out->struct_size < sizeof(*out)) return DARTPLANT_INVALID_ARGUMENT;
    if (handle->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
    if (index >= handle->dispatch_members.size()) return DARTPLANT_INVALID_ARGUMENT;
    const auto& member = *handle->dispatch_members[index];
    *out = {};
    out->struct_size = sizeof(*out);
    out->relation = member.relation;
    out->physical_target_index = member.physical_target_index;
    out->coverage = member.method->function->code_target->IsShared() ? DARTPLANT_COVERAGE_AMBIGUOUS
                                                                     : DARTPLANT_COVERAGE_PROVEN;
    for (size_t listener_index = 0; listener_index < handle->listeners.size(); ++listener_index) {
        if (handle->dispatch_member_indices[listener_index] != index) continue;
        const auto* listener = handle->listeners[listener_index];
        if (out->coverage != DARTPLANT_COVERAGE_AMBIGUOUS && !handle->removed &&
            handle->admission && handle->admission->load(std::memory_order_acquire) &&
            dartplant_listener_is_active(listener))
            out->coverage = DARTPLANT_COVERAGE_HOOKED;
        out->entries += listener->record->entry_hits.load(std::memory_order_relaxed);
        out->leaves += listener->record->leave_count.load(std::memory_order_relaxed);
        out->unwinds += listener->record->exception_count.load(std::memory_order_relaxed);
    }
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_hook_handle_get_dispatch_target_set_receipt(
    const DartPlantHookHandle* handle, DartPlantDispatchTargetSetReceipt* out) {
    if (!handle || !out || out->struct_size < sizeof(*out)) return DARTPLANT_INVALID_ARGUMENT;
    if (handle->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
    *out = {};
    out->struct_size = sizeof(*out);
    out->member_count = handle->dispatch_members.size();
    out->physical_target_count = handle->dispatch_physical_target_count;
    out->admission_open =
        !handle->removed && handle->admission && handle->admission->load(std::memory_order_acquire);
    for (size_t index = 0; index < out->member_count; ++index) {
        DartPlantDispatchTargetMember member{};
        member.struct_size = sizeof(member);
        const auto status =
            dartplant_hook_handle_get_dispatch_target_member(handle, index, &member);
        if (status != DARTPLANT_OK) return status;
        out->installed_members += member.coverage == DARTPLANT_COVERAGE_HOOKED;
    }
    return DARTPLANT_OK;
}

namespace dartplant {
bool InvocationMatchesDispatchMember(DartPlantInvocation* invocation,
                                     const DispatchTargetMemberBinding& member) {
    if (!invocation || invocation->phase != DARTPLANT_INVOCATION_ENTER ||
        invocation->entry_context_tainted || invocation->identity_ambiguous ||
        !invocation->requested_method || !invocation->requested_method->function ||
        !member.method || !member.method->function || !member.site || !member.expected_type ||
        invocation->entry_return_pc != member.site->return_pc ||
        invocation->requested_method->function->owner != member.method->function->owner ||
        !SameLogicalFunctionIdentity(invocation->requested_method->function->identity,
                                     member.method->function->identity) ||
        !invocation->runtime_generation ||
        invocation->expected_runtime_generation !=
            invocation->runtime_generation->load(std::memory_order_acquire) ||
        !invocation->code_target || invocation->code_target->IsShared() ||
        !invocation->generated_vm_bridge_active || !invocation->vm_scope_entered ||
        !invocation->generated_root_lease || !invocation->vm_adapter)
        return false;
    const auto* parameters = InvocationParameters(invocation);
    if (!parameters || parameters->empty() || (*parameters)[0].location.count != 1 ||
        (*parameters)[0].representation != abi::DartAbiRepresentation::kTagged)
        return false;
    const auto& location = (*parameters)[0].location.locations[0];
    const auto root =
        std::find_if(invocation->generated_root_accesses.begin(),
                     invocation->generated_root_accesses.end(), [&location](const auto& access) {
                         return !access.is_result && access.location == location;
                     });
    if (root == invocation->generated_root_accesses.end()) return false;
    DartPlantReceiverTypeInfo receiver{};
    receiver.struct_size = sizeof(receiver);
    return VmAdapterProveReceiverType(invocation->vm_adapter, invocation->generated_root_lease,
                                      root->root_index, member.expected_type.get(),
                                      &receiver) == DARTPLANT_OK &&
           receiver.exact_match;
}
}  // namespace dartplant

extern "C" DartPlantStatus dartplant_runtime_discover_direct_callers(
    DartPlantRuntime* runtime, const DartPlantHookPlan* parent,
    const DartPlantCallDiscoveryOptions* options, DartPlantCallRelationSet** out_set) {
    if (out_set) *out_set = nullptr;
    if (parent && !parent->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
    if (!runtime || !parent || !parent->method || !parent->method->function || parent->site ||
        !out_set || (options && options->struct_size < sizeof(*options)))
        return DARTPLANT_INVALID_ARGUMENT;
    const uint32_t max_callers = options && options->max_callers ? options->max_callers : 16384;
    const uint32_t max_bytes =
        options && options->max_code_bytes ? options->max_code_bytes : 64u * 1024u * 1024u;
    const uint32_t max_relations =
        options && options->max_relations ? options->max_relations : 4096;
    if (max_callers > kDiscoveryMaxCallers || max_bytes > kDiscoveryMaxCodeBytes ||
        max_relations > kDiscoveryMaxRelations)
        return DARTPLANT_INVALID_ARGUMENT;
    try {
        auto operation = dartplant::AcquireRuntimeOperation(runtime);
        if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
        std::lock_guard lock(runtime->mutex);
        DartPlantCallRelationDiagnostics diagnostics{};
        if (CheckPlanEntries(runtime, *parent, diagnostics) != DARTPLANT_OK)
            return diagnostics.status;
        if (parent->method->function->is_suspendable) return DARTPLANT_UNSUPPORTED_ABI;
        const auto& owner = parent->method->function->owner;
        std::vector<CallerCandidate> candidates;
        const auto status = CollectCallerCandidates(runtime, owner, &candidates);
        if (status != DARTPLANT_OK) return status;
        if (candidates.size() > max_callers) return DARTPLANT_UNSUPPORTED_ABI;
        const auto* image =
            dartplant::RuntimeIsolateGroup(runtime).image_set.FindById(owner.image_id);
        auto set = std::make_unique<DartPlantCallRelationSet>();
        set->parent = *parent;
        set->build_id = image->snapshot.module_build_id;
        set->snapshot_hash = image->snapshot.snapshot_hash;
        auto& receipt = set->receipt;
        receipt.struct_size = sizeof(receipt);
        receipt.runtime_generation = owner.runtime_generation;
        receipt.engine_incarnation_epoch = owner.engine_incarnation_epoch;
        receipt.isolate_group_incarnation_epoch = owner.isolate_group_incarnation_epoch;
        receipt.image_id = owner.image_id;
        receipt.image_incarnation_epoch = owner.image_incarnation_epoch;
        receipt.candidate_callers = static_cast<uint32_t>(candidates.size());
        for (const auto& candidate : candidates) {
            if (candidate.shared) {
                ++receipt.shared_callers;
                continue;
            }
            const auto& caller = candidate.identity;
            std::vector<uint32_t> roots;
            for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_MONOMORPHIC; ++kind)
                if (caller.entry_mask & (1u << kind))
                    roots.push_back(static_cast<uint32_t>(caller.entries[kind] - caller.start));
            if (candidate.unsupported || roots.empty()) {
                ++receipt.unsupported_callers;
                continue;
            }
            if (caller.size > max_bytes - receipt.scanned_bytes) return DARTPLANT_UNSUPPORTED_ABI;
            receipt.scanned_bytes += caller.size;
            std::vector<uint8_t> bytes;
            if (!dartplant::ReadCodeWithManagedPatches(reinterpret_cast<const void*>(caller.start),
                                                       caller.size, &bytes))
                return DARTPLANT_FINGERPRINT_MISMATCH;
            for (const auto* record : candidate.records) {
                if (record->fingerprint.empty()) continue;
                const size_t offset = record->runtime_entry - caller.start;
                if (!record->code_size || record->code_size > bytes.size() - offset ||
                    dartplant::FingerprintCode(bytes.data() + offset, record->code_size) !=
                        record->fingerprint)
                    return DARTPLANT_FINGERPRINT_MISMATCH;
            }
            std::vector<uintptr_t> calls;
            if (!dartplant::CollectReachableArm64DirectCalls(bytes.data(), bytes.size(),
                                                             caller.start, &calls, roots)) {
                ++receipt.unsupported_callers;
                continue;
            }
            // The static call table uses a post-BL PC (CodeSize), while the
            // relation records both the instruction PC and that return PC.
            // This path needs no precompiler-only static call table field.
            ++receipt.scanned_callers;
            receipt.direct_calls += static_cast<uint32_t>(calls.size());
            const auto fingerprint = dartplant::FingerprintCode(bytes.data(), bytes.size());
            for (const auto pc : calls) {
                uint32_t instruction = 0;
                std::memcpy(&instruction, bytes.data() + (pc - caller.start), 4);
                const uintptr_t target = pc + (static_cast<int32_t>(instruction << 6) >> 4);
                uint32_t matched = 0;
                for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind)
                    if ((parent->coverage.proven_entry_mask & (1u << kind)) &&
                        dartplant::MethodTarget(parent->entries[kind].get()) == target)
                        matched |= 1u << kind;
                if (!matched) continue;
                uint32_t actual = 0;
                std::memcpy(&actual, reinterpret_cast<const void*>(pc), 4);
                // A relocated/overwritten BL cannot authorize a physical
                // return-PC filter even if its pristine form is known.
                if (actual != instruction) return DARTPLANT_FINGERPRINT_MISMATCH;
                if (set->relations.size() >= max_relations) return DARTPLANT_UNSUPPORTED_ABI;
                DartPlantCallRelationSet::Relation relation{};
                relation.caller = caller;
                relation.caller.call_pc = pc;
                relation.caller.instruction = instruction;
                relation.caller.target_entry = target;
                relation.fingerprint = fingerprint;
                auto& found = relation.receipt;
                found.struct_size = sizeof(found);
                FillDiscoveredCaller(relation.caller, &found.caller);
                found.caller_payload_start = caller.start;
                found.caller_size = caller.size;
                found.call_pc = pc;
                found.target_entry = target;
                found.instruction = instruction;
                found.matched_entry_mask = matched;
                auto checked = diagnostics;
                const auto descriptor = DiscoveredSiteDescriptor(*set, relation, *image);
                if (!ValidSiteDescriptor(descriptor)) return DARTPLANT_PROFILE_MISMATCH;
                const auto check = CheckCallSite(runtime, *parent, descriptor, checked, nullptr);
                if (check != DARTPLANT_OK) return check;
                found.evidence_mask = checked.evidence_mask |
                                      DARTPLANT_RELATION_CALLER_LIVE_IDENTITY |
                                      DARTPLANT_RELATION_CALLER_UNIQUE_CODE;
                set->relations.push_back(std::move(relation));
            }
        }
        receipt.relation_count = static_cast<uint32_t>(set->relations.size());
        receipt.retained_scope_complete = !receipt.shared_callers && !receipt.unsupported_callers;
        *out_set = set.release();
        return DARTPLANT_OK;
    } catch (...) {
        dartplant::SetLastError("direct caller discovery allocation or snapshot failed");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
}

extern "C" DartPlantStatus dartplant_call_relation_set_get_receipt(
    const DartPlantCallRelationSet* set, DartPlantCallRelationSetReceipt* out) {
    if (!out || out->struct_size < sizeof(*out)) return DARTPLANT_INVALID_ARGUMENT;
    *out = {};
    out->struct_size = sizeof(*out);
    if (!set) return DARTPLANT_INVALID_ARGUMENT;
    *out = set->receipt;
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_call_relation_set_get_relation(
    const DartPlantCallRelationSet* set, size_t index, DartPlantDiscoveredCallRelation* out) {
    if (!out || out->struct_size < sizeof(*out)) return DARTPLANT_INVALID_ARGUMENT;
    *out = {};
    out->struct_size = sizeof(*out);
    if (!set || index >= set->relations.size()) return DARTPLANT_INVALID_ARGUMENT;
    *out = set->relations[index].receipt;
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_runtime_build_discovered_site_hook_plan(
    DartPlantRuntime* runtime, const DartPlantCallRelationSet* set, size_t index,
    DartPlantHookPlan** out) {
    if (out) *out = nullptr;
    if (!runtime || !set || index >= set->relations.size() || !out)
        return DARTPLANT_INVALID_ARGUMENT;
    try {
        auto operation = dartplant::AcquireRuntimeOperation(runtime);
        if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
        std::lock_guard lock(runtime->mutex);
        DartPlantCallRelationDiagnostics checked{};
        if (CheckPlanEntries(runtime, set->parent, checked) != DARTPLANT_OK) return checked.status;
        const auto& relation = set->relations[index];
        if (!LiveCallerCurrent(runtime, relation.caller)) return DARTPLANT_PROFILE_MISMATCH;
        const auto* image = dartplant::RuntimeIsolateGroup(runtime).image_set.FindById(
            relation.caller.owner.image_id);
        const auto descriptor = DiscoveredSiteDescriptor(*set, relation, *image);
        DartPlantHookPlan* derived = nullptr;
        const auto status =
            dartplant_runtime_build_site_hook_plan(runtime, &set->parent, &descriptor, &derived);
        std::unique_ptr<DartPlantHookPlan> plan(derived);
        if (status != DARTPLANT_OK) return status;
        if (plan->coverage.proven_entry_mask != relation.receipt.matched_entry_mask)
            return DARTPLANT_PROFILE_MISMATCH;
        auto binding = std::make_shared<dartplant::BoundCallSite>(*plan->site);
        binding->live_caller = std::make_shared<dartplant::LiveCallerBinding>(relation.caller);
        binding->evidence_mask |=
            DARTPLANT_RELATION_CALLER_LIVE_IDENTITY | DARTPLANT_RELATION_CALLER_UNIQUE_CODE;
        plan->site = std::move(binding);
        *out = plan.release();
        return DARTPLANT_OK;
    } catch (...) {
        dartplant::SetLastError("discovered site preparation allocation failed");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
}

extern "C" void dartplant_release_call_relation_set(DartPlantCallRelationSet* set) { delete set; }

extern "C" DartPlantStatus dartplant_runtime_diagnose_call_relation(
    DartPlantRuntime* runtime, const DartPlantHookPlan* plan, const DartPlantCallSite* site,
    DartPlantCallRelationDiagnostics* out) {
    if (!out || out->struct_size < sizeof(*out)) return DARTPLANT_INVALID_ARGUMENT;
    *out = {};
    out->struct_size = sizeof(*out);
    out->eliminated_boundary_coverage = DARTPLANT_COVERAGE_UNSUPPORTED;
    if (plan && !plan->dispatch_members.empty())
        return RejectRelation(*out, DARTPLANT_RESOLVE_NOT_STARTED,
                              DARTPLANT_REJECT_ENTRY_KIND_UNSUPPORTED, DARTPLANT_UNSUPPORTED_ABI);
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
    if (parent && !parent->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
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
    if (site->kind == DARTPLANT_SITE_DIRECT) {
        const auto selected_entries = result.proven_entry_mask;
        plan->coverage.requested_entry_mask = selected_entries;
        plan->coverage.proven_entry_mask = selected_entries;
        plan->coverage.installed_entry_mask = 0;
        plan->coverage.physical_target_count = 1;
        for (uint32_t i = 0; i < DARTPLANT_ENTRY_KIND_COUNT; ++i) {
            if (selected_entries & (1u << i)) {
                plan->coverage.target_indices[i] = 0;
            } else {
                plan->entries[i].reset();
                plan->coverage.entries[i] = DARTPLANT_COVERAGE_UNKNOWN;
                plan->coverage.target_indices[i] = UINT32_MAX;
                // Retain the parent's resolution status. Exclusion from this
                // site does not establish absence or a failed method lookup.
            }
        }
        CompleteCoverage(&plan->coverage, false);
    }
    plan->coverage.all_entries_covered = false;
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
    if (handle && !handle->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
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
    if (plan && !plan->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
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
    if (plan && !plan->dispatch_members.empty()) return DARTPLANT_UNSUPPORTED_ABI;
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
