// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "dartplant/runtime.h"
#include "runtime/runtime_image_set.h"

namespace dartplant_fixture {

enum class DeferredPreloadMapping : uint32_t { kInvalid, kAbsent, kRetainedNotLoaded };

struct DeferredPreloadReceipt {
    DeferredPreloadMapping mapping = DeferredPreloadMapping::kInvalid;
    dartplant::DartRuntimeOwnerIdentity root_owner{};
};

inline bool SameDeferredGroup(const dartplant::RuntimeImage& root,
                              const dartplant::RuntimeImage& deferred) {
    return deferred.kind == dartplant::RuntimeImageKind::kDeferred &&
           deferred.loading_unit_id == 2 && deferred.IsActive() && deferred.id != root.id &&
           deferred.incarnation_epoch != 0 &&
           deferred.runtime_generation == root.runtime_generation &&
           deferred.engine_incarnation_epoch == root.engine_incarnation_epoch &&
           deferred.isolate_group_incarnation_epoch == root.isolate_group_incarnation_epoch &&
           deferred.snapshot.deferred_program_hash.has_value() &&
           deferred.deferred_program_hash_vm_bound;
}

// Physical ELF mapping and per-group LoadingUnit completion are independent.
// Flutter Android LoadDartDeferredLibrary uses CreateWithHandle(handle, false),
// and uninstallDeferredComponent only schedules package removal. Stock Flutter
// therefore supports mapping-retained retirement/rebind, not per-unit physical
// unload. Never unmap VM-owned code to manufacture this fixture's evidence.
// A retained mapping is acceptable only with a proven NotLoaded receipt and
// no retained Function entries in the new group's semantic directory.
inline DeferredPreloadReceipt CaptureDeferredPreload(const dartplant::RuntimeImageSet& images,
                                                     DartPlantStatus lookup_status) {
    const auto* root = images.Root();
    if (lookup_status != DARTPLANT_METHOD_NOT_FOUND || root == nullptr || !root->IsActive() ||
        root->loading_unit_id != 1 || root->live_entry_count == 0 || root->id == 0 ||
        root->incarnation_epoch == 0 || root->runtime_generation == 0 ||
        root->engine_incarnation_epoch == 0 || root->isolate_group_incarnation_epoch == 0) {
        return {};
    }
    if (images.size() == 1) return {DeferredPreloadMapping::kAbsent, root->OwnerIdentity()};
    const auto* deferred = images.FindByLoadingUnitId(2);
    if (images.size() != 2 || deferred == nullptr || !SameDeferredGroup(*root, *deferred) ||
        deferred->live_entry_count != 0 ||
        deferred->deferred_load_state != dartplant::RuntimeDeferredLoadState::kNotLoaded) {
        return {};
    }
    return {DeferredPreloadMapping::kRetainedNotLoaded, root->OwnerIdentity()};
}

inline bool VerifyDeferredLoaded(const dartplant::RuntimeImageSet& images,
                                 const DeferredPreloadReceipt& before) {
    const auto* root = images.Root();
    const auto* deferred = images.FindByLoadingUnitId(2);
    return before.mapping != DeferredPreloadMapping::kInvalid && images.size() == 2 &&
           root != nullptr && root->IsActive() && root->live_entry_count != 0 &&
           root->OwnerIdentity() == before.root_owner && deferred != nullptr &&
           SameDeferredGroup(*root, *deferred) && deferred->live_entry_count != 0 &&
           deferred->deferred_load_state == dartplant::RuntimeDeferredLoadState::kLoaded;
}

}  // namespace dartplant_fixture
