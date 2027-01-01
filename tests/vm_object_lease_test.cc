// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include <memory>
#include <thread>

#include "test_runner.h"
#include "vm/object_bridge.h"

namespace {

struct RootLeaseBackend {
    DartPlantVmAdapter* adapter = nullptr;
    uint64_t raw = 0;
    uint32_t retains = 0;
    uint32_t reads = 0;
    uint32_t releases = 0;
    bool fail_release = false;
    bool release_requires_scope = false;
};

struct RootLeaseFixture {
    RootLeaseBackend backend;
    DartPlantVmAdapter* adapter = nullptr;
    DartPlantObjectHandle* source = nullptr;
    DartPlantIsolateIdentity isolate{91, 92, 93};

    explicit RootLeaseFixture(DartPlantObjectStrength strength = DARTPLANT_OBJECT_STRONG) {
        DartPlantVmAdapterCallbacks callbacks{};
        callbacks.struct_size = sizeof(callbacks);
        callbacks.adapter_version = 1;
        callbacks.enter_isolate = [](void*, const auto*) { return DARTPLANT_OK; };
        callbacks.leave_isolate = callbacks.enter_isolate;
        callbacks.enter_scope = callbacks.enter_isolate;
        callbacks.leave_scope = callbacks.enter_isolate;
        callbacks.retain_object = [](void* data, const auto*, uint64_t raw, DartPlantObjectStrength,
                                     void** out) {
            auto* state = static_cast<RootLeaseBackend*>(data);
            ++state->retains;
            state->raw = raw;
            *out = state;
            return DARTPLANT_OK;
        };
        callbacks.release_object = [](void* data, const auto*, void*, DartPlantObjectStrength) {
            auto* state = static_cast<RootLeaseBackend*>(data);
            ++state->releases;
            return state->fail_release ||
                           (state->release_requires_scope && state->adapter->entered == 0)
                       ? DARTPLANT_VM_ADAPTER_BUSY
                       : DARTPLANT_OK;
        };
        callbacks.object_kind = [](void*, const auto*, void*, DartPlantObjectKind* out) {
            *out = DARTPLANT_OBJECT_OTHER;
            return DARTPLANT_OK;
        };
        callbacks.object_to_raw = [](void* data, const auto*, void*, uint64_t* out) {
            auto* state = static_cast<RootLeaseBackend*>(data);
            ++state->reads;
            *out = state->raw;
            return DARTPLANT_OK;
        };
        callbacks.object_is_alive = [](void*, const auto*, void*, uint8_t* out) {
            *out = 1;
            return DARTPLANT_OK;
        };
        EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_create(&callbacks, &backend, &adapter));
        backend.adapter = adapter;
        EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(adapter, &isolate));
        EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(adapter));
        EXPECT_EQ(DARTPLANT_OK, dartplant_object_retain(adapter, 0x101, strength, &source));
    }

    std::shared_ptr<DartPlantObjectHandle> OwnedClone() {
        DartPlantObjectHandle* clone = nullptr;
        EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterCloneStrongHandle(source, 1, &clone));
        return {clone, dartplant::VmAdapterReleaseOwnedHandle};
    }

    ~RootLeaseFixture() {
        if (source && !source->released) EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(source));
        EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(adapter));
        EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(adapter, &isolate));
        EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_destroy(adapter));
    }
};

}  // namespace

TEST_CASE(VmStrongCloneOwnsIndependentWrapperWithoutReadingMovableObject) {
    RootLeaseFixture fixture;
    DartPlantObjectHandle *clone = nullptr, *second = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterCloneStrongHandle(fixture.source, 1, &clone));
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterCloneStrongHandle(clone, 1, &second));
    EXPECT_TRUE(clone != fixture.source && second != clone);
    EXPECT_EQ(1U, fixture.backend.retains);
    EXPECT_EQ(0U, fixture.backend.reads);
    EXPECT_EQ(3ULL, fixture.adapter->live_handles);
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(fixture.source));
    EXPECT_EQ(0U, fixture.backend.releases);
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, dartplant_vm_adapter_destroy(fixture.adapter));

    // Simulate a collector updating the persistent root. Clones read its
    // current value, rather than a raw address captured during cloning.
    fixture.backend.raw = 0x201;
    uint64_t raw = 0;
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_to_raw(clone, &raw));
    EXPECT_EQ(0x201ULL, raw);
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(clone));
    EXPECT_EQ(0U, fixture.backend.releases);
    EXPECT_EQ(DARTPLANT_OBJECT_HANDLE_INVALID, dartplant_object_release(clone));
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_to_raw(second, &raw));
    EXPECT_EQ(0x201ULL, raw);
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(second));
    EXPECT_EQ(1U, fixture.backend.releases);
    EXPECT_EQ(0ULL, fixture.adapter->live_handles);
}

TEST_CASE(VmStrongCloneRejectsWeakReleasedAndStaleHandle) {
    RootLeaseFixture fixture(DARTPLANT_OBJECT_WEAK);
    DartPlantObjectHandle* clone = fixture.source;
    EXPECT_EQ(DARTPLANT_OBJECT_HANDLE_INVALID,
              dartplant::VmAdapterCloneStrongHandle(fixture.source, 1, &clone));
    EXPECT_TRUE(clone == nullptr);
    fixture.source->strength = DARTPLANT_OBJECT_STRONG;
    ++fixture.source->isolate.generation;
    EXPECT_EQ(DARTPLANT_VM_ISOLATE_MISMATCH,
              dartplant::VmAdapterCloneStrongHandle(fixture.source, 1, &clone));
    --fixture.source->isolate.generation;
    ++fixture.source->adapter_version;
    EXPECT_EQ(DARTPLANT_OBJECT_HANDLE_INVALID,
              dartplant::VmAdapterCloneStrongHandle(fixture.source, 1, &clone));
    --fixture.source->adapter_version;
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(fixture.source));
    EXPECT_EQ(DARTPLANT_OBJECT_HANDLE_INVALID,
              dartplant::VmAdapterCloneStrongHandle(fixture.source, 1, &clone));
    EXPECT_TRUE(clone == nullptr);
    EXPECT_EQ(0U, fixture.backend.reads);
    EXPECT_EQ(1U, fixture.backend.retains);
}

TEST_CASE(VmStrongCloneFinalBackendReleaseFailureKeepsRecoveryOwnership) {
    RootLeaseFixture fixture;
    DartPlantObjectHandle* clone = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterCloneStrongHandle(fixture.source, 1, &clone));
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(fixture.source));
    fixture.backend.fail_release = true;
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, dartplant_object_release(clone));
    EXPECT_FALSE(clone->released);
    EXPECT_EQ(1ULL, fixture.adapter->live_handles);
    uint64_t raw = 0;
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_to_raw(clone, &raw));
    EXPECT_EQ(0x101ULL, raw);
    fixture.backend.fail_release = false;
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(clone));
    EXPECT_EQ(2U, fixture.backend.releases);
    EXPECT_EQ(0ULL, fixture.adapter->live_handles);
}

TEST_CASE(VmOwnedStrongCloneReleaseFailureRetriesDuringQuiescence) {
    RootLeaseFixture fixture;
    auto owned = fixture.OwnedClone();
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(fixture.source));
    fixture.backend.fail_release = true;
    dartplant::VmAdapterCloseAdmission(fixture.adapter);
    owned.reset();
    EXPECT_EQ(1U, fixture.backend.releases);
    EXPECT_EQ(1ULL, fixture.adapter->live_handles);
    EXPECT_TRUE(fixture.adapter->pending_owned_releases != nullptr);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(fixture.adapter));
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, dartplant::VmAdapterCheckQuiescent(fixture.adapter));
    EXPECT_EQ(1ULL, fixture.adapter->live_handles);
    const auto failed_attempts = fixture.backend.releases;
    fixture.backend.fail_release = false;
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterCheckQuiescent(fixture.adapter));
    EXPECT_EQ(failed_attempts + 1, fixture.backend.releases);
    EXPECT_EQ(0ULL, fixture.adapter->live_handles);
    EXPECT_EQ(nullptr, fixture.adapter->pending_owned_releases);
    // A second check must not release the same backend root again.
    EXPECT_EQ(DARTPLANT_OK, dartplant::VmAdapterCheckQuiescent(fixture.adapter));
    EXPECT_EQ(failed_attempts + 1, fixture.backend.releases);
    dartplant::VmAdapterOpenAdmission(fixture.adapter);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(fixture.adapter));
}

TEST_CASE(VmOwnedStrongCloneReleaseFailureRetriesOnPublicDetach) {
    RootLeaseFixture fixture;
    auto owned = fixture.OwnedClone();
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(fixture.source));
    fixture.backend.fail_release = true;
    owned.reset();
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(fixture.adapter));
    auto wrong = fixture.isolate;
    ++wrong.generation;
    const auto attempts = fixture.backend.releases;
    EXPECT_EQ(DARTPLANT_VM_ISOLATE_MISMATCH,
              dartplant_vm_adapter_detach_isolate(fixture.adapter, &wrong));
    EXPECT_EQ(attempts, fixture.backend.releases);
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY,
              dartplant_vm_adapter_detach_isolate(fixture.adapter, &fixture.isolate));
    EXPECT_EQ(1ULL, fixture.adapter->live_handles);
    fixture.backend.fail_release = false;
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_detach_isolate(fixture.adapter, &fixture.isolate));
    EXPECT_EQ(0ULL, fixture.adapter->live_handles);
    EXPECT_EQ(nullptr, fixture.adapter->pending_owned_releases);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_adapter_attach_isolate(fixture.adapter, &fixture.isolate));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(fixture.adapter));
}

TEST_CASE(VmOwnedStrongCloneReleaseRetriesInAnEnteredVmScope) {
    RootLeaseFixture fixture;
    auto owned = fixture.OwnedClone();
    EXPECT_EQ(DARTPLANT_OK, dartplant_object_release(fixture.source));
    fixture.backend.release_requires_scope = true;
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(fixture.adapter));
    owned.reset();
    EXPECT_EQ(1U, fixture.backend.releases);
    EXPECT_EQ(1ULL, fixture.adapter->live_handles);
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY, dartplant::VmAdapterCheckQuiescent(fixture.adapter));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(fixture.adapter));
    EXPECT_EQ(0ULL, fixture.adapter->live_handles);
    EXPECT_EQ(nullptr, fixture.adapter->pending_owned_releases);
    const auto attempts = fixture.backend.releases;
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(fixture.adapter));
    EXPECT_EQ(attempts, fixture.backend.releases);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(fixture.adapter));
}

TEST_CASE(VmStrongCloneRequiresCurrentScopeThreadAndAdmission) {
    RootLeaseFixture fixture;
    DartPlantObjectHandle* clone = fixture.source;
    EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT,
              dartplant::VmAdapterCloneStrongHandle(fixture.source, 0, &clone));
    EXPECT_TRUE(clone == nullptr);
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_leave_scope(fixture.adapter));
    EXPECT_EQ(DARTPLANT_VM_SCOPE_REQUIRED,
              dartplant::VmAdapterCloneStrongHandle(fixture.source, 1, &clone));
    EXPECT_EQ(DARTPLANT_OK, dartplant_vm_enter_scope(fixture.adapter));
    DartPlantStatus status = DARTPLANT_OK;
    std::thread foreign(
        [&] { status = dartplant::VmAdapterCloneStrongHandle(fixture.source, 1, &clone); });
    foreign.join();
    EXPECT_EQ(DARTPLANT_VM_THREAD_MISMATCH, status);
    dartplant::VmAdapterCloseAdmission(fixture.adapter);
    EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY,
              dartplant::VmAdapterCloneStrongHandle(fixture.source, 1, &clone));
    dartplant::VmAdapterOpenAdmission(fixture.adapter);
    EXPECT_TRUE(clone == nullptr);
    EXPECT_EQ(0U, fixture.backend.reads);
}
