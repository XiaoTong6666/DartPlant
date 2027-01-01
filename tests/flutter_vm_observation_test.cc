// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include <mutex>
#include <new>
#include <thread>
#include <vector>

#include "test_runner.h"
#include "vm/live_heap_observation_scope.h"

namespace {

// Models only the existing End callback's ownership contract. The production
// guard is shared with the exact adapter; real safepoint stubs run on device.
struct ObservationBackend {
    explicit ObservationBackend(bool owns)
        : owns_transition(owns), execution_vm(!owns), at_safepoint(owns) {}

    DartPlantStatus Begin() {
        if (active) return DARTPLANT_VM_ADAPTER_BUSY;
        artifact_mutex.lock();
        active = true;
        if (owns_transition) {
            ++native_to_vm;
            execution_vm = true;
            at_safepoint = false;
        }
        return DARTPLANT_OK;
    }

    static DartPlantStatus End(void* data, const DartPlantIsolateIdentity* identity, void* lease) {
        auto& backend = *static_cast<ObservationBackend*>(data);
        if (identity != &backend.isolate || lease != &backend || !backend.active)
            return DARTPLANT_INVALID_ARGUMENT;
        ++backend.ends;
        if (!backend.execution_vm || backend.at_safepoint) ++backend.invalid_states;
        if (backend.owns_transition) {
            ++backend.vm_to_native;
            backend.execution_vm = false;
            backend.at_safepoint = true;
        }
        backend.active = false;
        backend.artifact_mutex.unlock();
        return backend.end_status;
    }

    bool ArtifactLockAvailableOnAnotherThread() {
        bool available = false;
        std::thread worker([&] {
            available = artifact_mutex.try_lock();
            if (available) artifact_mutex.unlock();
        });
        worker.join();
        return available;
    }

    void ExpectRestored(uint32_t count) {
        EXPECT_FALSE(active);
        EXPECT_EQ(count, ends);
        EXPECT_EQ(0U, invalid_states);
        EXPECT_EQ(owns_transition ? count : 0U, native_to_vm);
        EXPECT_EQ(owns_transition ? count : 0U, vm_to_native);
        EXPECT_EQ(!owns_transition, execution_vm);
        EXPECT_EQ(owns_transition, at_safepoint);
        EXPECT_TRUE(ArtifactLockAvailableOnAnotherThread());
    }

    ~ObservationBackend() {
        if (active) (void) End(this, &isolate, this);
    }

    std::recursive_mutex artifact_mutex;
    DartPlantIsolateIdentity isolate{91, 92, 93};
    bool owns_transition;
    bool execution_vm;
    bool at_safepoint;
    bool active = false;
    uint32_t native_to_vm = 0;
    uint32_t vm_to_native = 0;
    uint32_t ends = 0;
    uint32_t invalid_states = 0;
    DartPlantStatus end_status = DARTPLANT_OK;
};

}  // namespace

TEST_CASE(FlutterVmObservationScopeCompletesSuccessAndReportedFailureOnce) {
    for (const bool owns : {false, true}) {
        ObservationBackend backend(owns);
        uint32_t count = 0;
        for (const auto status :
             {DARTPLANT_OK, DARTPLANT_PROFILE_MISMATCH, DARTPLANT_UNSUPPORTED_ABI}) {
            EXPECT_EQ(DARTPLANT_OK, backend.Begin());
            bool observed_vm = false;
            {
                dartplant::ScopedLiveHeapObservation scope(&backend, &backend.isolate, &backend,
                                                           ObservationBackend::End);
                EXPECT_EQ(status, scope.Complete([&] {
                    observed_vm = backend.active && backend.execution_vm && !backend.at_safepoint;
                    return status;
                }));
            }
            EXPECT_TRUE(observed_vm);
            backend.ExpectRestored(++count);
        }
    }
}

TEST_CASE(FlutterVmObservationScopeRecoversFromEarlyAndLateNativeAllocationFailure) {
    for (const bool owns : {false, true}) {
        for (const bool late : {false, true}) {
            ObservationBackend backend(owns);
            EXPECT_EQ(DARTPLANT_OK, backend.Begin());
            unsigned progress = 0;
            {
                dartplant::ScopedLiveHeapObservation scope(&backend, &backend.isolate, &backend,
                                                           ObservationBackend::End);
                EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI, scope.Complete([&]() -> DartPlantStatus {
                    if (!late) throw std::bad_alloc();
                    std::vector<uint64_t> arguments(64, 0x1234);
                    progress = static_cast<unsigned>(arguments.size());
                    // Also cover allocation failures after reader work began,
                    // rather than just before the initial result-vector reserve.
                    throw std::bad_alloc();
                }));
            }
            EXPECT_EQ(late ? 64U : 0U, progress);
            backend.ExpectRestored(1);

            // The failure must not poison this owner's next valid observation.
            EXPECT_EQ(DARTPLANT_OK, backend.Begin());
            {
                dartplant::ScopedLiveHeapObservation scope(&backend, &backend.isolate, &backend,
                                                           ObservationBackend::End);
                EXPECT_EQ(DARTPLANT_OK, scope.Complete([] { return DARTPLANT_OK; }));
            }
            backend.ExpectRestored(2);
        }
    }
}

TEST_CASE(FlutterVmObservationScopeConvertsOtherNativeExceptionsWithoutLosingLease) {
    for (const bool owns : {false, true}) {
        ObservationBackend backend(owns);
        EXPECT_EQ(DARTPLANT_OK, backend.Begin());
        {
            dartplant::ScopedLiveHeapObservation scope(&backend, &backend.isolate, &backend,
                                                       ObservationBackend::End);
            EXPECT_EQ(DARTPLANT_UNSUPPORTED_ABI,
                      scope.Complete([]() -> DartPlantStatus { throw 17; }));
        }
        backend.ExpectRestored(1);
    }
}

TEST_CASE(FlutterVmObservationScopeAlsoReleasesDuringUnexpectedUnwind) {
    for (const bool owns : {false, true}) {
        ObservationBackend backend(owns);
        EXPECT_EQ(DARTPLANT_OK, backend.Begin());
        bool caught = false;
        try {
            dartplant::ScopedLiveHeapObservation scope(&backend, &backend.isolate, &backend,
                                                       ObservationBackend::End);
            throw std::bad_alloc();
        } catch (const std::bad_alloc&) {
            caught = true;
        }
        EXPECT_TRUE(caught);
        backend.ExpectRestored(1);
    }
}

TEST_CASE(FlutterVmObservationScopePreservesEndErrorAndNeverEndsTwice) {
    for (const bool owns : {false, true}) {
        ObservationBackend backend(owns);
        backend.end_status = DARTPLANT_VM_ADAPTER_BUSY;
        EXPECT_EQ(DARTPLANT_OK, backend.Begin());
        {
            dartplant::ScopedLiveHeapObservation scope(&backend, &backend.isolate, &backend,
                                                       ObservationBackend::End);
            EXPECT_EQ(DARTPLANT_VM_ADAPTER_BUSY,
                      scope.Complete([] { return DARTPLANT_PROFILE_MISMATCH; }));
            bool called_again = false;
            EXPECT_EQ(DARTPLANT_INVALID_ARGUMENT, scope.Complete([&] {
                called_again = true;
                return DARTPLANT_OK;
            }));
            EXPECT_FALSE(called_again);
        }
        backend.ExpectRestored(1);
    }
}
