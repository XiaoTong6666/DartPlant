// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_VM_LIVE_HEAP_OBSERVATION_SCOPE_H_
#define DARTPLANT_VM_LIVE_HEAP_OBSERVATION_SCOPE_H_

#include <cstdlib>

#include "dartplant/vm_adapter.h"

namespace dartplant {

// Adopts an already successful native heap observation. This guard allocates
// nothing and keeps the existing backend responsible for owned versus borrowed
// VM transitions. End must not throw: failure to restore VM state during an
// unexpected unwind cannot safely resume generated code.
class ScopedLiveHeapObservation final {
public:
    ScopedLiveHeapObservation(void* user_data, const DartPlantIsolateIdentity* isolate, void* lease,
                              DartPlantEndLiveHeapObservationCallback end) noexcept
        : user_data_(user_data), isolate_(isolate), lease_(lease), end_(end) {}

    ScopedLiveHeapObservation(const ScopedLiveHeapObservation&) = delete;
    ScopedLiveHeapObservation& operator=(const ScopedLiveHeapObservation&) = delete;

    ~ScopedLiveHeapObservation() noexcept {
        if (end_ != nullptr && Finish() != DARTPLANT_OK) std::abort();
    }

    // Convert native allocation/reader exceptions only after pairing the lease.
    // In particular, do not allocate an error string on the bad_alloc path.
    // An explicit End error retains precedence over an observation error.
    template <typename Observe>
    DartPlantStatus Complete(Observe&& observe) noexcept {
        if (end_ == nullptr) return DARTPLANT_INVALID_ARGUMENT;
        DartPlantStatus status;
        try {
            status = observe();
        } catch (...) {
            status = DARTPLANT_UNSUPPORTED_ABI;
        }
        const auto ended = Finish();
        return ended == DARTPLANT_OK ? status : ended;
    }

private:
    DartPlantStatus Finish() noexcept {
        const auto end = end_;
        end_ = nullptr;
        return end(user_data_, isolate_, lease_);
    }

    void* user_data_;
    const DartPlantIsolateIdentity* isolate_;
    void* lease_;
    DartPlantEndLiveHeapObservationCallback end_;
};

}  // namespace dartplant

#endif  // DARTPLANT_VM_LIVE_HEAP_OBSERVATION_SCOPE_H_
