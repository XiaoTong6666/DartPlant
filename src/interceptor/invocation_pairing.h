// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_INTERCEPTOR_INVOCATION_PAIRING_H_
#define DARTPLANT_INTERCEPTOR_INVOCATION_PAIRING_H_

#include <cstdint>
#include <limits>
#include <mutex>
#include <unordered_set>

namespace dartplant {

// Diagnostic only: a failure never alters callback or hook lifetime behavior.
// Each admitted synchronous invocation receives a token belonging to exactly
// one listener. Aggregated entry/exit equality cannot substitute for this set.
class InvocationPairingTracker {
public:
    enum class Exit { kReturn, kSkip, kException, kAbandoned };
    struct Snapshot {
        uint64_t started = 0;
        uint64_t returned = 0;
        uint64_t skipped = 0;
        uint64_t unwound = 0;
        uint64_t abandoned = 0;
        uint64_t pending = 0;
        bool failed = false;
        bool Verified() const { return started && !pending && !abandoned && !failed; }
    };

    uint64_t Begin() {
        std::lock_guard lock(mutex_);
        if (state_.failed || active_.size() >= 4096 ||
            state_.started == std::numeric_limits<uint64_t>::max()) {
            state_.failed = true;
            return 0;
        }
        const auto token = ++state_.started;
        try {
            active_.insert(token);
        } catch (...) {
            state_.failed = true;
            return 0;
        }
        return token;
    }

    void Invalidate() {
        std::lock_guard lock(mutex_);
        state_.failed = true;
    }

    void Finish(uint64_t token, Exit exit) {
        std::lock_guard lock(mutex_);
        if (!token || active_.erase(token) != 1) {
            state_.failed = true;
            return;
        }
        switch (exit) {
        case Exit::kReturn:
            ++state_.returned;
            break;
        case Exit::kSkip:
            ++state_.skipped;
            break;
        case Exit::kException:
            ++state_.unwound;
            break;
        case Exit::kAbandoned:
            ++state_.abandoned;
            break;
        default:
            state_.failed = true;
            break;
        }
    }

    Snapshot Read() const {
        std::lock_guard lock(mutex_);
        auto result = state_;
        result.pending = active_.size();
        return result;
    }

private:
    mutable std::mutex mutex_;
    std::unordered_set<uint64_t> active_;
    Snapshot state_;
};

}  // namespace dartplant

#endif  // DARTPLANT_INTERCEPTOR_INVOCATION_PAIRING_H_
