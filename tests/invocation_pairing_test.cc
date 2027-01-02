// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "interceptor/invocation_pairing.h"

#include <thread>

#include "core/internal.h"
#include "runtime/runtime_internal.h"
#include "test_runner.h"

using dartplant::InvocationPairingTracker;

TEST_CASE(InvocationPairingRequiresEveryNestedInstanceToTerminate) {
    InvocationPairingTracker tracker;
    EXPECT_FALSE(tracker.Read().Verified());
    const auto outer = tracker.Begin();
    const auto inner = tracker.Begin();
    tracker.Finish(inner, InvocationPairingTracker::Exit::kException);
    EXPECT_EQ(1u, tracker.Read().pending);
    EXPECT_FALSE(tracker.Read().Verified());
    tracker.Finish(outer, InvocationPairingTracker::Exit::kReturn);
    const auto receipt = tracker.Read();
    EXPECT_EQ(2u, receipt.started);
    EXPECT_EQ(1u, receipt.returned);
    EXPECT_EQ(1u, receipt.unwound);
    EXPECT_TRUE(receipt.Verified());
}

TEST_CASE(InvocationPairingDuplicateCannotCancelMissingExit) {
    InvocationPairingTracker tracker;
    const auto missing = tracker.Begin();
    const auto duplicated = tracker.Begin();
    tracker.Finish(duplicated, InvocationPairingTracker::Exit::kReturn);
    tracker.Finish(duplicated, InvocationPairingTracker::Exit::kException);
    EXPECT_FALSE(tracker.Read().Verified());
    EXPECT_TRUE(tracker.Read().failed);
    tracker.Finish(missing, InvocationPairingTracker::Exit::kReturn);
    EXPECT_EQ(0u, tracker.Read().pending);
    EXPECT_FALSE(tracker.Read().Verified());
}

TEST_CASE(InvocationPairingSeparatesSkipAndAbandonedCallbacks) {
    InvocationPairingTracker tracker;
    tracker.Finish(tracker.Begin(), InvocationPairingTracker::Exit::kSkip);
    EXPECT_EQ(1u, tracker.Read().skipped);
    EXPECT_EQ(0u, tracker.Read().returned);
    EXPECT_TRUE(tracker.Read().Verified());
    tracker.Finish(tracker.Begin(), InvocationPairingTracker::Exit::kAbandoned);
    EXPECT_EQ(1u, tracker.Read().abandoned);
    EXPECT_FALSE(tracker.Read().Verified());
}

TEST_CASE(InvocationPairingBudgetFailureIsPermanent) {
    InvocationPairingTracker tracker;
    for (unsigned i = 0; i < 4096; ++i) EXPECT_TRUE(tracker.Begin() != 0);
    EXPECT_EQ(0u, tracker.Begin());
    for (unsigned i = 1; i <= 4096; ++i) tracker.Finish(i, InvocationPairingTracker::Exit::kReturn);
    EXPECT_EQ(0u, tracker.Read().pending);
    EXPECT_TRUE(tracker.Read().failed);
    EXPECT_FALSE(tracker.Read().Verified());
}

TEST_CASE(InvocationPairingUnknownTokenFailsClosed) {
    InvocationPairingTracker tracker;
    tracker.Finish(1, InvocationPairingTracker::Exit::kReturn);
    EXPECT_TRUE(tracker.Read().failed);
    EXPECT_EQ(0u, tracker.Begin());
}

TEST_CASE(InvocationPairingDiagnosticFailureDoesNotLoseExistingTokens) {
    InvocationPairingTracker tracker;
    const auto existing = tracker.Begin();
    tracker.Invalidate();
    EXPECT_EQ(0u, tracker.Begin());
    tracker.Finish(existing, InvocationPairingTracker::Exit::kReturn);
    EXPECT_EQ(0u, tracker.Read().pending);
    EXPECT_EQ(1u, tracker.Read().returned);
    EXPECT_FALSE(tracker.Read().Verified());
}

TEST_CASE(InvocationPairingConcurrentInstancesRemainDistinct) {
    InvocationPairingTracker tracker;
    auto invoke = [&] {
        for (unsigned i = 0; i < 100; ++i) {
            const auto outer = tracker.Begin();
            const auto inner = tracker.Begin();
            tracker.Finish(inner, InvocationPairingTracker::Exit::kException);
            tracker.Finish(outer, InvocationPairingTracker::Exit::kReturn);
        }
    };
    std::thread other(invoke);
    invoke();
    other.join();
    EXPECT_EQ(400u, tracker.Read().started);
    EXPECT_EQ(200u, tracker.Read().returned);
    EXPECT_EQ(200u, tracker.Read().unwound);
    EXPECT_TRUE(tracker.Read().Verified());
}

TEST_CASE(InvocationPairingDispatchDistinguishesOriginalFromPureSkip) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    DartPlantMethod method{};
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.method_storage = std::make_unique<DartPlantMethod>(method);
    hook.profile = profile;
    hook.backup = reinterpret_cast<void*>(uintptr_t{0x1000});
    DartPlantHookOptions options{};
    options.struct_size = sizeof(options);
    options.on_enter = [](DartPlantInvocation* invocation, void* user_data) {
        const auto mode = *static_cast<unsigned*>(user_data);
        if (mode == 1) {
            // The successful explicit-original API sets both of these flags:
            // skip suppresses a SECOND automatic call, not the original body.
            invocation->original_called = true;
            invocation->skip_original = true;
        } else if (mode == 2) {
            EXPECT_EQ(DARTPLANT_OK, dartplant_invocation_skip_original(invocation));
        }
    };
    unsigned mode = 0;
    options.user_data = &mode;
    DartPlantListener* listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&hook, &method, options, 0, &listener));
    DartPlantArm64Context context{};
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original != nullptr);
    (void) dartplant_arm64_dispatch_leave_from_tls(13, 0, 0);
    mode = 1;
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original == nullptr);
    mode = 2;
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &hook).original == nullptr);
    const auto receipt = listener->record->invocation_pairing.Read();
    EXPECT_EQ(3u, receipt.started);
    EXPECT_EQ(2u, receipt.returned);
    EXPECT_EQ(1u, receipt.skipped);
    EXPECT_TRUE(receipt.Verified());
    EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
    dartplant_release_listener(listener);
}

TEST_CASE(InvocationPairingDepthPassthroughPreservesClosedAdmission) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    DartPlantMethod method{};
    DartPlantHook filler{};
    DartPlantHook target{};
    for (auto* hook : {&filler, &target}) {
        hook->active = true;
        hook->has_method = true;
        hook->state = dartplant::HookRecordState::kInstalled;
        hook->method_storage = std::make_unique<DartPlantMethod>(method);
        hook->profile = profile;
        hook->backup = reinterpret_cast<void*>(uintptr_t{0x1000});
    }
    DartPlantHookOptions options{};
    options.struct_size = sizeof(options);
    options.on_enter = [](DartPlantInvocation*, void*) {};
    DartPlantListener* active = nullptr;
    DartPlantListener* closed = nullptr;
    DartPlantListener* filler_listener = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&target, &method, options, 0, &active));
    EXPECT_EQ(DARTPLANT_OK, dartplant::AddCallbackListener(&target, &method, options, 0, &closed));
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::AddCallbackListener(&filler, &method, options, 0, &filler_listener));
    auto admission = std::make_shared<std::atomic_bool>(true);
    closed->record->admission = admission;
    DartPlantArm64Context context{};
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &target).original != nullptr);
    (void) dartplant_arm64_dispatch_leave_from_tls(1, 0, 0);
    EXPECT_TRUE(active->record->invocation_pairing.Read().Verified());
    EXPECT_TRUE(closed->record->invocation_pairing.Read().Verified());
    admission->store(false);
    for (unsigned depth = 0; depth < 64; ++depth)
        EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &filler).original != nullptr);
    EXPECT_TRUE(dartplant_arm64_dispatch_enter(&context, &target).original != nullptr);
    const auto active_receipt = active->record->invocation_pairing.Read();
    const auto closed_receipt = closed->record->invocation_pairing.Read();
    for (unsigned depth = 0; depth < 64; ++depth)
        (void) dartplant_arm64_dispatch_leave_from_tls(1, 0, 0);
    EXPECT_TRUE(active_receipt.failed);
    EXPECT_FALSE(active_receipt.Verified());
    EXPECT_TRUE(closed_receipt.Verified());
    EXPECT_EQ(1u, closed_receipt.started);
    for (auto* listener : {active, closed, filler_listener}) {
        EXPECT_EQ(DARTPLANT_OK, dartplant_remove_listener(listener));
        dartplant_release_listener(listener);
    }
}
