// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include <algorithm>

#include "runtime/default_runtime.h"
#include "runtime/runtime_internal.h"

namespace {

void BeginHookDiagnostics(DartPlantRuntime* runtime) {
    dartplant::SetRuntimeDiagnostics(runtime, DARTPLANT_RESOLVE_HOOK_INSTALL,
                                     DARTPLANT_RESOLVE_IN_PROGRESS, DARTPLANT_OK);
}

DartPlantStatus RejectHook(DartPlantRuntime* runtime, DartPlantStatus status,
                           DartPlantResolveRejectReason reason, const char* message) {
    dartplant::SetRuntimeDiagnostics(runtime, DARTPLANT_RESOLVE_HOOK_INSTALL,
                                     DARTPLANT_RESOLVE_REJECTED, status, reason);
    dartplant::SetLastError(message);
    return status;
}

DartPlantStatus FinishHook(DartPlantRuntime* runtime, DartPlantStatus status) {
    if (status == DARTPLANT_OK) {
        dartplant::SetRuntimeDiagnostics(runtime, DARTPLANT_RESOLVE_COMPLETE,
                                         DARTPLANT_RESOLVE_RESOLVED, DARTPLANT_OK);
    } else {
        dartplant::SetRuntimeDiagnostics(runtime, DARTPLANT_RESOLVE_HOOK_INSTALL,
                                         DARTPLANT_RESOLVE_REJECTED, status,
                                         DARTPLANT_REJECT_HOOK_FAILED);
    }
    return status;
}

}  // namespace

extern "C" DartPlantStatus dartplant_runtime_hook_method_raw(DartPlantRuntime* runtime,
                                                             const DartPlantMethod* method,
                                                             void* replacement, void** backup,
                                                             DartPlantHook** out_hook) {
    if (runtime == nullptr || method == nullptr || method->function == nullptr ||
        method->function->code_target == nullptr) {
        dartplant::SetLastError("runtime method has no code target");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) {
        dartplant::SetLastError("runtime is closing or destroyed");
        return DARTPLANT_RUNTIME_NOT_READY;
    }
    std::lock_guard lock(runtime->mutex);
    BeginHookDiagnostics(runtime);
    if (!dartplant::RuntimeReadyForMethodOperation(runtime, method)) {
        return RejectHook(runtime, DARTPLANT_RUNTIME_NOT_READY,
                          DARTPLANT_REJECT_LIVE_VM_UNAVAILABLE,
                          "runtime is not ready for method hooks");
    }
    if (!runtime->profile_matched) {
        return RejectHook(runtime, DARTPLANT_PROFILE_MISMATCH, DARTPLANT_REJECT_MODULE_NOT_FOUND,
                          "runtime app image is not matched");
    }
    if (!dartplant::IsCurrentRuntimeMethod(runtime, method)) {
        return RejectHook(runtime, DARTPLANT_RUNTIME_NOT_READY, DARTPLANT_REJECT_STALE_GENERATION,
                          "method belongs to a stale or different runtime generation");
    }
    const DartPlantStatus status =
        dartplant::InstallHook(method->function->code_target, replacement, backup, out_hook);
    if (status == DARTPLANT_OK) {
        (*out_hook)->runtime_generation = runtime->generation;
        (*out_hook)->expected_runtime_generation =
            runtime->generation->load(std::memory_order_acquire);
    }
    return FinishHook(runtime, status);
}

extern "C" DartPlantStatus dartplant_runtime_hook_method(DartPlantRuntime* runtime,
                                                         const DartPlantMethod* method,
                                                         const DartPlantHookOptions* options,
                                                         DartPlantHook** out_hook) {
    if (runtime == nullptr || method == nullptr || options == nullptr || out_hook == nullptr) {
        dartplant::SetLastError("runtime callback hook arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) {
        dartplant::SetLastError("runtime is closing or destroyed");
        return DARTPLANT_RUNTIME_NOT_READY;
    }
    std::lock_guard lock(runtime->mutex);
    BeginHookDiagnostics(runtime);
    if (!dartplant::RuntimeReadyForMethodOperation(runtime, method)) {
        return RejectHook(runtime, DARTPLANT_RUNTIME_NOT_READY,
                          DARTPLANT_REJECT_LIVE_VM_UNAVAILABLE,
                          "runtime is not ready for method hooks");
    }
    if (!runtime->profile_matched) {
        return RejectHook(runtime, DARTPLANT_PROFILE_MISMATCH, DARTPLANT_REJECT_MODULE_NOT_FOUND,
                          "runtime app image is not matched");
    }
    if (!dartplant::IsCurrentRuntimeMethod(runtime, method)) {
        return RejectHook(runtime, DARTPLANT_RUNTIME_NOT_READY, DARTPLANT_REJECT_STALE_GENERATION,
                          "method belongs to a stale or different runtime generation");
    }
    const uint64_t generation = runtime->generation->load(std::memory_order_acquire);
    const auto call_layout = dartplant::FindRuntimeCallLayoutLocked(runtime, method);
    return FinishHook(
        runtime,
        dartplant::InstallCallbackHook(
            method, runtime->profile.profile, *options, 0, out_hook, nullptr,
            dartplant::RuntimeIsolateGroup(runtime).live_vm_null_value, runtime->generation,
            generation, dartplant::RuntimeIsolateGroup(runtime).live_vm_bool_true_value,
            dartplant::RuntimeIsolateGroup(runtime).live_vm_bool_false_value, call_layout));
}

extern "C" DartPlantStatus dartplant_runtime_hook_method_handle(DartPlantRuntime* runtime,
                                                                const DartPlantMethod* method,
                                                                const DartPlantHookOptions* options,
                                                                DartPlantHookHandle** out_handle) {
    if (runtime == nullptr || method == nullptr || options == nullptr || out_handle == nullptr) {
        dartplant::SetLastError("runtime logical hook arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) {
        dartplant::SetLastError("runtime is closing or destroyed");
        return DARTPLANT_RUNTIME_NOT_READY;
    }
    const DartPlantStatus evidence_status =
        dartplant::BindRegisteredCompilerEvidenceIfPresent(runtime, method);
    if (evidence_status != DARTPLANT_OK) return evidence_status;
    DartPlantListener* listener = nullptr;
    const DartPlantStatus status =
        dartplant_runtime_add_listener(runtime, method, options, 0, &listener);
    if (status != DARTPLANT_OK) return status;
    auto* handle = new DartPlantHookHandle;
    handle->listeners.push_back(listener);
    *out_handle = handle;
    dartplant::ClearLastError();
    return DARTPLANT_OK;
}

extern "C" DartPlantStatus dartplant_runtime_hook_method_with_profile(
    DartPlantRuntime* runtime, const DartPlantMethod* method,
    const DartPlantRuntimeProfile* profile, const DartPlantHookOptions* options,
    DartPlantHook** out_hook) {
    if (runtime == nullptr || method == nullptr || profile == nullptr || options == nullptr ||
        out_hook == nullptr) {
        dartplant::SetLastError("runtime profile hook arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) {
        dartplant::SetLastError("runtime is closing or destroyed");
        return DARTPLANT_RUNTIME_NOT_READY;
    }
    std::lock_guard lock(runtime->mutex);
    BeginHookDiagnostics(runtime);
    if (!dartplant::RuntimeReadyForMethodOperation(runtime, method)) {
        return RejectHook(runtime, DARTPLANT_RUNTIME_NOT_READY,
                          DARTPLANT_REJECT_LIVE_VM_UNAVAILABLE,
                          "runtime is not ready for method hooks");
    }
    if (!runtime->profile_matched) {
        return RejectHook(runtime, DARTPLANT_PROFILE_MISMATCH, DARTPLANT_REJECT_MODULE_NOT_FOUND,
                          "runtime app image is not matched");
    }
    if (!dartplant::IsCurrentRuntimeMethod(runtime, method)) {
        return RejectHook(runtime, DARTPLANT_RUNTIME_NOT_READY, DARTPLANT_REJECT_STALE_GENERATION,
                          "method belongs to a stale or different runtime generation");
    }
    const uint64_t generation = runtime->generation->load(std::memory_order_acquire);
    // The explicit runtime profile controls the raw/fallback register surface;
    // it must not discard an exact compiler-derived DartCallLayout already
    // bound to this physical entry. Closure stack arguments and the hidden
    // ArgumentsDescriptor in particular are only exposed through that verified
    // layout.
    const auto call_layout = dartplant::FindRuntimeCallLayoutLocked(runtime, method);
    return FinishHook(
        runtime,
        dartplant::InstallCallbackHook(
            method, *profile, *options, 0, out_hook, nullptr,
            dartplant::RuntimeIsolateGroup(runtime).live_vm_null_value, runtime->generation,
            generation, dartplant::RuntimeIsolateGroup(runtime).live_vm_bool_true_value,
            dartplant::RuntimeIsolateGroup(runtime).live_vm_bool_false_value, call_layout));
}

extern "C" DartPlantStatus dartplant_runtime_add_listener(DartPlantRuntime* runtime,
                                                          const DartPlantMethod* method,
                                                          const DartPlantHookOptions* options,
                                                          int32_t priority,
                                                          DartPlantListener** out_listener) {
    if (runtime == nullptr || method == nullptr || options == nullptr || out_listener == nullptr) {
        dartplant::SetLastError("runtime listener arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) {
        dartplant::SetLastError("runtime is closing or destroyed");
        return DARTPLANT_RUNTIME_NOT_READY;
    }

    std::lock_guard lock(runtime->mutex);
    BeginHookDiagnostics(runtime);
    if (!dartplant::RuntimeReadyForMethodOperation(runtime, method)) {
        return RejectHook(runtime, DARTPLANT_RUNTIME_NOT_READY,
                          DARTPLANT_REJECT_LIVE_VM_UNAVAILABLE,
                          "runtime is not ready for method listeners");
    }
    if (!runtime->profile_matched) {
        return RejectHook(runtime, DARTPLANT_PROFILE_MISMATCH, DARTPLANT_REJECT_MODULE_NOT_FOUND,
                          "runtime app image is not matched");
    }
    if (!dartplant::IsCurrentRuntimeMethod(runtime, method)) {
        return RejectHook(runtime, DARTPLANT_RUNTIME_NOT_READY, DARTPLANT_REJECT_STALE_GENERATION,
                          "method belongs to a stale or different runtime generation");
    }
    return FinishHook(runtime, dartplant::AttachRuntimeListenerLocked(
                                   runtime, method, *options, priority, out_listener,
                                   dartplant::FindRuntimeCallLayoutLocked(runtime, method)));
}

DartPlantStatus dartplant::AttachRuntimeListenerLocked(
    DartPlantRuntime* runtime, const DartPlantMethod* method, const DartPlantHookOptions& options,
    int32_t priority, DartPlantListener** out_listener,
    const std::shared_ptr<const abi::DartCallLayout>& layout,
    std::shared_ptr<std::atomic_bool> admission) {
    const auto& group = RuntimeIsolateGroup(runtime);
    auto status = AddCallbackListenerForMethod(
        method, options, priority, out_listener, runtime->generation,
        method->expected_runtime_generation, group.live_vm_null_value,
        group.live_vm_bool_true_value, group.live_vm_bool_false_value, layout, admission);
    if (status != DARTPLANT_NOT_INITIALIZED) return status;
    return InstallCallbackHook(method, runtime->profile.profile, options, priority, nullptr,
                               out_listener, group.live_vm_null_value, runtime->generation,
                               method->expected_runtime_generation, group.live_vm_bool_true_value,
                               group.live_vm_bool_false_value, layout, std::move(admission));
}

extern "C" DartPlantStatus dartplant_remove_listener(DartPlantListener* listener) {
    if (listener == nullptr || listener->record == nullptr || listener->hook == nullptr) {
        dartplant::SetLastError("listener is null");
        return DARTPLANT_INVALID_ARGUMENT;
    }

    DartPlantHook* hook = listener->hook;
    bool remove_hook = false;
    {
        std::lock_guard lock(hook->mutex);
        listener->record->active.store(false, std::memory_order_release);
        hook->listeners.erase(
            std::remove_if(hook->listeners.begin(), hook->listeners.end(),
                           [listener](const auto& record) { return record == listener->record; }),
            hook->listeners.end());
        remove_hook = hook->listeners.empty() &&
                      (hook->state == dartplant::HookRecordState::kInstalled ||
                       hook->state == dartplant::HookRecordState::kFailed ||
                       hook->state == dartplant::HookRecordState::kFailedAfterPublished);
    }
    dartplant::ReleaseListenerVmAdapterIfIdle(listener->record);
    return remove_hook ? dartplant::RemoveHook(hook) : DARTPLANT_OK;
}

extern "C" void dartplant_release_listener(DartPlantListener* listener) {
    if (listener == nullptr) return;
    if (listener->record != nullptr &&
        listener->record->in_flight.load(std::memory_order_acquire) != 0) {
        dartplant::SetLastError(
            "listener is still referenced by an in-flight invocation; remove and wait for idle");
        return;
    }
    if (dartplant_remove_listener(listener) != DARTPLANT_OK) return;
    if (listener->hook != nullptr) {
        std::lock_guard lock(listener->hook->mutex);
        if (listener->hook->listener_handles != 0) {
            --listener->hook->listener_handles;
        }
    }
    delete listener;
}

extern "C" uint8_t dartplant_listener_is_active(const DartPlantListener* listener) {
    return listener != nullptr && listener->record != nullptr &&
                   listener->record->active.load(std::memory_order_acquire) &&
                   (listener->record->admission == nullptr ||
                    listener->record->admission->load(std::memory_order_acquire)) &&
                   (listener->record->runtime_generation == nullptr ||
                    listener->record->runtime_generation->load(std::memory_order_acquire) ==
                        listener->record->expected_runtime_generation)
               ? 1
               : 0;
}

extern "C" uint8_t dartplant_listener_is_idle(const DartPlantListener* listener) {
    return listener != nullptr && listener->record != nullptr &&
                   listener->record->in_flight.load(std::memory_order_acquire) == 0
               ? 1
               : 0;
}
