// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "semantic_probe.h"

#include <android/log.h>

#include <iterator>
#include <string>
#include <string_view>

#include "dartplant/runtime.h"
#include "fixture_host.h"
#include "hook_plan_sites.h"
#include "p6_int64_sidecar.h"
#include "semantic_consumer.h"

namespace {

constexpr char kMethods[] = "package:dartplant_fixture/method_counterexamples.dart";
constexpr char kCases[] = "package:dartplant_fixture/semantic_probe.dart";
constexpr char kMain[] = "package:dartplant_fixture/main.dart";
constexpr uint32_t kDefault = 1u << DARTPLANT_ENTRY_DEFAULT;

// The enum order matches _Target in semantic_probe.dart. Each entry is a
// separate, serial, resident-mutator experiment with a quiescent unhook.
struct Target {
    const char* library;
    const char* cls;
    const char* name;
};
constexpr Target kTargets[] = {
    {kMain, "Global", "verifiedAbiInt64"},
    {kMethods, "StaticSubject", "evaluate"},
    {kMain, "Global", "verifiedAbiInt64"},
    {kMain, "Global", "verifiedAbiInt64"},
    {kMethods, "MethodMembers", "MethodMembers.named"},
    {kMethods, "MethodMembers", "MethodMembers.checked"},
    {kMethods, "MethodMembers", "get:value"},
    {kMethods, "MethodMembers", "set:value"},
    {kMethods, "MethodMembers", "+"},
    {kMethods, "MethodMembers", "call"},
    {kMethods, "MethodGeneric", "pair"},
    {kMethods, "MethodSubject", "evaluate"},
    {kCases, "Global", "semanticCalculate"},
    {kCases, "Global", "semanticThrow"},
    {kCases, "Global", "semanticRecursive"},
    {kCases, "Global", "semanticNullable"},
    {kCases, "Global", "semanticRecord"},
    {kCases, "SemanticLate", "initialize"},
};
enum : uint32_t { kFull, kLive, kArtifact, kConsumer };

struct Probe {
    uint32_t target = 0;
    DartPlantRuntime* runtime = nullptr;
    DartPlantRuntime* images = nullptr;
    DartPlantHookPlan* plan = nullptr;
    DartPlantHookHandle* handle = nullptr;
    bool owns_default = false;
    bool removed = false;
    bool valid = true;
    uint64_t enters = 0, leaves = 0, exceptions = 0;
    bool typed() const { return target == kFull || target == kArtifact || target == kConsumer; }
} probe;

void Enter(DartPlantInvocation* invocation, void*) {
    ++probe.enters;
    if (dartplant_invocation_phase(invocation) != DARTPLANT_INVOCATION_ENTER ||
        !dartplant_invocation_logical_method(invocation) ||
        dartplant_invocation_identity_ambiguous(invocation) ||
        bool(dartplant_invocation_has_verified_abi(invocation)) != probe.typed()) {
        probe.valid = false;
        return;
    }
    if (!probe.typed()) {
        if (probe.target == kLive) {
            DartPlantValue value{};
            value.kind = DARTPLANT_VALUE_INT64;
            value.raw = 42;
            if (dartplant_invocation_set_argument(invocation, 0, &value) !=
                    DARTPLANT_UNSUPPORTED_ABI ||
                dartplant_invocation_set_result(invocation, &value) != DARTPLANT_UNSUPPORTED_ABI)
                probe.valid = false;
        }
        return;
    }
    DartPlantValue value{};
    if (dartplant_invocation_get_argument(invocation, 0, &value) != DARTPLANT_OK ||
        value.kind != DARTPLANT_VALUE_INT64) {
        probe.valid = false;
        return;
    }
    if (value.raw == 9) {
        value.raw = 103;
        if (dartplant_invocation_skip_original(invocation) != DARTPLANT_OK ||
            dartplant_invocation_set_result(invocation, &value) != DARTPLANT_OK ||
            !dartplant_invocation_is_original_skipped(invocation))
            probe.valid = false;
    } else {
        value.raw += 3;
        if (dartplant_invocation_set_argument(invocation, 0, &value) != DARTPLANT_OK ||
            dartplant_invocation_call_original(invocation) != DARTPLANT_OK)
            probe.valid = false;
    }
}

void Leave(DartPlantInvocation* invocation, void*) {
    ++probe.leaves;
    if (dartplant_invocation_phase(invocation) != DARTPLANT_INVOCATION_LEAVE) probe.valid = false;
    if (!probe.typed()) return;
    DartPlantValue result{};
    if (dartplant_invocation_get_result(invocation, &result) != DARTPLANT_OK ||
        result.kind != DARTPLANT_VALUE_INT64) {
        probe.valid = false;
        return;
    }
    result.raw += 17;
    if (dartplant_invocation_set_result(invocation, &result) != DARTPLANT_OK) probe.valid = false;
}

void Exception(DartPlantInvocation* invocation, void*) {
    ++probe.exceptions;
    if (dartplant_invocation_phase(invocation) != DARTPLANT_INVOCATION_EXCEPTION)
        probe.valid = false;
}

// A fresh IMAGES_READY runtime never obtains a live Function directory. The
// very same registered bundles must miss the live-only target and independently
// resolve the artifact-only target. Never disable normal resolver cross-checks.
bool ImagesOnly(const DartPlantMethodQuery& query) {
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    DartPlantRuntimeInfo info{};
    info.struct_size = sizeof(info);
    if (dartplant_runtime_create(&profile, &probe.images) != DARTPLANT_OK ||
        dartplant_runtime_refresh_modules(probe.images) != DARTPLANT_OK ||
        dartplant_runtime_get_info(probe.images, &info) != DARTPLANT_OK ||
        info.state != DARTPLANT_RUNTIME_IMAGES_READY || info.live_function_index_ready)
        return false;
    if (probe.target == kArtifact) {
#if defined(DARTPLANT_DART_PLANT_P6_INT64_ABI_EVIDENCE_AVAILABLE)
        auto stale = kDartPlantP6Int64SnapshotIndex;
        stale.module_build_id = "00000000000000000000000000000000";
        const auto rejection = dartplant_runtime_register_snapshot_index(probe.images, &stale);
        if (rejection != DARTPLANT_PROFILE_MISMATCH) return false;
        const auto exact = dartplant_runtime_register_snapshot_index(
            probe.images, &kDartPlantP6Int64SnapshotIndex);
        __android_log_print(ANDROID_LOG_INFO, "DartPlantSemantic",
                            "artifact stale=%d exact=%d live=%u", rejection, exact,
                            info.live_function_index_ready);
        return exact == DARTPLANT_OK;
#else
        return false;
#endif
    }
    DartPlantMethod* unavailable = nullptr;
    const auto status = dartplant_runtime_find_method(probe.images, &query, &unavailable);
    const bool absent = status == DARTPLANT_RUNTIME_NOT_READY && !unavailable;
    __android_log_print(ANDROID_LOG_INFO, "DartPlantSemantic",
                        "live control images_only_lookup=%d absent=%d", status, absent);
    dartplant_release_method(unavailable);
    return absent;
}

bool ValidateEvidence(DartPlantMethod* method) {
    DartPlantMethodAbiInfo abi{};
    abi.struct_size = sizeof(abi);
    const auto status = dartplant_runtime_get_method_abi_info(probe.runtime, method, &abi);
    __android_log_print(ANDROID_LOG_INFO, "DartPlantSemantic",
                        "target=%s abi_status=%d state=%d typed=%u", kTargets[probe.target].name,
                        status, abi.state, abi.has_verified_call_layout);
    if (status != DARTPLANT_OK || bool(abi.has_verified_call_layout) != probe.typed()) return false;
    if (probe.target == kFull) {
#if defined(DARTPLANT_DART_PLANT_P6_INT64_ABI_EVIDENCE_AVAILABLE)
        auto conflict = kDartPlantP6Int64AbiEvidence;
        conflict.function_name = "wrongFunction";
        return dartplant_runtime_register_compiler_abi_evidence(probe.runtime, method, &conflict) ==
               DARTPLANT_PROFILE_MISMATCH;
#else
        return false;
#endif
    }
    return true;
}

bool Build(DartPlantRuntime* runtime) {
    const auto& target = kTargets[probe.target];
    const DartPlantMethodQuery query{
        sizeof(query), target.library, target.cls, target.name, "", DARTPLANT_ENTRY_DEFAULT};
    // Every selector also runs alone after the simple facade released the host.
    if (dartplant_fixture::InstallLocalGateHost() != DARTPLANT_OK) return false;
    if (probe.target == kConsumer) {
        DartPlantInitInfo init{};
        init.struct_size = sizeof(init);
        init.version = DARTPLANT_INIT_API_VERSION;
        if (dartplant_is_initialized() || dartplant_init(&init) != DARTPLANT_OK) return false;
        probe.owns_default = true;
        if (semantic_consumer::Build(&probe.plan) != DARTPLANT_OK) return false;
    } else {
        if ((probe.target == kLive || probe.target == kArtifact) && !ImagesOnly(query))
            return false;
        probe.runtime = probe.target == kArtifact ? probe.images : runtime;
        if (probe.target == kLive) {
            auto missing = query;
            missing.function_name = "missingSemanticMethod";
            DartPlantMethod* unknown = nullptr;
            const auto status = dartplant_runtime_find_method(runtime, &missing, &unknown);
            const bool rejected = status == DARTPLANT_METHOD_NOT_FOUND && !unknown;
            dartplant_release_method(unknown);
            if (!rejected) return false;
        }
        DartPlantMethod* method = nullptr;
        const bool planned =
            dartplant_runtime_find_method(probe.runtime, &query, &method) == DARTPLANT_OK &&
            ValidateEvidence(method) &&
            dartplant_runtime_build_hook_plan(probe.runtime, method, kDefault, &probe.plan) ==
                DARTPLANT_OK;
        dartplant_release_method(method);
        if (!planned) return false;
        if (query.library_uri == kCases &&
            std::string_view(query.function_name) == "semanticThrow") {
#if defined(DARTPLANT_FIXTURE_SITES)
            auto stale = kSemanticHandlers;
            stale.fingerprint = "stale";
            if (dartplant_runtime_bind_hook_plan_exception_handlers(runtime, probe.plan, &stale) !=
                DARTPLANT_FINGERPRINT_MISMATCH)
                return false;
            if (dartplant_runtime_bind_hook_plan_exception_handlers(
                    runtime, probe.plan, &kSemanticHandlers) != DARTPLANT_OK)
                return false;
#else
            return false;
#endif
        }
    }
    DartPlantHookCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    const auto status = dartplant_hook_plan_get_coverage(probe.plan, &receipt);
    __android_log_print(ANDROID_LOG_INFO, "DartPlantSemantic",
                        "target_id=%u target=%s.%s plan=%d evidence=%d entry_status=%d targets=%u",
                        probe.target, target.cls, target.name, status, receipt.entries[0],
                        receipt.entry_status[0], receipt.physical_target_count);
    return status == DARTPLANT_OK && receipt.requested_entry_mask == kDefault &&
           receipt.proven_entry_mask == kDefault && receipt.installed_entry_mask == 0 &&
           receipt.physical_target_count == 1 && receipt.target_indices[0] == 0 &&
           receipt.requested_coverage_complete && !receipt.all_entries_covered;
}

// Emit two complete, bounded snapshots. CI checks that the original Dart
// replay after removal cannot increment any individual return or caller row.
bool ReportTarget(const char* phase, const DartPlantTargetReceipt& target) {
    auto sites = [](auto query, size_t count, std::string* rows) {
        // Bound a single record well below the Android log payload limit.
        if (!count || count > 32) return false;
        for (size_t i = 0; i < count; ++i) {
            DartPlantSiteHits site{};
            if (query(probe.handle, 0, i, &site) != DARTPLANT_OK || !site.pc) return false;
            if (i) rows->push_back(',');
            *rows += std::to_string(site.pc) + "=" + std::to_string(site.hits);
        }
        return true;
    };
    std::string returns, callers;
    if (!sites(dartplant_hook_handle_get_return_site, target.return_sites, &returns) ||
        !sites(dartplant_hook_handle_get_observed_caller, target.observed_callers, &callers))
        return false;
    __android_log_print(
        ANDROID_LOG_INFO, "DartPlantSemantic",
        "target_id=%u phase=%s entries=%llu leaves=%llu unwinds=%llu physical=%llu "
        "ret=%zu/%zu all=%u paired=%u callers=%zu unclassified=%llu returns=%s origins=%s",
        probe.target, phase, static_cast<unsigned long long>(target.entries),
        static_cast<unsigned long long>(target.leaves),
        static_cast<unsigned long long>(target.unwinds),
        static_cast<unsigned long long>(target.physical_returns), target.observed_returns,
        target.return_sites, unsigned(target.all_known_returns_observed),
        unsigned(target.exits_accounted), target.observed_callers,
        static_cast<unsigned long long>(target.unclassified_callers), returns.c_str(),
        callers.c_str());
    return true;
}

bool Read(bool installed, DartPlantSemanticCoverageReceipt* receipt, const char* phase = nullptr) {
    receipt->struct_size = sizeof(*receipt);
    if (!probe.handle || !dartplant_hook_handle_is_idle(probe.handle) ||
        dartplant_hook_handle_get_semantic_coverage(probe.handle, receipt) != DARTPLANT_OK ||
        receipt->installed_entry_mask != (installed ? kDefault : 0) ||
        receipt->typed_layout_target_mask != (installed && probe.typed() ? 1u : 0u) || !probe.valid)
        return false;
    DartPlantTargetReceipt target{};
    target.struct_size = sizeof(target);
    if (dartplant_hook_handle_get_target_receipt(probe.handle, 0, &target) != DARTPLANT_OK ||
        target.entries != receipt->target_hits[0] || target.leaves != receipt->leave_count ||
        target.unwinds != receipt->exception_count || (target.entries && !target.exits_accounted))
        return false;
    if (phase && !ReportTarget(phase, target)) return false;
    if (!installed && target.leaves && (!target.physical_returns || !target.observed_callers))
        return false;
    if (probe.target == kConsumer)
        return semantic_consumer::Valid(receipt->target_hits[0], receipt->leave_count);
    return probe.enters == receipt->target_hits[0] && probe.leaves == receipt->leave_count &&
           probe.exceptions == receipt->exception_count;
}

bool Install() {
    if (!probe.plan || probe.handle) return false;
    const DartPlantHookOptions options{sizeof(options), 0, Enter, Leave, nullptr, nullptr};
    const auto status =
        probe.target == kConsumer
            ? semantic_consumer::Install(probe.plan, &probe.handle)
            : dartplant_runtime_install_hook_plan(probe.runtime, probe.plan, &options,
                                                  DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &probe.handle);
    __android_log_print(ANDROID_LOG_INFO, "DartPlantSemantic",
                        "target_id=%u target=%s install=%d handle=%d", probe.target,
                        kTargets[probe.target].name, status, probe.handle != nullptr);
    if (status != DARTPLANT_OK || !probe.handle ||
        dartplant_hook_handle_set_exception_callback(probe.handle, Exception, nullptr) !=
            DARTPLANT_OK)
        return false;
    DartPlantSemanticCoverageReceipt receipt{};
    return Read(true, &receipt) && receipt.target_hits[0] == 0 && receipt.leave_count == 0 &&
           receipt.exception_count == 0;
}

bool Unhook() {
    DartPlantSemanticCoverageReceipt receipt{};
    const bool before = Read(true, &receipt, "active");
    if (!probe.handle || dartplant_unhook_handle(probe.handle) != DARTPLANT_OK ||
        dartplant_hook_handle_is_active(probe.handle))
        return false;
    probe.removed = true;
    const bool valid = Read(false, &receipt) && before;
    __android_log_print(
        valid ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantSemantic",
        "target_id=%u target=%s removed_mask=%u observed=%llu leaves=%llu exceptions=%llu valid=%d",
        probe.target, kTargets[probe.target].name, receipt.installed_entry_mask,
        static_cast<unsigned long long>(receipt.target_hits[0]),
        static_cast<unsigned long long>(receipt.leave_count),
        static_cast<unsigned long long>(receipt.exception_count), valid);
    return valid;
}

bool Release() {
    if (probe.handle) {
        if (!probe.removed || dartplant_hook_handle_is_active(probe.handle) ||
            !dartplant_hook_handle_is_idle(probe.handle))
            return false;
        dartplant_release_hook_handle(probe.handle);
    }
    dartplant_release_hook_plan(probe.plan);
    if (probe.images) dartplant_runtime_destroy(probe.images);
    if (probe.owns_default) dartplant_shutdown();
    probe = {};
    return true;
}

}  // namespace

uint64_t RunSemanticProbe(DartPlantRuntime* runtime, uint32_t operation, uint32_t target) {
    if (!runtime || target >= std::size(kTargets)) return 0;
    bool ok = false;
    if (operation == 0) {
        if (probe.plan || probe.handle || probe.images || probe.owns_default) return 0;
        probe.target = target;
        ok = Build(runtime);
    } else if (target != probe.target) {
        return 0;
    } else if (operation == 1) {
        ok = Install();
    } else if (operation == 2 || operation == 3) {
        // Small bounded scenarios. Reserve UINT64_MAX for an invalid snapshot.
        DartPlantSemanticCoverageReceipt receipt{};
        if (!Read(operation == 2, &receipt, operation == 3 ? "restored" : nullptr) ||
            receipt.target_hits[0] > 255 || receipt.leave_count > 255 ||
            receipt.exception_count > 255)
            return UINT64_MAX;
        return receipt.target_hits[0] | (receipt.leave_count << 8) |
               (receipt.exception_count << 16);
    } else if (operation == 4) {
        ok = Unhook();
    } else if (operation == 5) {
        ok = Release();
    }
    if (!ok)
        __android_log_print(ANDROID_LOG_ERROR, "DartPlantSemantic",
                            "target=%s.%s operation=%u error=%s", kTargets[target].cls,
                            kTargets[target].name, operation, dartplant_last_error());
    return ok ? 1 : 0;
}
