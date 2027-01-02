#include <android/log.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>

#include "core/internal.h"
#include "dart_api.h"
#include "dart_api_adapter.h"
#include "dart_api_dl.h"
#include "dartplant/advanced/live_vm.h"
#include "dartplant/invocation.h"
#include "dartplant/native_api.h"
#include "dartplant/runtime.h"
#include "dartplant/runtime_profile.h"
#include "deferred_lifecycle_contract.h"
#include "fixture_host.h"
#include "hook_plan_probe.h"
#include "runtime/flutter_snapshot_internal.h"
#include "runtime/runtime_internal.h"
#include "runtime/snapshot_index.h"
#include "semantic_probe.h"
#include "simple_facade_consumer.h"
#include "vm/abi/resolver.h"
#include "vm/live_vm_internal.h"
#include "vm/runtime_profiles.h"
#if __has_include("ordinary_aot_sidecar.h")
#include "ordinary_aot_sidecar.h"
#else
#define DARTPLANT_ORDINARY_AOT_SIDECAR_AVAILABLE 0
#endif
#if __has_include("p6_forced_stack_closure_sidecar.h")
#include "p6_forced_stack_closure_sidecar.h"
#endif
#if __has_include("type_arguments_closure_sidecar.h")
#include "type_arguments_closure_sidecar.h"
#endif

namespace {

DartPlantFlutterVmAdapter* g_flutter_vm_adapter = nullptr;

constexpr char kTag[] = "DartPlantFixture";

DartPlantRuntime* g_runtime = nullptr;
DartPlantMethod* g_instrumented_add = nullptr;
DartPlantMethod* g_add_int = nullptr;
DartPlantMethod* g_echo_object = nullptr;
DartPlantMethod* g_negate_bool = nullptr;
DartPlantMethod* g_signature_probe = nullptr;
DartPlantMethod* g_verified_abi_double = nullptr;
DartPlantMethod* g_multi_owner_exception_method = nullptr;
DartPlantMethod* g_forced_stack_closure = nullptr;
DartPlantMethod* g_type_arguments_closure = nullptr;
DartPlantHook* g_instrumented_add_hook = nullptr;
DartPlantHook* g_multi_owner_exception_hook = nullptr;
DartPlantHook* g_forced_stack_closure_hook = nullptr;
DartPlantHook* g_type_arguments_closure_hook = nullptr;
DartPlantHook* g_echo_object_hook = nullptr;
DartPlantHook* g_negate_bool_hook = nullptr;
DartPlantHookHandle* g_verified_abi_double_hook = nullptr;
DartPlantHookHandle* g_verified_abi_double_observer_hook = nullptr;
DartPlantListener* g_add_int_listener = nullptr;
DartPlantFlutterSnapshotInfo g_snapshot_info{};
void* g_api_dl_data = nullptr;
std::string g_snapshot_module_name;
std::string g_snapshot_module_path;
std::string g_snapshot_module_build_id;
std::string g_snapshot_hash;
std::string g_snapshot_features;
std::string g_snapshot_profile_name;
std::atomic_flag g_object_bridge_probe = ATOMIC_FLAG_INIT;
DartPlantObjectHandle* g_weak_object_handle = nullptr;
DartPlantObjectHandle* g_replacement_object_handle = nullptr;
std::atomic<uint32_t> g_object_callback_count = 0;
std::atomic<uint64_t> g_instrumented_add_enter = 0;
std::atomic<uint64_t> g_instrumented_add_leave = 0;
std::atomic<uint64_t> g_instrumented_add_last_result = 0;
std::atomic<uint64_t> g_live_vm_probe_ok = 0;
std::atomic<uint64_t> g_live_vm_probe_failed = 0;
std::atomic_bool g_runtime_live_vm_ready{false};
std::atomic_bool g_shared_policy_ok{false};
std::atomic_bool g_shared_identity_ambiguous_seen{false};
std::atomic_bool g_expect_deduplicated_shared_code{false};
std::atomic<uint64_t> g_add_int_listener_enter = 0;
std::atomic_bool g_add_int_listener_identity_ok{false};
std::atomic<uint64_t> g_null_passthrough_count = 0;
std::atomic<uint64_t> g_null_result_overrides = 0;
std::atomic<uint64_t> g_null_result_count = 0;
std::atomic<uint64_t> g_null_semantic_failures = 0;
std::atomic<uint64_t> g_bool_true_results = 0;
std::atomic<uint64_t> g_bool_false_results = 0;
std::atomic<uint64_t> g_bool_semantic_failures = 0;
std::atomic<uint64_t> g_verified_abi_double_enter = 0;
std::atomic<uint64_t> g_verified_abi_double_leave = 0;
std::atomic<uint64_t> g_verified_abi_double_failures = 0;
std::atomic<uint64_t> g_verified_abi_double_observer_enter = 0;
std::atomic<uint64_t> g_forced_stack_closure_enter = 0;
std::atomic<uint64_t> g_forced_stack_closure_failures = 0;
std::atomic<uint64_t> g_type_arguments_enter = 0;
std::atomic<uint64_t> g_type_arguments_failures = 0;
std::atomic<uint64_t> g_type_arguments_gc_api_calls = 0;
std::atomic<uint64_t> g_type_arguments_vector_before = 0;
std::atomic<uint64_t> g_type_arguments_vector_after = 0;
std::atomic<uint64_t> g_type_arguments_element_before = 0;
std::atomic<uint64_t> g_type_arguments_element_after = 0;
std::atomic<uint64_t> g_type_arguments_parameter_before = 0;
std::atomic<uint64_t> g_type_arguments_parameter_after = 0;
std::atomic<Dart_Port> g_type_arguments_pressure_port{ILLEGAL_PORT};
std::atomic_bool g_type_arguments_vector_relocated{false};
std::atomic_bool g_type_arguments_element_relocated{false};
std::atomic_bool g_type_arguments_parameter_relocated{false};
std::atomic_bool g_type_arguments_callback_passed{false};
std::atomic_bool g_type_arguments_require_relocation{true};
std::atomic_bool g_artifact_lifecycle_passed{false};
std::atomic<uint64_t> g_snapshot_offset_proof{0};
dartplant_fixture::DeferredPreloadReceipt g_deferred_preload{};
std::atomic<int32_t> g_cold_bootstrap_status{-1};
std::thread g_cold_bootstrap_thread;
std::atomic<uint64_t> g_next_root_session{1};
std::mutex g_root_lifecycle_mutex;
uint64_t g_root_session = 0;

struct MultiOwnerObservation {
    uint64_t isolate_group = 0;
    uint64_t engine_epoch = 0;
    uint64_t group_epoch = 0;
    uint64_t generation = 0;
    uint32_t image_count = 0;
};

std::mutex g_multi_owner_mutex;
std::array<MultiOwnerObservation, 10> g_multi_owner_observations{};
std::array<DartPlantMethod*, 10> g_multi_group_methods{};
std::atomic_uint64_t g_shutdown_groups_drained{0};
DartPlantMethod* g_multi_owner_retained_b_method = nullptr;
DartPlantListener* g_multi_owner_listener = nullptr;
DartPlantListener* g_multi_owner_exception_listener = nullptr;
std::atomic<uint32_t> g_multi_owner_listener_label{0};
std::atomic<uint64_t> g_multi_owner_listener_enter{0};
std::atomic<uint64_t> g_multi_owner_listener_leave{0};
std::atomic_bool g_multi_owner_listener_logical_target_ok{false};
std::thread g_multi_owner_retire_worker;
std::atomic_bool g_multi_owner_retire_enabled{false};
std::atomic_bool g_multi_owner_retire_entered{false};
std::atomic_bool g_multi_owner_retire_finished{false};
std::atomic_bool g_multi_owner_retire_overlap_ok{false};
std::atomic_bool g_multi_owner_retire_owner_ok{false};
std::atomic_bool g_multi_owner_retire_timeout{false};
std::atomic<uint64_t> g_multi_owner_retire_status{0};
std::atomic<uint32_t> g_multi_owner_exception_label{0};
std::atomic<uint64_t> g_multi_owner_exception_enter{0};
std::atomic<uint64_t> g_multi_owner_exception_leave{0};
std::atomic<uint64_t> g_multi_owner_exception_unwind{0};
std::atomic_bool g_multi_owner_exception_owner_ok{false};
std::atomic_bool g_multi_owner_exception_objects_ok{false};
std::atomic_bool g_multi_owner_exception_objects_available{false};
std::atomic_bool g_multi_owner_exception_phase_ok{false};

void ReleaseMultiOwnerExceptionHook();

void LogFailure(const char* operation) {
    __android_log_print(ANDROID_LOG_ERROR, kTag, "%s: %s", operation, dartplant_last_error());
}

void StoreSnapshotInfo(const DartPlantFlutterSnapshotInfo& source) {
    const auto copy = [](const char* value) { return value == nullptr ? std::string{} : value; };
    g_snapshot_module_name = copy(source.module_name);
    g_snapshot_module_path = copy(source.module_path);
    g_snapshot_module_build_id = copy(source.module_build_id);
    g_snapshot_hash = copy(source.snapshot_hash);
    g_snapshot_features = copy(source.snapshot_features);
    g_snapshot_profile_name = copy(source.profile_name);

    g_snapshot_info = source;
    g_snapshot_info.module_name = g_snapshot_module_name.c_str();
    g_snapshot_info.module_path = g_snapshot_module_path.c_str();
    g_snapshot_info.module_build_id = g_snapshot_module_build_id.c_str();
    g_snapshot_info.snapshot_hash = g_snapshot_hash.c_str();
    g_snapshot_info.snapshot_features = g_snapshot_features.c_str();
    g_snapshot_info.profile_name = g_snapshot_profile_name.c_str();
}

void ClearStoredSnapshotInfo() {
    g_snapshot_info = {};
    g_snapshot_module_name.clear();
    g_snapshot_module_path.clear();
    g_snapshot_module_build_id.clear();
    g_snapshot_hash.clear();
    g_snapshot_features.clear();
    g_snapshot_profile_name.clear();
}

uint64_t VerifySnapshotOffsetPublicAndLegacy() {
    constexpr uint64_t kRawSectionMismatch = 1U << 0;
    constexpr uint64_t kRawRangeMismatch = 1U << 1;
    constexpr uint64_t kRawResolved = 1U << 2;
    constexpr uint64_t kLegacyHashMismatch = 1U << 3;
    constexpr uint64_t kLegacyResolved = 1U << 4;
    if (g_snapshot_info.snapshot_hash == nullptr || g_snapshot_info.snapshot_hash[0] == '\0' ||
        g_snapshot_info.isolate_instructions_size < 4 ||
        g_snapshot_info.isolate_instructions_va == UINT64_MAX) {
        return 0;
    }

    DartPlantAddressQuery raw = {
        .struct_size = sizeof(DartPlantAddressQuery),
        .module_name = "libapp.so",
        .address = 0,
        .address_kind = DARTPLANT_ADDRESS_SNAPSHOT_OFFSET,
        .code_size = 4,
        .expected_build_id = nullptr,
        .expected_fingerprint = nullptr,
        .section_va = g_snapshot_info.isolate_instructions_va + 1,
    };
    void* backup = nullptr;
    DartPlantHook* hook = nullptr;
    uint64_t result =
        dartplant_hook_address(&raw, nullptr, &backup, &hook) == DARTPLANT_UNSUPPORTED_ADDRESS_KIND
            ? kRawSectionMismatch
            : 0;

    raw.section_va = g_snapshot_info.isolate_instructions_va;
    raw.address = g_snapshot_info.isolate_instructions_size - 2;
    result |=
        dartplant_hook_address(&raw, nullptr, &backup, &hook) == DARTPLANT_UNSUPPORTED_ADDRESS_KIND
            ? kRawRangeMismatch
            : 0;

    raw.address = 0;
    result |= dartplant_hook_address(&raw, nullptr, &backup, &hook) == DARTPLANT_INVALID_ARGUMENT
                  ? kRawResolved
                  : 0;

    const auto metadata_for = [](const char* hash) {
        return std::string("{\"format\":1,\"snapshot_hash\":\"") + hash +
               "\",\"module\":{\"soname\":\"libapp.so\"},\"methods\":[{"
               "\"library_uri\":\"package:fixture/snapshot.dart\",\"name\":\"probe\","
               "\"entry_kind\":0,\"address_kind\":3,\"code_section_va\":" +
               std::to_string(g_snapshot_info.isolate_instructions_va) +
               ",\"code_offset\":0,\"code_size\":4}]}";
    };
    const DartPlantMethodQuery legacy_query = {
        .struct_size = sizeof(DartPlantMethodQuery),
        .library_uri = "package:fixture/snapshot.dart",
        .class_name = nullptr,
        .function_name = "probe",
        .signature = nullptr,
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    if (dartplant_initialize_from_json(metadata_for("00000000000000000000000000000000").c_str()) ==
        DARTPLANT_OK) {
        result |=
            dartplant_find_method(&legacy_query, &method) == DARTPLANT_UNSUPPORTED_ADDRESS_KIND
                ? kLegacyHashMismatch
                : 0;
    }
    if (dartplant_initialize_from_json(metadata_for(g_snapshot_info.snapshot_hash).c_str()) ==
            DARTPLANT_OK &&
        dartplant_find_method(&legacy_query, &method) == DARTPLANT_OK) {
        result |= kLegacyResolved;
        dartplant_release_method(method);
    }
    return result;
}

bool SnapshotHasExactFeature(const char* features, const char* expected) {
    if (features == nullptr || expected == nullptr || expected[0] == '\0') return false;
    const size_t expected_length = std::strlen(expected);
    const char* cursor = features;
    while (*cursor != '\0') {
        while (*cursor == ' ' || *cursor == '\t' || *cursor == '\n' || *cursor == '\r') ++cursor;
        if (*cursor == '\0') break;
        const char* end = cursor;
        while (*end != '\0' && *end != ' ' && *end != '\t' && *end != '\n' && *end != '\r') {
            ++end;
        }
        if (static_cast<size_t>(end - cursor) == expected_length &&
            std::memcmp(cursor, expected, expected_length) == 0) {
            return true;
        }
        cursor = end;
    }
    return false;
}

bool ResolveRetainedClosureFunction(Dart_Handle closure_handle, uintptr_t expected_entry,
                                    uint64_t* out_closure_raw, uint64_t* out_function_raw,
                                    uint32_t* out_field_offset) {
    if (closure_handle == nullptr || out_closure_raw == nullptr || out_function_raw == nullptr ||
        out_field_offset == nullptr || g_runtime == nullptr ||
        !dartplant::RuntimeIsolateGroup(g_runtime).live_vm_context.has_value() ||
        g_snapshot_info.snapshot_hash == nullptr || g_snapshot_info.snapshot_hash[0] == '\0') {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "TypeArguments retained closure prerequisites failed handle=%p runtime=%p live=%u "
            "snapshot=%s",
            closure_handle, g_runtime,
            static_cast<unsigned>(
                g_runtime != nullptr &&
                dartplant::RuntimeIsolateGroup(g_runtime).live_vm_context.has_value()),
            g_snapshot_info.snapshot_hash == nullptr ? "<null>" : g_snapshot_info.snapshot_hash);
        return false;
    }
    const auto* profile = dartplant::FindRuntimeProfileBySnapshot(
        g_snapshot_info.snapshot_hash, g_snapshot_info.profile_name == nullptr
                                           ? std::string_view{}
                                           : std::string_view{g_snapshot_info.profile_name});
    if (profile == nullptr || profile->raw_object.compressed_word_size != sizeof(uint32_t)) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "TypeArguments retained closure profile unavailable profile=%p "
            "snapshot=%s profile_name=%s",
            profile, g_snapshot_info.snapshot_hash,
            g_snapshot_info.profile_name == nullptr ? "<null>" : g_snapshot_info.profile_name);
        return false;
    }

    // Dart FFI Handle is a VM LocalHandle and its ObjectPtr slot is at offset
    // zero (runtime/vm/dart_api_state.h) for every source-verified SDK row.
    uint64_t closure_raw = 0;
    std::memcpy(&closure_raw, closure_handle, sizeof(closure_raw));
    const auto& raw = profile->raw_object;
    if ((closure_raw & raw.smi_tag_mask) != raw.heap_object_tag ||
        closure_raw < raw.heap_object_tag) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "TypeArguments retained closure handle unwrap invalid handle=%p "
                            "raw=0x%llx heap_tag=%u tag_mask=%u",
                            closure_handle, static_cast<unsigned long long>(closure_raw),
                            raw.heap_object_tag, raw.smi_tag_mask);
        return false;
    }
    const uintptr_t closure_address = static_cast<uintptr_t>(closure_raw - raw.heap_object_tag);
    const uint64_t heap_base = dartplant::RuntimeIsolateGroup(g_runtime).live_vm_context->heap_base;
    if (heap_base == 0) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "TypeArguments retained closure heap base unavailable raw=0x%llx",
                            static_cast<unsigned long long>(closure_raw));
        return false;
    }

    if (profile->closure.function_offset == 0) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "TypeArguments retained closure function offset unavailable profile=%u",
                            profile->live_vm.profile_version);
        return false;
    }
    uint32_t compressed = 0;
    std::memcpy(&compressed,
                reinterpret_cast<const void*>(closure_address + profile->closure.function_offset),
                sizeof(compressed));
    if ((compressed & raw.smi_tag_mask) != raw.heap_object_tag) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "TypeArguments retained closure raw invalid closure=0x%llx "
                            "function_offset=%u compressed=0x%08x heap=0x%llx",
                            static_cast<unsigned long long>(closure_raw),
                            profile->closure.function_offset, compressed,
                            static_cast<unsigned long long>(heap_base));
        return false;
    }
    const uint64_t function_raw = heap_base + static_cast<uint64_t>(compressed);

    DartPlantDartFunctionSignatureInfo signature{};
    signature.struct_size = sizeof(signature);
    const DartPlantStatus signature_status = dartplant_live_vm_read_function_signature(
        &*dartplant::RuntimeIsolateGroup(g_runtime).live_vm_context, &g_snapshot_info, function_raw,
        &signature);
    if (signature_status != DARTPLANT_OK || signature.parameter_count != 4 ||
        signature.implicit_parameter_count != 1 || signature.fixed_parameter_count != 2 ||
        signature.optional_parameter_count != 2 || signature.type_parameter_count != 1 ||
        signature.parent_type_argument_count != 0 || signature.has_named_optional_parameters == 0 ||
        function_raw < raw.heap_object_tag) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "TypeArguments retained closure signature mismatch closure=0x%llx function=0x%llx "
            "offset=%u compressed=0x%08x status=%d params=%u implicit=%u fixed=%u optional=%u "
            "type_params=%u parent_type_args=%u named=%u",
            static_cast<unsigned long long>(closure_raw),
            static_cast<unsigned long long>(function_raw), profile->closure.function_offset,
            compressed, signature_status, signature.parameter_count,
            signature.implicit_parameter_count, signature.fixed_parameter_count,
            signature.optional_parameter_count, signature.type_parameter_count,
            signature.parent_type_argument_count,
            static_cast<unsigned>(signature.has_named_optional_parameters));
        return false;
    }

    uint64_t function_entry = 0;
    const uintptr_t function_address = static_cast<uintptr_t>(function_raw - raw.heap_object_tag);
    std::memcpy(&function_entry,
                reinterpret_cast<const void*>(function_address +
                                              profile->live_vm.function_entry_point_offset),
                sizeof(function_entry));
    if (function_entry != expected_entry) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "TypeArguments retained closure entry mismatch closure=0x%llx "
                            "function=0x%llx offset=%u entry=0x%llx expected=0x%llx",
                            static_cast<unsigned long long>(closure_raw),
                            static_cast<unsigned long long>(function_raw),
                            profile->closure.function_offset,
                            static_cast<unsigned long long>(function_entry),
                            static_cast<unsigned long long>(expected_entry));
        return false;
    }

    *out_closure_raw = closure_raw;
    *out_function_raw = function_raw;
    *out_field_offset = profile->closure.function_offset;
    return true;
}

void ResetTypeArgumentsProofState() {
    g_type_arguments_pressure_port.store(ILLEGAL_PORT, std::memory_order_release);
    g_type_arguments_enter.store(0, std::memory_order_relaxed);
    g_type_arguments_failures.store(0, std::memory_order_relaxed);
    g_type_arguments_gc_api_calls.store(0, std::memory_order_relaxed);
    g_type_arguments_vector_before.store(0, std::memory_order_relaxed);
    g_type_arguments_vector_after.store(0, std::memory_order_relaxed);
    g_type_arguments_element_before.store(0, std::memory_order_relaxed);
    g_type_arguments_element_after.store(0, std::memory_order_relaxed);
    g_type_arguments_parameter_before.store(0, std::memory_order_relaxed);
    g_type_arguments_parameter_after.store(0, std::memory_order_relaxed);
    g_type_arguments_vector_relocated.store(false, std::memory_order_release);
    g_type_arguments_element_relocated.store(false, std::memory_order_release);
    g_type_arguments_parameter_relocated.store(false, std::memory_order_release);
    g_type_arguments_callback_passed.store(false, std::memory_order_release);
}

[[maybe_unused]] void OnIntLeave(DartPlantInvocation* invocation, void*) { (void) invocation; }

[[maybe_unused]] void OnIntEnter(DartPlantInvocation* invocation, void*) {
    const DartPlantStatus status = dartplant_invocation_call_original(invocation);
    __android_log_print(ANDROID_LOG_INFO, kTag, "int invoke_original status=%d", status);
    DartPlantValue value{};
    if (status == DARTPLANT_OK &&
        dartplant_invocation_get_result(invocation, &value) == DARTPLANT_OK) {
        __android_log_print(ANDROID_LOG_INFO, kTag, "int original result raw=0x%llx",
                            static_cast<unsigned long long>(value.raw));
    }
}

void OnInstrumentedAddEnter(DartPlantInvocation* invocation, void*) {
    const bool identity_ambiguous = dartplant_invocation_identity_ambiguous(invocation) != 0;
    const uint32_t invocation_alias_count = dartplant_invocation_code_alias_count(invocation);
    if (identity_ambiguous) {
        g_shared_identity_ambiguous_seen.store(true, std::memory_order_release);
    }
    const uintptr_t expected_entry =
        g_instrumented_add == nullptr ? 0 : dartplant_method_runtime_address(g_instrumented_add);
    bool live_ok = g_runtime_live_vm_ready.load(std::memory_order_acquire);
    if (!live_ok) {
        const DartPlantStatus capture_status =
            dartplant_runtime_capture_live_vm(g_runtime, invocation);
        if (capture_status == DARTPLANT_OK) {
            g_runtime_live_vm_ready.store(true, std::memory_order_release);
            live_ok = true;
        } else {
            __android_log_print(ANDROID_LOG_ERROR, kTag, "runtime live-vm capture failed: %s",
                                dartplant_last_error());
        }
    }

    // Never rescan movable VM heap objects from the native/safepoint callback
    // state. capture_live_vm() now acquires an exact V5 observation lease and
    // publishes an immutable function-family snapshot; repeated callback
    // validation consumes only that cached receipt.
    DartPlantLiveVmFunctionInfo live{};
    live.struct_size = sizeof(live);
    if (live_ok) {
        DartPlantLiveVmFunctionIndexInfo index_info{};
        index_info.struct_size = sizeof(index_info);
        live_ok = dartplant_runtime_get_function_index_info(g_runtime, &index_info) == DARTPLANT_OK;
        bool found = false;
        for (uint32_t index = 0; live_ok && index < index_info.function_count; ++index) {
            DartPlantLiveVmFunctionInfo candidate{};
            candidate.struct_size = sizeof(candidate);
            if (dartplant_runtime_get_function_info(g_runtime, index, &candidate) != DARTPLANT_OK) {
                live_ok = false;
                break;
            }
            if (std::strcmp(candidate.function_name, "instrumentedAdd") != 0 ||
                std::strcmp(candidate.class_name, "Global") != 0 ||
                std::strcmp(candidate.library_uri, "package:dartplant_fixture/main.dart") != 0) {
                continue;
            }
            live = candidate;
            found = true;
            break;
        }
        live_ok = live_ok && found && live.entry_alias_count != 0 &&
                  live.function_entry_point == expected_entry;
    }
    if (live_ok) {
        g_live_vm_probe_ok.fetch_add(1, std::memory_order_relaxed);
        __android_log_print(
            ANDROID_LOG_INFO, kTag,
            "live-vm cached receipt ok code=0x%llx code_entry=0x%llx fn_entry=0x%llx function=0x%llx aliases=%u shared=%u ambiguous=%u invocation_aliases=%u image=%llu image_epoch=%llu engine_epoch=%llu group_epoch=%llu generation=%llu %s/%s/%s",
            static_cast<unsigned long long>(live.code),
            static_cast<unsigned long long>(live.code_entry_point),
            static_cast<unsigned long long>(live.function_entry_point),
            static_cast<unsigned long long>(live.function),
            static_cast<unsigned>(live.entry_alias_count),
            static_cast<unsigned>(live.entry_is_shared), static_cast<unsigned>(identity_ambiguous),
            invocation_alias_count, static_cast<unsigned long long>(live.runtime_image_id),
            static_cast<unsigned long long>(live.runtime_image_incarnation_epoch),
            static_cast<unsigned long long>(live.engine_incarnation_epoch),
            static_cast<unsigned long long>(live.isolate_group_incarnation_epoch),
            static_cast<unsigned long long>(live.runtime_generation), live.library_uri,
            live.class_name, live.function_name);
    } else {
        g_live_vm_probe_failed.fetch_add(1, std::memory_order_relaxed);
        __android_log_print(
            ANDROID_LOG_ERROR, kTag, "live-vm cached receipt failed error=%s expected_entry=0x%llx",
            dartplant_last_error(), static_cast<unsigned long long>(expected_entry));
    }

    DartPlantValue left{};
    DartPlantValue right{};
    if (dartplant_invocation_get_argument(invocation, 0, &left) != DARTPLANT_OK ||
        dartplant_invocation_get_argument(invocation, 1, &right) != DARTPLANT_OK) {
        LogFailure("instrumentedAdd argument decode");
        return;
    }
    // Dart SMI values are tagged by shifting the signed integer left once.
    left.raw += 20;
    if (dartplant_invocation_set_argument(invocation, 0, &left) != DARTPLANT_OK) {
        LogFailure("instrumentedAdd argument rewrite");
        return;
    }
    g_instrumented_add_enter.fetch_add(1, std::memory_order_relaxed);
    (void) right;
}

void OnSharedAddIntListenerEnter(DartPlantInvocation* invocation, void*) {
    const DartPlantMethod* requested = dartplant_invocation_requested_method(invocation);
    const bool requested_ok =
        requested != nullptr &&
        requested->record.library_uri == "package:dartplant_fixture/main.dart" &&
        requested->record.class_name == "DartPlantFixture" &&
        requested->record.function_name == "addInt";
    const bool semantics_ok = requested_ok &&
                              dartplant_invocation_logical_method(invocation) == nullptr &&
                              dartplant_invocation_identity_ambiguous(invocation) != 0 &&
                              dartplant_invocation_code_alias_count(invocation) == 2 &&
                              dartplant_invocation_known_code_alias_count(invocation) == 2 &&
                              dartplant_invocation_code_target_address(invocation) ==
                                  dartplant_method_runtime_address(g_instrumented_add);
    if (semantics_ok) {
        DartPlantMethodIdentityInfo first{};
        first.struct_size = sizeof(first);
        DartPlantMethodIdentityInfo second{};
        second.struct_size = sizeof(second);
        const bool aliases_ok =
            dartplant_invocation_get_code_alias(invocation, 0, &first) == DARTPLANT_OK &&
            dartplant_invocation_get_code_alias(invocation, 1, &second) == DARTPLANT_OK &&
            first.function_name != nullptr && second.function_name != nullptr &&
            ((std::strcmp(first.function_name, "instrumentedAdd") == 0 &&
              std::strcmp(second.function_name, "addInt") == 0) ||
             (std::strcmp(first.function_name, "addInt") == 0 &&
              std::strcmp(second.function_name, "instrumentedAdd") == 0));
        if (aliases_ok) g_add_int_listener_identity_ok.store(true, std::memory_order_release);
    }
    g_add_int_listener_enter.fetch_add(1, std::memory_order_relaxed);
}

void OnInstrumentedAddLeave(DartPlantInvocation* invocation, void*) {
    DartPlantValue result{};
    if (dartplant_invocation_get_result(invocation, &result) != DARTPLANT_OK) {
        LogFailure("instrumentedAdd result decode");
        return;
    }
    result.raw += 220;
    if (dartplant_invocation_set_result(invocation, &result) != DARTPLANT_OK) {
        LogFailure("instrumentedAdd result rewrite");
        return;
    }
    g_instrumented_add_last_result.store(result.raw, std::memory_order_relaxed);
    g_instrumented_add_leave.fetch_add(1, std::memory_order_relaxed);
}

void OnMultiOwnerListenerEnter(DartPlantInvocation* invocation, void*) {
    const DartPlantMethod* requested = dartplant_invocation_requested_method(invocation);
    const auto* logical_target = requested == nullptr || requested->function == nullptr
                                     ? nullptr
                                     : requested->function->code_target.get();
    const auto* physical_target =
        g_instrumented_add_hook == nullptr ? nullptr : g_instrumented_add_hook->code_target.get();
    const bool logical_target_ok =
        logical_target != nullptr && physical_target != nullptr &&
        logical_target != physical_target && logical_target->entry == physical_target->entry &&
        logical_target->payload != nullptr && physical_target->payload != nullptr &&
        logical_target->payload.get() != physical_target->payload.get();
    g_multi_owner_listener_logical_target_ok.store(logical_target_ok, std::memory_order_release);
    g_multi_owner_listener_enter.fetch_add(1, std::memory_order_relaxed);
    if (g_multi_owner_retire_enabled.load(std::memory_order_acquire)) {
        const auto record = g_multi_owner_listener == nullptr
                                ? std::shared_ptr<dartplant::DartPlantListenerRecord>{}
                                : g_multi_owner_listener->record;
        bool hook_in_flight = false;
        if (g_instrumented_add_hook != nullptr) {
            std::lock_guard lock(g_instrumented_add_hook->mutex);
            hook_in_flight = g_instrumented_add_hook->in_flight != 0;
        }
        g_multi_owner_retire_overlap_ok.store(
            record != nullptr && record->in_flight.load(std::memory_order_acquire) != 0 &&
                hook_in_flight,
            std::memory_order_release);
        g_multi_owner_retire_entered.store(true, std::memory_order_release);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!g_multi_owner_retire_finished.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::yield();
        }
        if (!g_multi_owner_retire_finished.load(std::memory_order_acquire)) {
            g_multi_owner_retire_timeout.store(true, std::memory_order_release);
        }
    }
}

void OnMultiOwnerListenerLeave(DartPlantInvocation*, void*) {
    g_multi_owner_listener_leave.fetch_add(1, std::memory_order_relaxed);
}

void OnMultiOwnerExceptionPhysicalEnter(DartPlantInvocation*, void*) {}

void OnMultiOwnerExceptionEnter(DartPlantInvocation* invocation, void*) {
    const DartPlantMethod* method = dartplant_invocation_requested_method(invocation);
    const auto* logical = method == nullptr || method->function == nullptr
                              ? nullptr
                              : method->function->code_target.get();
    const auto* physical = g_multi_owner_exception_hook == nullptr
                               ? nullptr
                               : g_multi_owner_exception_hook->code_target.get();
    const uint32_t label = g_multi_owner_exception_label.load(std::memory_order_acquire);
    uint64_t expected_group = 0;
    {
        std::lock_guard lock(g_multi_owner_mutex);
        if (label < g_multi_owner_observations.size()) {
            expected_group = g_multi_owner_observations[label].isolate_group;
        }
    }
    const bool owner_ok = method != nullptr && method->function != nullptr &&
                          method->function->isolate_group_identity == expected_group &&
                          expected_group != 0 && logical != nullptr && physical != nullptr &&
                          logical != physical && logical->entry == physical->entry &&
                          logical->payload.get() != physical->payload.get();
    g_multi_owner_exception_owner_ok.store(owner_ok, std::memory_order_release);
    g_multi_owner_exception_enter.fetch_add(1, std::memory_order_relaxed);
}

void OnMultiOwnerExceptionLeave(DartPlantInvocation*, void*) {
    g_multi_owner_exception_leave.fetch_add(1, std::memory_order_relaxed);
}

void OnMultiOwnerExceptionUnwind(DartPlantInvocation* invocation, void*) {
    DartPlantValue exception{};
    DartPlantValue stacktrace{};
    DartPlantValue invalid_argument{};
    const bool phase_ok = dartplant_invocation_phase(invocation) == DARTPLANT_INVOCATION_EXCEPTION;
    const DartPlantStatus exception_status =
        dartplant_invocation_get_exception(invocation, &exception);
    const DartPlantStatus stacktrace_status =
        dartplant_invocation_get_stacktrace(invocation, &stacktrace);
    const DartPlantStatus argument_status =
        dartplant_invocation_get_argument(invocation, 0, &invalid_argument);
    const bool phase_safe = phase_ok && argument_status == DARTPLANT_INVALID_INVOCATION_PHASE;
    const bool objects_available =
        invocation->vm_adapter != nullptr && exception_status == DARTPLANT_OK &&
        stacktrace_status == DARTPLANT_OK && exception.kind == DARTPLANT_VALUE_HEAP_OBJECT &&
        stacktrace.kind == DARTPLANT_VALUE_HEAP_OBJECT;
    // A listener without an exact owner-bound V4 adapter can observe the
    // non-local unwind and its phase-safe identity, but cannot manufacture
    // VM object roots from a different IsolateGroup. The existing P6 fixture
    // separately proves object/stacktrace reads with a real V4 adapter.
    const bool objects_unavailable = invocation->vm_adapter == nullptr &&
                                     exception_status == DARTPLANT_INVALID_INVOCATION_PHASE &&
                                     stacktrace_status == DARTPLANT_INVALID_INVOCATION_PHASE;
    const bool objects_ok = objects_available || objects_unavailable;
    g_multi_owner_exception_phase_ok.store(phase_safe, std::memory_order_release);
    g_multi_owner_exception_objects_ok.store(objects_ok, std::memory_order_release);
    g_multi_owner_exception_objects_available.store(objects_available, std::memory_order_release);
    g_multi_owner_exception_unwind.fetch_add(1, std::memory_order_relaxed);
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "multi-owner exception object phase=%u exception_status=%d "
                        "stacktrace_status=%d argument_status=%d exception_kind=%u "
                        "stacktrace_kind=%u adapter=%p object_api_available=%u "
                        "object_api_contract=%u error=%s",
                        static_cast<unsigned>(phase_safe), exception_status, stacktrace_status,
                        argument_status, exception.kind, stacktrace.kind, invocation->vm_adapter,
                        static_cast<unsigned>(objects_available), static_cast<unsigned>(objects_ok),
                        dartplant_last_error());
}

void OnEchoObjectEnter(DartPlantInvocation* invocation, void*) {
    const uint64_t invocation_index = g_null_passthrough_count.load(std::memory_order_relaxed) +
                                      g_null_result_overrides.load(std::memory_order_relaxed);
    if (invocation_index == 0) {
        g_null_passthrough_count.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (invocation_index != 1) {
        LogFailure("unexpected nullable invocation count");
        g_null_semantic_failures.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    const DartPlantValue null_value = {DARTPLANT_VALUE_NULL, 0, 0};
    if (dartplant_invocation_set_result(invocation, &null_value) != DARTPLANT_OK) {
        LogFailure("nullable object result override");
        g_null_semantic_failures.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_null_result_overrides.fetch_add(1, std::memory_order_relaxed);
}

void OnEchoObjectLeave(DartPlantInvocation* invocation, void*) {
    DartPlantValue value{};
    if (dartplant_invocation_get_result(invocation, &value) != DARTPLANT_OK ||
        value.kind != DARTPLANT_VALUE_NULL) {
        LogFailure("nullable object result decode");
        g_null_semantic_failures.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_null_result_count.fetch_add(1, std::memory_order_relaxed);
}

void OnBoolLeave(DartPlantInvocation* invocation, void*) {
    DartPlantValue value{};
    if (dartplant_invocation_get_result(invocation, &value) != DARTPLANT_OK ||
        value.kind != DARTPLANT_VALUE_BOOL || value.raw > 1) {
        LogFailure("bool result semantic decode");
        g_bool_semantic_failures.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (value.raw != 0) {
        g_bool_true_results.fetch_add(1, std::memory_order_relaxed);
    } else {
        g_bool_false_results.fetch_add(1, std::memory_order_relaxed);
    }

    const DartPlantValue replacement = {DARTPLANT_VALUE_BOOL, 0, value.raw == 0 ? 1ULL : 0ULL};
    if (dartplant_invocation_set_result(invocation, &replacement) != DARTPLANT_OK) {
        LogFailure("bool result semantic encode");
        g_bool_semantic_failures.fetch_add(1, std::memory_order_relaxed);
    }
}

[[maybe_unused]] void OnObjectLeave(DartPlantInvocation* invocation, void*) {
    const uint32_t callback_count = g_object_callback_count.fetch_add(1);
    // The leave callback runs before the Dart caller has necessarily consumed
    // the return register. Release the previous result only after a later
    // leave proves that the preceding call has returned to Dart.
    if (g_replacement_object_handle != nullptr) {
        const DartPlantStatus release_status =
            dartplant_object_release(g_replacement_object_handle);
        __android_log_print(ANDROID_LOG_INFO, kTag, "previous persistent result released status=%d",
                            release_status);
        g_replacement_object_handle = nullptr;
    }
    DartPlantValue value{};
    if (callback_count < 8 && dartplant_invocation_get_result(invocation, &value) == DARTPLANT_OK) {
        __android_log_print(ANDROID_LOG_INFO, kTag, "object result raw=0x%llx",
                            static_cast<unsigned long long>(value.raw));
        // Observation only. The raw value is valid for this callback lifetime.
    }
    if (!g_object_bridge_probe.test_and_set()) {
        DartPlantObjectHandle* handle = nullptr;
        const DartPlantStatus status =
            dartplant_invocation_retain_result_object(invocation, DARTPLANT_OBJECT_STRONG, &handle);
        __android_log_print(ANDROID_LOG_INFO, kTag, "object handle probe status=%d error=%s",
                            status, dartplant_last_error());
        if (status == DARTPLANT_OK) {
            const DartPlantStatus replacement_status =
                dartplant_invocation_set_result_object(invocation, handle);
            uint64_t replacement_raw = 0;
            const DartPlantStatus raw_status = dartplant_object_to_raw(handle, &replacement_raw);
            __android_log_print(
                ANDROID_LOG_INFO, kTag,
                "object persistent result replacement status=%d raw_status=%d raw=0x%llx match=%u",
                replacement_status, raw_status, static_cast<unsigned long long>(replacement_raw),
                static_cast<unsigned>(raw_status == DARTPLANT_OK && replacement_raw == value.raw));
            // Keep this root until the next leave callback.
            g_replacement_object_handle = handle;
        }
        DartPlantObjectHandle* weak = nullptr;
        const DartPlantStatus weak_status =
            dartplant_invocation_retain_result_object(invocation, DARTPLANT_OBJECT_WEAK, &weak);
        if (weak_status == DARTPLANT_OK) {
            g_weak_object_handle = weak;
            uint8_t alive = 0;
            dartplant_object_is_alive(weak, &alive);
            __android_log_print(ANDROID_LOG_INFO, kTag, "weak object retained alive=%u",
                                static_cast<unsigned>(alive));
            __android_log_print(ANDROID_LOG_INFO, kTag,
                                "weak object awaiting Dart allocation-pressure GC");
        }
    } else if (g_weak_object_handle != nullptr) {
        uint8_t alive = 0;
        const DartPlantStatus alive_status =
            dartplant_object_is_alive(g_weak_object_handle, &alive);
        __android_log_print(ANDROID_LOG_INFO, kTag, "weak object after gc probe status=%d alive=%u",
                            alive_status, static_cast<unsigned>(alive));
        if (alive_status == DARTPLANT_OK && alive == 0) {
            dartplant_object_release(g_weak_object_handle);
            g_weak_object_handle = nullptr;
        }
    }
}

[[maybe_unused]] void OnDoubleLeave(DartPlantInvocation* invocation, void*) {
    __android_log_print(ANDROID_LOG_INFO, kTag, "double leave callback");
    DartPlantValue value{};
    if (dartplant_invocation_get_result(invocation, &value) == DARTPLANT_OK) {
        __android_log_print(ANDROID_LOG_INFO, kTag, "double result raw=0x%llx",
                            static_cast<unsigned long long>(value.raw));
        // Observation only. The raw value is valid for this callback lifetime.
    }
}

void OnVerifiedAbiDoubleEnter(DartPlantInvocation* invocation, void*) {
    DartPlantValue left{};
    DartPlantValue right{};
    const bool valid = dartplant_invocation_has_verified_abi(invocation) != 0 &&
                       dartplant_invocation_argument_count(invocation) == 2 &&
                       dartplant_invocation_get_argument(invocation, 0, &left) == DARTPLANT_OK &&
                       dartplant_invocation_get_argument(invocation, 1, &right) == DARTPLANT_OK &&
                       left.kind == DARTPLANT_VALUE_DOUBLE && right.kind == DARTPLANT_VALUE_DOUBLE;
    if (!valid) {
        g_verified_abi_double_failures.fetch_add(1, std::memory_order_relaxed);
        LogFailure("verified ordinary AOT double enter ABI");
        return;
    }
    double rewritten_left = std::bit_cast<double>(left.raw) + 1.0;
    left.raw = std::bit_cast<uint64_t>(rewritten_left);
    if (dartplant_invocation_set_argument(invocation, 0, &left) != DARTPLANT_OK) {
        g_verified_abi_double_failures.fetch_add(1, std::memory_order_relaxed);
        LogFailure("verified ordinary AOT double argument rewrite");
        return;
    }
    g_verified_abi_double_enter.fetch_add(1, std::memory_order_relaxed);
}

void OnVerifiedAbiDoubleLeave(DartPlantInvocation* invocation, void*) {
    DartPlantValue result{};
    if (dartplant_invocation_has_verified_abi(invocation) == 0 ||
        dartplant_invocation_get_result(invocation, &result) != DARTPLANT_OK ||
        result.kind != DARTPLANT_VALUE_DOUBLE) {
        g_verified_abi_double_failures.fetch_add(1, std::memory_order_relaxed);
        LogFailure("verified ordinary AOT double result ABI");
        return;
    }
    double value = std::bit_cast<double>(result.raw);
    value += 10.0;
    result.raw = std::bit_cast<uint64_t>(value);
    if (dartplant_invocation_set_result(invocation, &result) != DARTPLANT_OK) {
        g_verified_abi_double_failures.fetch_add(1, std::memory_order_relaxed);
        LogFailure("verified ordinary AOT double result rewrite");
        return;
    }
    g_verified_abi_double_leave.fetch_add(1, std::memory_order_relaxed);
}

void OnVerifiedAbiDoubleObserver(DartPlantInvocation* invocation, void*) {
    if (dartplant_invocation_has_verified_abi(invocation) == 0) {
        g_verified_abi_double_failures.fetch_add(1, std::memory_order_relaxed);
        LogFailure("verified ordinary AOT observer ABI");
        return;
    }
    g_verified_abi_double_observer_enter.fetch_add(1, std::memory_order_relaxed);
}

void OnForcedStackClosureEnter(DartPlantInvocation* invocation, void*) {
    DartPlantValue closure{};
    DartPlantValue left{};
    DartPlantValue right{};
    DartPlantArgumentsDescriptorInfo descriptor{};
    descriptor.struct_size = sizeof(descriptor);
    uint64_t raw_x0 = 0;
    const uint8_t has_verified_abi = dartplant_invocation_has_verified_abi(invocation);
    const uint32_t argument_count = dartplant_invocation_argument_count(invocation);
    const DartPlantStatus left_status = dartplant_invocation_get_argument(invocation, 0, &left);
    const DartPlantStatus right_status = dartplant_invocation_get_argument(invocation, 1, &right);
    const uint8_t has_closure_receiver = dartplant_invocation_has_closure_receiver(invocation);
    const DartPlantStatus closure_status =
        dartplant_invocation_get_closure_receiver(invocation, &closure);
    const DartPlantStatus raw_x0_status =
        dartplant_invocation_get_gp_register(invocation, 0, &raw_x0);
    const DartPlantStatus descriptor_status =
        dartplant_invocation_get_arguments_descriptor(invocation, &descriptor);
    const bool valid =
        has_verified_abi != 0 && argument_count == 2 && left_status == DARTPLANT_OK &&
        right_status == DARTPLANT_OK && left.kind == DARTPLANT_VALUE_SMI &&
        right.kind == DARTPLANT_VALUE_SMI && has_closure_receiver != 0 &&
        closure_status == DARTPLANT_OK && raw_x0_status == DARTPLANT_OK &&
        closure.kind == DARTPLANT_VALUE_HEAP_OBJECT && closure.raw != 0 && closure.raw == raw_x0 &&
        descriptor_status == DARTPLANT_OK && descriptor.type_args_len == 0 &&
        descriptor.count == 3 && descriptor.size == 3 && descriptor.positional_count == 3 &&
        descriptor.named_count == 0;
    if (!valid) {
        g_forced_stack_closure_failures.fetch_add(1, std::memory_order_relaxed);
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "artifact closure contract failed verified=%u argc=%u left=%d/%u/0x%llx right=%d/%u/0x%llx receiver=%u/%d/%u/0x%llx x0=%d/0x%llx args_desc=%d raw=0x%llx type_args=%u count=%u size=%u positional=%u named=%u error=%s",
            static_cast<unsigned>(has_verified_abi), argument_count, left_status,
            static_cast<unsigned>(left.kind), static_cast<unsigned long long>(left.raw),
            right_status, static_cast<unsigned>(right.kind),
            static_cast<unsigned long long>(right.raw), static_cast<unsigned>(has_closure_receiver),
            closure_status, static_cast<unsigned>(closure.kind),
            static_cast<unsigned long long>(closure.raw), raw_x0_status,
            static_cast<unsigned long long>(raw_x0), descriptor_status,
            static_cast<unsigned long long>(descriptor.raw_descriptor), descriptor.type_args_len,
            descriptor.count, descriptor.size, descriptor.positional_count, descriptor.named_count,
            dartplant_last_error());
        return;
    }
    g_forced_stack_closure_enter.fetch_add(1, std::memory_order_relaxed);
}

void OnTypeArgumentsProofEnter(DartPlantInvocation* invocation, void*) {
    g_type_arguments_enter.fetch_add(1, std::memory_order_relaxed);

    DartPlantArgumentsDescriptorInfo descriptor{};
    descriptor.struct_size = sizeof(descriptor);
    DartPlantValue parameter_before{};
    DartPlantValue vector_before{};
    DartPlantValue element_before{};
    const DartPlantStatus descriptor_status =
        dartplant_invocation_get_arguments_descriptor(invocation, &descriptor);
    const DartPlantStatus vector_before_status =
        dartplant_invocation_get_closure_type_arguments(invocation, &vector_before);
    const DartPlantStatus element_before_status =
        dartplant_invocation_get_closure_type_argument(invocation, 0, &element_before);
    const DartPlantStatus parameter_before_status =
        dartplant_invocation_get_argument(invocation, 0, &parameter_before);

    const bool before_ok =
        descriptor_status == DARTPLANT_OK && descriptor.type_args_len == 1 &&
        descriptor.named_count == 2 && parameter_before_status == DARTPLANT_OK &&
        parameter_before.kind == DARTPLANT_VALUE_HEAP_OBJECT && parameter_before.raw != 0 &&
        vector_before_status == DARTPLANT_OK && vector_before.kind == DARTPLANT_VALUE_HEAP_OBJECT &&
        vector_before.raw != 0 && element_before_status == DARTPLANT_OK &&
        element_before.kind == DARTPLANT_VALUE_HEAP_OBJECT && element_before.raw != 0;
    g_type_arguments_vector_before.store(vector_before.raw, std::memory_order_relaxed);
    g_type_arguments_element_before.store(element_before.raw, std::memory_order_relaxed);
    g_type_arguments_parameter_before.store(parameter_before.raw, std::memory_order_relaxed);
    __android_log_print(
        before_ok ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "TypeArguments proof native before descriptor=%d type_args=%u count=%u size=%u positional=%u named=%u parameter=%d/%u/0x%llx vector=%d/%u/0x%llx element=%d/%u/0x%llx",
        descriptor_status, descriptor.type_args_len, descriptor.count, descriptor.size,
        descriptor.positional_count, descriptor.named_count, parameter_before_status,
        static_cast<unsigned>(parameter_before.kind),
        static_cast<unsigned long long>(parameter_before.raw), vector_before_status,
        static_cast<unsigned>(vector_before.kind),
        static_cast<unsigned long long>(vector_before.raw), element_before_status,
        static_cast<unsigned>(element_before.kind),
        static_cast<unsigned long long>(element_before.raw));
    if (!before_ok) {
        g_type_arguments_failures.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    const bool require_relocation =
        g_type_arguments_require_relocation.load(std::memory_order_acquire);
    if (!require_relocation) {
        DartPlantValue parameter_after{};
        DartPlantValue vector_after{};
        DartPlantValue element_after{};
        const DartPlantStatus vector_after_status =
            dartplant_invocation_get_closure_type_arguments(invocation, &vector_after);
        const DartPlantStatus element_after_status =
            dartplant_invocation_get_closure_type_argument(invocation, 0, &element_after);
        const DartPlantStatus parameter_after_status =
            dartplant_invocation_get_argument(invocation, 0, &parameter_after);
        const bool passed = parameter_after_status == DARTPLANT_OK &&
                            parameter_after.kind == DARTPLANT_VALUE_HEAP_OBJECT &&
                            parameter_after.raw != 0 && vector_after_status == DARTPLANT_OK &&
                            vector_after.kind == DARTPLANT_VALUE_HEAP_OBJECT &&
                            vector_after.raw != 0 && element_after_status == DARTPLANT_OK &&
                            element_after.kind == DARTPLANT_VALUE_HEAP_OBJECT &&
                            element_after.raw != 0;
        g_type_arguments_vector_after.store(vector_after.raw, std::memory_order_relaxed);
        g_type_arguments_element_after.store(element_after.raw, std::memory_order_relaxed);
        g_type_arguments_parameter_after.store(parameter_after.raw, std::memory_order_relaxed);
        g_type_arguments_callback_passed.store(passed, std::memory_order_release);
        if (!passed) g_type_arguments_failures.fetch_add(1, std::memory_order_relaxed);
        __android_log_print(
            passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
            "TypeArguments proof native result dart_api=1 calls=0 require_relocation=0 parameter_relocated=0 vector_relocated=0 element_relocated=0 before=0x%llx after=0x%llx passed=%u",
            static_cast<unsigned long long>(parameter_before.raw),
            static_cast<unsigned long long>(parameter_after.raw), static_cast<unsigned>(passed));
        return;
    }

    const Dart_Port pressure_port = g_type_arguments_pressure_port.load(std::memory_order_acquire);
    if (pressure_port == ILLEGAL_PORT || Dart_NewSendPort_DL == nullptr ||
        Dart_EnterScope_DL == nullptr || Dart_ExitScope_DL == nullptr ||
        Dart_IsError_DL == nullptr) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "TypeArguments proof Dart API DL allocation unavailable port=%lld new_send_port=%p enter_scope=%p exit_scope=%p is_error=%p",
            static_cast<long long>(pressure_port), reinterpret_cast<void*>(Dart_NewSendPort_DL),
            reinterpret_cast<void*>(Dart_EnterScope_DL), reinterpret_cast<void*>(Dart_ExitScope_DL),
            reinterpret_cast<void*>(Dart_IsError_DL));
        g_type_arguments_failures.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    DartPlantValue parameter_after = parameter_before;
    DartPlantValue vector_after = vector_before;
    DartPlantValue element_after = element_before;
    bool dart_api_ok = true;
    bool element_relocated = false;
    bool vector_relocated = false;
    bool parameter_relocated = false;
    constexpr uint32_t kAllocationsPerBatch = 16384;
    constexpr uint32_t kMaxAllocationBatches = 128;
    uint64_t allocation_count = 0;
    for (uint32_t batch = 0; batch < kMaxAllocationBatches; ++batch) {
        Dart_EnterScope_DL();
        bool batch_ok = true;
        for (uint32_t index = 0; index < kAllocationsPerBatch; ++index) {
            Dart_Handle allocation = Dart_NewSendPort_DL(pressure_port);
            ++allocation_count;
            if (allocation == nullptr || Dart_IsError_DL(allocation)) {
                batch_ok = false;
                break;
            }
        }
        Dart_ExitScope_DL();
        g_type_arguments_gc_api_calls.store(allocation_count, std::memory_order_relaxed);
        if (!batch_ok) {
            __android_log_print(
                ANDROID_LOG_ERROR, kTag,
                "TypeArguments proof Dart API allocation failed batch=%u allocations=%llu",
                batch + 1, static_cast<unsigned long long>(allocation_count));
            dart_api_ok = false;
            break;
        }
        const DartPlantStatus vector_after_status =
            dartplant_invocation_get_closure_type_arguments(invocation, &vector_after);
        const DartPlantStatus element_after_status =
            dartplant_invocation_get_closure_type_argument(invocation, 0, &element_after);
        const DartPlantStatus parameter_after_status =
            dartplant_invocation_get_argument(invocation, 0, &parameter_after);
        const bool after_ok = parameter_after_status == DARTPLANT_OK &&
                              parameter_after.kind == DARTPLANT_VALUE_HEAP_OBJECT &&
                              parameter_after.raw != 0 && vector_after_status == DARTPLANT_OK &&
                              vector_after.kind == DARTPLANT_VALUE_HEAP_OBJECT &&
                              vector_after.raw != 0 && element_after_status == DARTPLANT_OK &&
                              element_after.kind == DARTPLANT_VALUE_HEAP_OBJECT &&
                              element_after.raw != 0;
        vector_relocated = vector_after.raw != vector_before.raw;
        element_relocated = element_after.raw != element_before.raw;
        parameter_relocated = parameter_after.raw != parameter_before.raw;
        __android_log_print(
            after_ok ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
            "TypeArguments proof native after batch=%u allocations=%llu parameter=%d/%u/0x%llx vector=%d/%u/0x%llx element=%d/%u/0x%llx parameter_relocated=%u vector_relocated=%u element_relocated=%u",
            batch + 1, static_cast<unsigned long long>(allocation_count), parameter_after_status,
            static_cast<unsigned>(parameter_after.kind),
            static_cast<unsigned long long>(parameter_after.raw), vector_after_status,
            static_cast<unsigned>(vector_after.kind),
            static_cast<unsigned long long>(vector_after.raw), element_after_status,
            static_cast<unsigned>(element_after.kind),
            static_cast<unsigned long long>(element_after.raw),
            static_cast<unsigned>(parameter_relocated), static_cast<unsigned>(vector_relocated),
            static_cast<unsigned>(element_relocated));
        if (!after_ok) {
            dart_api_ok = false;
            break;
        }
        if (parameter_relocated) break;
    }

    g_type_arguments_vector_after.store(vector_after.raw, std::memory_order_relaxed);
    g_type_arguments_element_after.store(element_after.raw, std::memory_order_relaxed);
    g_type_arguments_parameter_after.store(parameter_after.raw, std::memory_order_relaxed);
    g_type_arguments_vector_relocated.store(vector_relocated, std::memory_order_release);
    g_type_arguments_element_relocated.store(element_relocated, std::memory_order_release);
    g_type_arguments_parameter_relocated.store(parameter_relocated, std::memory_order_release);
    const bool passed = dart_api_ok && parameter_relocated;
    g_type_arguments_callback_passed.store(passed, std::memory_order_release);
    if (!passed) g_type_arguments_failures.fetch_add(1, std::memory_order_relaxed);
    __android_log_print(
        passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "TypeArguments proof native result dart_api=%u calls=%llu parameter_relocated=%u vector_relocated=%u element_relocated=%u before=0x%llx after=0x%llx passed=%u",
        static_cast<unsigned>(dart_api_ok),
        static_cast<unsigned long long>(
            g_type_arguments_gc_api_calls.load(std::memory_order_relaxed)),
        static_cast<unsigned>(parameter_relocated), static_cast<unsigned>(vector_relocated),
        static_cast<unsigned>(element_relocated),
        static_cast<unsigned long long>(parameter_before.raw),
        static_cast<unsigned long long>(parameter_after.raw), static_cast<unsigned>(passed));
}

bool FindLiveTopLevelMethod(const char* name, DartPlantMethod** out_method) {
    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:dartplant_fixture/main.dart",
        .class_name = "Global",
        .function_name = name,
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    return dartplant_runtime_find_method(g_runtime, &query, out_method) == DARTPLANT_OK;
}

DartPlantStatus InstallMethodHook(DartPlantMethod* method, const DartPlantRuntimeProfile& profile,
                                  DartPlantInvocationCallback on_leave, DartPlantHook** out_hook,
                                  DartPlantInvocationCallback on_enter = nullptr,
                                  uint32_t flags = 0) {
    DartPlantHookOptions options = {
        .struct_size = sizeof(options),
        .flags = flags,
        .on_enter = on_enter,
        .on_leave = on_leave,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    return dartplant_runtime_hook_method_with_profile(g_runtime, method, &profile, &options,
                                                      out_hook);
}

void ReleaseInstrumentedAddBindings() {
    if (g_instrumented_add_hook != nullptr) {
        if (g_instrumented_add_hook->active.load(std::memory_order_acquire)) {
            (void) dartplant_unhook(g_instrumented_add_hook);
        }
        dartplant_release_hook(g_instrumented_add_hook);
        g_instrumented_add_hook = nullptr;
    }
    if (g_add_int_listener != nullptr) {
        (void) dartplant_remove_listener(g_add_int_listener);
        if (dartplant_listener_is_idle(g_add_int_listener)) {
            dartplant_release_listener(g_add_int_listener);
        }
        g_add_int_listener = nullptr;
    }
    if (g_add_int != nullptr) {
        dartplant_release_method(g_add_int);
        g_add_int = nullptr;
    }
    if (g_instrumented_add != nullptr) {
        dartplant_release_method(g_instrumented_add);
        g_instrumented_add = nullptr;
    }
}

void ReleaseHookBinding(DartPlantHook** hook) {
    if (hook == nullptr || *hook == nullptr) return;
    if ((*hook)->active.load(std::memory_order_acquire)) {
        (void) dartplant_unhook(*hook);
    }
    dartplant_release_hook(*hook);
    *hook = nullptr;
}

void ReleaseMethodBinding(DartPlantMethod** method) {
    if (method == nullptr || *method == nullptr) return;
    dartplant_release_method(*method);
    *method = nullptr;
}

void ReleaseStaleFixtureGenerationBindings() {
    const DartPlantMethod* probe =
        g_instrumented_add != nullptr ? g_instrumented_add : g_signature_probe;
    if (probe == nullptr || dartplant::IsRuntimeMethodOwnerAlive(g_runtime, probe)) return;

    ReleaseInstrumentedAddBindings();
    ReleaseMultiOwnerExceptionHook();
    ReleaseHookBinding(&g_echo_object_hook);
    ReleaseHookBinding(&g_negate_bool_hook);
    ReleaseHookBinding(&g_forced_stack_closure_hook);
    ReleaseHookBinding(&g_type_arguments_closure_hook);
    if (g_verified_abi_double_hook != nullptr) {
        (void) dartplant_unhook_handle(g_verified_abi_double_hook);
        dartplant_release_hook_handle(g_verified_abi_double_hook);
        g_verified_abi_double_hook = nullptr;
    }
    if (g_verified_abi_double_observer_hook != nullptr) {
        (void) dartplant_unhook_handle(g_verified_abi_double_observer_hook);
        dartplant_release_hook_handle(g_verified_abi_double_observer_hook);
        g_verified_abi_double_observer_hook = nullptr;
    }
    ReleaseMethodBinding(&g_echo_object);
    ReleaseMethodBinding(&g_negate_bool);
    ReleaseMethodBinding(&g_signature_probe);
    ReleaseMethodBinding(&g_verified_abi_double);
    ReleaseMethodBinding(&g_forced_stack_closure);
    ReleaseMethodBinding(&g_type_arguments_closure);
    g_runtime_live_vm_ready.store(false, std::memory_order_release);
}

DartPlantStatus EnsureInstrumentedAddBindingsCurrent() {
    const bool dedup_instructions =
        SnapshotHasExactFeature(g_snapshot_info.snapshot_features, "dedup_instructions");
    const bool current =
        g_instrumented_add != nullptr && g_add_int != nullptr &&
        dartplant::IsRuntimeMethodOwnerAlive(g_runtime, g_instrumented_add) &&
        dartplant::IsRuntimeMethodOwnerAlive(g_runtime, g_add_int) &&
        g_instrumented_add_hook != nullptr &&
        g_instrumented_add_hook->active.load(std::memory_order_acquire) &&
        (!dedup_instructions ||
         (g_add_int_listener != nullptr && dartplant_listener_is_active(g_add_int_listener)));
    if (current) return DARTPLANT_OK;

    ReleaseInstrumentedAddBindings();
    if (!FindLiveTopLevelMethod("instrumentedAdd", &g_instrumented_add)) {
        return DARTPLANT_METHOD_NOT_FOUND;
    }
    const DartPlantMethodQuery add_int_query = {
        .struct_size = sizeof(DartPlantMethodQuery),
        .library_uri = "package:dartplant_fixture/main.dart",
        .class_name = "DartPlantFixture",
        .function_name = "addInt",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantStatus status = dartplant_runtime_find_method(g_runtime, &add_int_query, &g_add_int);
    if (status != DARTPLANT_OK) {
        ReleaseInstrumentedAddBindings();
        return status;
    }

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT |
                    DARTPLANT_PROFILE_TAGGED_GP_ARGUMENTS | DARTPLANT_PROFILE_TAGGED_GP_RESULT;
    profile.argument_count = 2;
    profile.argument_locations[0] = {DARTPLANT_ABI_GP_REGISTER, 1, {0, 0}};
    profile.argument_locations[1] = {DARTPLANT_ABI_GP_REGISTER, 2, {0, 0}};
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};
    status = InstallMethodHook(g_instrumented_add, profile, OnInstrumentedAddLeave,
                               &g_instrumented_add_hook, OnInstrumentedAddEnter,
                               dedup_instructions ? DARTPLANT_HOOK_ALLOW_SHARED_CODE : 0);
    if (status != DARTPLANT_OK) {
        ReleaseInstrumentedAddBindings();
        return status;
    }
    if (dedup_instructions) {
        DartPlantHookOptions listener_options = {
            .struct_size = sizeof(DartPlantHookOptions),
            .flags = DARTPLANT_HOOK_ALLOW_SHARED_CODE,
            .on_enter = OnSharedAddIntListenerEnter,
            .on_leave = nullptr,
            .user_data = nullptr,
            .vm_adapter = nullptr,
        };
        status = dartplant_runtime_add_listener(g_runtime, g_add_int, &listener_options, -100,
                                                &g_add_int_listener);
        if (status != DARTPLANT_OK) {
            ReleaseInstrumentedAddBindings();
            return status;
        }
    }
    g_expect_deduplicated_shared_code.store(dedup_instructions, std::memory_order_release);
    g_shared_policy_ok.store(true, std::memory_order_release);
    return DARTPLANT_OK;
}

bool HasCurrentMethodIdentityReceipt(const DartPlantMethod* method) {
    if (method == nullptr || method->function == nullptr ||
        !dartplant::IsCurrentRuntimeMethod(g_runtime, method)) {
        return false;
    }
    const auto& function = *method->function;
    // Retention can differ between Class.functions and InstructionsTable. Each
    // supported lookup source still needs the same current, unique Code owner.
    const bool source_proven =
        function.source == dartplant::DartFunctionSource::kOfflineSnapshotIndex ||
        (function.source == dartplant::DartFunctionSource::kLiveVm &&
         function.live_observation_receipt && function.function_object == 0 &&
         function.code_object == 0);
    const auto& target = function.code_target;
    if (!source_proven || target == nullptr || !target->HasProvenUniqueIdentity() ||
        target->owner != function.owner || target->image_id != function.image_id) {
        return false;
    }
    const auto payload = target->Payload();
    return payload != nullptr && payload->HasExactIdentity() && payload->owner == function.owner &&
           payload->image_id == function.image_id &&
           target->entry == dartplant_method_runtime_address(method) &&
           payload->Contains(target->entry, target->code_size);
}

bool HasForcedStackClosureIdentityReceipt(const DartPlantMethod* method) {
    return HasCurrentMethodIdentityReceipt(method) && method->function->function_kind == 2 &&
           method->function->closure_call_entry_only &&
           method->record.entry_kind == DARTPLANT_ENTRY_DEFAULT;
}

bool HasTypeArgumentsClosureGenerationReceipt(const DartPlantMethod* method, DartPlantHook* hook) {
    if (method == nullptr || method->function == nullptr || hook == nullptr) return false;
    std::shared_ptr<const dartplant::abi::DartCallLayout> layout;
    DartPlantVmAdapter* adapter = nullptr;
    {
        std::lock_guard lock(hook->mutex);
        if (!hook->active || hook->code_target != method->function->code_target ||
            hook->runtime_generation != method->runtime_generation ||
            hook->expected_runtime_generation != method->expected_runtime_generation) {
            return false;
        }
        layout = hook->call_layout;
        adapter = hook->vm_adapter;
    }
    if (adapter == nullptr || adapter != dartplant_fixture_dart_api_adapter() ||
        layout == nullptr || !layout->vm_semantic_observation_receipt ||
        !layout->closure_signature.has_value() || !layout->has_closure_receiver ||
        !layout->has_arguments_descriptor || layout->vm_call_profile == nullptr ||
        layout->vm_object_profile == nullptr || layout->vm_artifact_generation == 0 ||
        layout->vm_isolate_generation == 0) {
        return false;
    }
    // These are the four capability receipts actually consumed by the hook's
    // closure mapping. Each keeps its own domain/profile authority; only the
    // artifact/isolate generations must agree with the installed layout.
    constexpr std::array<uint64_t, 4> kCapabilities = {
        DARTPLANT_VM_CAP_INVOCATION_CALL_ABI,
        DARTPLANT_VM_CAP_FUNCTION_TYPE_LAYOUT,
        DARTPLANT_VM_CAP_ARGUMENTS_DESCRIPTOR_LAYOUT,
        DARTPLANT_VM_CAP_CLOSURE_CALL_LAYOUT,
    };
    for (const uint64_t capability : kCapabilities) {
        DartPlantVmCapabilityProof proof{};
        proof.struct_size = sizeof(proof);
        const dartplant::RuntimeProfileRecord* profile = nullptr;
        if (dartplant::VmAdapterGetCapabilityBinding(adapter, capability, &proof, &profile) !=
                DARTPLANT_OK ||
            proof.artifact_generation != layout->vm_artifact_generation ||
            proof.isolate_generation != layout->vm_isolate_generation ||
            (capability == DARTPLANT_VM_CAP_INVOCATION_CALL_ABI &&
             profile != layout->vm_call_profile) ||
            (capability == DARTPLANT_VM_CAP_FUNCTION_TYPE_LAYOUT &&
             profile != layout->vm_object_profile)) {
            return false;
        }
    }
    return true;
}

DartPlantStatus InstallForcedStackClosureHook() {
    if (g_forced_stack_closure_hook != nullptr) return DARTPLANT_ALREADY_HOOKED;
    const DartPlantMethodQuery query = {
        .struct_size = sizeof(DartPlantMethodQuery),
        .library_uri = "package:dartplant_fixture/main.dart",
        .class_name = "Global",
        .function_name = "[tear-off] verifiedAbiForcedStack",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    const DartPlantStatus lookup_status =
        dartplant_runtime_find_method(g_runtime, &query, &g_forced_stack_closure);
    const auto* function =
        g_forced_stack_closure == nullptr ? nullptr : g_forced_stack_closure->function.get();
    const bool source_live =
        function != nullptr && function->source == dartplant::DartFunctionSource::kLiveVm;
    const bool source_offline =
        function != nullptr &&
        function->source == dartplant::DartFunctionSource::kOfflineSnapshotIndex;
    const bool identity_ok = lookup_status == DARTPLANT_OK &&
                             HasForcedStackClosureIdentityReceipt(g_forced_stack_closure);
    if (!identity_ok) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "artifact closure identity failed status=%d method=%p source_live=%u source_offline=%u kind=%u default_only=%u error=%s",
            lookup_status, g_forced_stack_closure, static_cast<unsigned>(source_live),
            static_cast<unsigned>(source_offline),
            function == nullptr ? 0U : function->function_kind,
            static_cast<unsigned>(function != nullptr && function->closure_call_entry_only),
            dartplant_last_error());
        return lookup_status == DARTPLANT_OK ? DARTPLANT_PROFILE_MISMATCH : lookup_status;
    }

    DartPlantMethodAbiInfo abi_info{};
    abi_info.struct_size = sizeof(abi_info);
    const DartPlantStatus abi_status =
        dartplant_runtime_get_method_abi_info(g_runtime, g_forced_stack_closure, &abi_info);
    if (abi_status != DARTPLANT_OK || abi_info.state != DARTPLANT_METHOD_ABI_VERIFIED ||
        abi_info.has_verified_call_layout == 0 || abi_info.parameter_count != 2 ||
        abi_info.stack_words != 2) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "artifact closure ABI failed status=%d state=%u verified=%u params=%u stack=%u error=%s",
            abi_status, static_cast<unsigned>(abi_info.state),
            static_cast<unsigned>(abi_info.has_verified_call_layout), abi_info.parameter_count,
            abi_info.stack_words, dartplant_last_error());
        return abi_status == DARTPLANT_OK ? DARTPLANT_UNSUPPORTED_ABI : abi_status;
    }

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    // A retained live closure binds its copied FunctionType/call semantics to
    // the adapter's current capability generations at admission. The raw
    // callback helper intentionally has no VM adapter and cannot supply that
    // binding, even when the exact artifact has already proven the stack ABI.
    const DartPlantHookOptions options = {
        .struct_size = sizeof(options),
        .flags = 0,
        .on_enter = OnForcedStackClosureEnter,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = dartplant_fixture_dart_api_adapter(),
    };
    if (options.vm_adapter == nullptr) return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    const DartPlantStatus hook_status = dartplant_runtime_hook_method_with_profile(
        g_runtime, g_forced_stack_closure, &profile, &options, &g_forced_stack_closure_hook);
    __android_log_print(
        hook_status == DARTPLANT_OK ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "artifact closure hook status=%d source_live=%u source_offline=%u identity_receipt=%u kind=%u default_only=%u receiver_x0=1 typed_stack=1 args_desc=1 vm_adapter=%p target=0x%llx error=%s",
        hook_status, static_cast<unsigned>(source_live), static_cast<unsigned>(source_offline),
        static_cast<unsigned>(identity_ok), g_forced_stack_closure->function->function_kind,
        static_cast<unsigned>(g_forced_stack_closure->function->closure_call_entry_only),
        options.vm_adapter,
        static_cast<unsigned long long>(dartplant_method_runtime_address(g_forced_stack_closure)),
        hook_status == DARTPLANT_OK ? "none" : dartplant_last_error());
    return hook_status;
}

DartPlantStatus InstallTypeArgumentsProofHook(Dart_Handle retained_closure) {
    if (g_type_arguments_closure_hook != nullptr &&
        g_type_arguments_closure_hook->active.load(std::memory_order_acquire) &&
        g_type_arguments_closure != nullptr &&
        dartplant::IsRuntimeMethodOwnerAlive(g_runtime, g_type_arguments_closure)) {
        return DARTPLANT_OK;
    }
    if (g_type_arguments_closure_hook != nullptr) {
        if (g_type_arguments_closure_hook->active.load(std::memory_order_acquire)) {
            (void) dartplant_unhook(g_type_arguments_closure_hook);
        }
        dartplant_release_hook(g_type_arguments_closure_hook);
        g_type_arguments_closure_hook = nullptr;
    }
    if (g_type_arguments_closure != nullptr) {
        dartplant_release_method(g_type_arguments_closure);
        g_type_arguments_closure = nullptr;
    }
    const DartPlantMethodQuery query = {
        .struct_size = sizeof(DartPlantMethodQuery),
        .library_uri = "package:dartplant_fixture/main.dart",
        .class_name = "Global",
        .function_name = "[tear-off] signatureProbe",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    const DartPlantStatus lookup_status =
        dartplant_runtime_find_method(g_runtime, &query, &g_type_arguments_closure);
    const bool identity_ok = lookup_status == DARTPLANT_OK &&
                             HasCurrentMethodIdentityReceipt(g_type_arguments_closure) &&
                             g_type_arguments_closure->function->function_kind == 2 &&
                             g_type_arguments_closure->function->closure_call_entry_only &&
                             g_type_arguments_closure->record.entry_kind == DARTPLANT_ENTRY_DEFAULT;
    if (!identity_ok) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "TypeArguments closure identity failed status=%d method=%p source=%u kind=%u closure_only=%u aliases=%u error=%s",
            lookup_status, g_type_arguments_closure,
            g_type_arguments_closure == nullptr || g_type_arguments_closure->function == nullptr
                ? 0U
                : static_cast<unsigned>(g_type_arguments_closure->function->source),
            g_type_arguments_closure == nullptr || g_type_arguments_closure->function == nullptr
                ? 0U
                : g_type_arguments_closure->function->function_kind,
            static_cast<unsigned>(g_type_arguments_closure != nullptr &&
                                  g_type_arguments_closure->function != nullptr &&
                                  g_type_arguments_closure->function->closure_call_entry_only),
            g_type_arguments_closure == nullptr || g_type_arguments_closure->function == nullptr ||
                    g_type_arguments_closure->function->code_target == nullptr
                ? 0U
                : g_type_arguments_closure->function->code_target->AliasCount(),
            dartplant_last_error());
        return lookup_status == DARTPLANT_OK ? DARTPLANT_PROFILE_MISMATCH : lookup_status;
    }

    uint64_t retained_closure_raw = 0;
    uint64_t retained_function_raw = 0;
    uint32_t retained_function_offset = 0;
    if (!ResolveRetainedClosureFunction(
            retained_closure, dartplant_method_runtime_address(g_type_arguments_closure),
            &retained_closure_raw, &retained_function_raw, &retained_function_offset)) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "TypeArguments retained closure FunctionType bind failed handle=%p target=0x%llx error=%s",
            retained_closure,
            static_cast<unsigned long long>(
                dartplant_method_runtime_address(g_type_arguments_closure)),
            dartplant_last_error());
        return DARTPLANT_PROFILE_MISMATCH;
    }
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "TypeArguments retained closure FunctionType bound closure=0x%llx function=0x%llx field_offset=%u target=0x%llx",
        static_cast<unsigned long long>(retained_closure_raw),
        static_cast<unsigned long long>(retained_function_raw), retained_function_offset,
        static_cast<unsigned long long>(
            dartplant_method_runtime_address(g_type_arguments_closure)));

    // The retained Closure relation above is an observation-time cross-check
    // only. Function* is a compacting-GC object, so never cache
    // retained_function_raw into the long-lived method model. Compiler ABI
    // validation consumes this closure's immutable semantic snapshot when it
    // is retained, or the parent's snapshot for the artifact-only path. The
    // exact artifact remains the independent physical-entry/ABI certificate.

#if defined(DARTPLANT_DART_PLANT_TYPE_ARGUMENTS_CLOSURE_ABI_EVIDENCE_AVAILABLE)
    const DartPlantStatus evidence_status = dartplant_runtime_register_compiler_abi_evidence(
        g_runtime, g_type_arguments_closure, &kDartPlantTypeArgumentsClosureAbiEvidence);
    __android_log_print(evidence_status == DARTPLANT_OK ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR,
                        kTag, "TypeArguments closure compiler evidence status=%d error=%s",
                        evidence_status,
                        evidence_status == DARTPLANT_OK ? "none" : dartplant_last_error());
    if (evidence_status != DARTPLANT_OK) return evidence_status;
#endif

    DartPlantMethodAbiInfo abi_info{};
    abi_info.struct_size = sizeof(abi_info);
    const DartPlantStatus abi_status =
        dartplant_runtime_get_method_abi_info(g_runtime, g_type_arguments_closure, &abi_info);
    __android_log_print(
        abi_status == DARTPLANT_OK && abi_info.state == DARTPLANT_METHOD_ABI_VERIFIED &&
                abi_info.has_verified_call_layout != 0
            ? ANDROID_LOG_INFO
            : ANDROID_LOG_ERROR,
        kTag,
        "TypeArguments closure ABI status=%d state=%u verified=%u params=%u stack=%u source=%u target=0x%llx",
        abi_status, static_cast<unsigned>(abi_info.state),
        static_cast<unsigned>(abi_info.has_verified_call_layout), abi_info.parameter_count,
        abi_info.stack_words, static_cast<unsigned>(g_type_arguments_closure->function->source),
        static_cast<unsigned long long>(
            dartplant_method_runtime_address(g_type_arguments_closure)));
    if (abi_status != DARTPLANT_OK || abi_info.state != DARTPLANT_METHOD_ABI_VERIFIED ||
        abi_info.has_verified_call_layout == 0) {
        return abi_status == DARTPLANT_OK ? DARTPLANT_UNSUPPORTED_ABI : abi_status;
    }

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    DartPlantHookOptions options = {
        .struct_size = sizeof(options),
        .flags = 0,
        .on_enter = OnTypeArgumentsProofEnter,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = dartplant_fixture_dart_api_adapter(),
    };
    if (options.vm_adapter == nullptr) return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    const DartPlantStatus hook_status = dartplant_runtime_hook_method_with_profile(
        g_runtime, g_type_arguments_closure, &profile, &options, &g_type_arguments_closure_hook);
    __android_log_print(
        hook_status == DARTPLANT_OK ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "TypeArguments closure hook status=%d vm_adapter=%p target=0x%llx error=%s", hook_status,
        options.vm_adapter,
        static_cast<unsigned long long>(dartplant_method_runtime_address(g_type_arguments_closure)),
        hook_status == DARTPLANT_OK ? "none" : dartplant_last_error());
    return hook_status;
}

DartPlantStatus InstallAdvancedOrdinaryAotHooks() {
    if (g_verified_abi_double_hook != nullptr || g_verified_abi_double_observer_hook != nullptr) {
        return DARTPLANT_ALREADY_HOOKED;
    }
    if (g_verified_abi_double == nullptr &&
        !FindLiveTopLevelMethod("verifiedAbiDouble", &g_verified_abi_double)) {
        return DARTPLANT_METHOD_NOT_FOUND;
    }
    const bool ordinary_identity_receipt = HasCurrentMethodIdentityReceipt(g_verified_abi_double);
    const bool ordinary_aot_resolved = ordinary_identity_receipt;
    const DartPlantStatus ordinary_index_status =
        ordinary_aot_resolved ? DARTPLANT_OK : DARTPLANT_METHOD_NOT_FOUND;
    DartPlantStatus ordinary_evidence_status = DARTPLANT_NOT_INITIALIZED;
    DartPlantStatus ordinary_abi_info_status = DARTPLANT_NOT_INITIALIZED;
    DartPlantMethodAbiInfo ordinary_abi_info{};
    ordinary_abi_info.struct_size = sizeof(ordinary_abi_info);
    DartPlantStatus ordinary_hook_status = DARTPLANT_NOT_INITIALIZED;
    DartPlantStatus ordinary_observer_hook_status = DARTPLANT_NOT_INITIALIZED;
    if (ordinary_aot_resolved) {
        ordinary_abi_info_status = dartplant_runtime_get_method_abi_info(
            g_runtime, g_verified_abi_double, &ordinary_abi_info);
        ordinary_evidence_status = ordinary_abi_info_status == DARTPLANT_OK &&
                                           ordinary_abi_info.state == DARTPLANT_METHOD_ABI_VERIFIED
                                       ? DARTPLANT_OK
                                       : DARTPLANT_UNSUPPORTED_ABI;
        if (ordinary_abi_info_status == DARTPLANT_OK &&
            ordinary_abi_info.state == DARTPLANT_METHOD_ABI_VERIFIED &&
            ordinary_abi_info.has_verified_call_layout != 0) {
            DartPlantHookOptions ordinary_options = {
                .struct_size = sizeof(ordinary_options),
                .flags = 0,
                .on_enter = OnVerifiedAbiDoubleEnter,
                .on_leave = OnVerifiedAbiDoubleLeave,
                .user_data = nullptr,
                .vm_adapter = nullptr,
            };
            DartPlantHookPlan* plan = nullptr;
            ordinary_hook_status = dartplant_runtime_build_hook_plan(
                g_runtime, g_verified_abi_double, 1u << DARTPLANT_ENTRY_DEFAULT, &plan);
            if (ordinary_hook_status == DARTPLANT_OK) {
                ordinary_hook_status = dartplant_runtime_install_hook_plan(
                    g_runtime, plan, &ordinary_options, DARTPLANT_HOOK_REQUIRE_ALL_PROVEN,
                    &g_verified_abi_double_hook);
            }
            dartplant_release_hook_plan(plan);
            if (ordinary_hook_status == DARTPLANT_OK) {
                DartPlantHookOptions observer_options = {
                    .struct_size = sizeof(observer_options),
                    .flags = 0,
                    .on_enter = OnVerifiedAbiDoubleObserver,
                    .on_leave = nullptr,
                    .user_data = nullptr,
                    .vm_adapter = nullptr,
                };
                ordinary_observer_hook_status = dartplant_runtime_hook_method_handle(
                    g_runtime, g_verified_abi_double, &observer_options,
                    &g_verified_abi_double_observer_hook);
            }
        }
    }
    const bool ordinary_aot_discovery =
        ordinary_aot_resolved && ordinary_evidence_status == DARTPLANT_OK &&
        ordinary_abi_info_status == DARTPLANT_OK &&
        ordinary_abi_info.state == DARTPLANT_METHOD_ABI_VERIFIED &&
        ordinary_abi_info.has_verified_call_layout != 0 && ordinary_hook_status == DARTPLANT_OK &&
        ordinary_observer_hook_status == DARTPLANT_OK;
    __android_log_print(
        ordinary_aot_discovery ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "DartPlant ordinary AOT discovery: %u index_status=%d evidence_status=%d abi_info_status=%d abi_state=%u verified_layout=%u hook_status=%d observer_hook_status=%d source=%s source_live=%u source_offline=%u identity_receipt=%u entry=0x%llx function=0x%llx code=0x%llx error=%s",
        static_cast<unsigned>(ordinary_aot_discovery), ordinary_index_status,
        ordinary_evidence_status, ordinary_abi_info_status,
        static_cast<unsigned>(ordinary_abi_info.state),
        static_cast<unsigned>(ordinary_abi_info.has_verified_call_layout), ordinary_hook_status,
        ordinary_observer_hook_status,
        g_verified_abi_double == nullptr || g_verified_abi_double->function == nullptr ? "none"
        : g_verified_abi_double->function->source == dartplant::DartFunctionSource::kLiveVm
            ? "live-vm+artifact-evidence"
        : g_verified_abi_double->function->source ==
                dartplant::DartFunctionSource::kOfflineSnapshotIndex
            ? "artifact-index"
            : "other",
        static_cast<unsigned>(
            g_verified_abi_double != nullptr && g_verified_abi_double->function != nullptr &&
            g_verified_abi_double->function->source == dartplant::DartFunctionSource::kLiveVm),
        static_cast<unsigned>(g_verified_abi_double != nullptr &&
                              g_verified_abi_double->function != nullptr &&
                              g_verified_abi_double->function->source ==
                                  dartplant::DartFunctionSource::kOfflineSnapshotIndex),
        static_cast<unsigned>(ordinary_identity_receipt),
        static_cast<unsigned long long>(
            g_verified_abi_double == nullptr
                ? 0
                : dartplant_method_runtime_address(g_verified_abi_double)),
        static_cast<unsigned long long>(g_verified_abi_double == nullptr ||
                                                g_verified_abi_double->function == nullptr
                                            ? 0
                                            : g_verified_abi_double->function->function_object),
        static_cast<unsigned long long>(g_verified_abi_double == nullptr ||
                                                g_verified_abi_double->function == nullptr
                                            ? 0
                                            : g_verified_abi_double->function->code_object),
        ordinary_aot_discovery ? "none" : dartplant_last_error());
    return ordinary_aot_discovery
               ? DARTPLANT_OK
               : (ordinary_hook_status != DARTPLANT_OK ? ordinary_hook_status
                                                       : DARTPLANT_UNSUPPORTED_ABI);
}

void CompleteBootstrap(DartPlantStatus bootstrap_status, DartPlantLiveVmBootstrapInfo bootstrap,
                       const char* source) {
    __android_log_print(
        bootstrap_status == DARTPLANT_OK ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "cold bootstrap status=%d source=%s tid=%u signal=%u rounds=%u sampled=%u captured=%u validated=%u send_fail=%u timeout=%u ui_polls=%u ui_hits=%u dart_pc=%u nonzero_thr=%u pc=0x%llx last_tid=%u last_pc=0x%llx last_thr=0x%llx last_pp=0x%llx last_heap=0x%llx last_null=0x%llx validation_error=%s error=%s",
        bootstrap_status, source, bootstrap.selected_tid, bootstrap.signal_number, bootstrap.rounds,
        bootstrap.sampled_threads, bootstrap.captured_contexts, bootstrap.validated_candidates,
        bootstrap.signal_send_failures, bootstrap.sample_timeouts, bootstrap.ui_activity_polls,
        bootstrap.ui_activity_hits, bootstrap.dart_instruction_samples,
        bootstrap.nonzero_thr_samples, static_cast<unsigned long long>(bootstrap.selected_pc),
        bootstrap.last_candidate_tid, static_cast<unsigned long long>(bootstrap.last_candidate_pc),
        static_cast<unsigned long long>(bootstrap.last_candidate_thr),
        static_cast<unsigned long long>(bootstrap.last_candidate_pp),
        static_cast<unsigned long long>(bootstrap.last_candidate_heap_bits),
        static_cast<unsigned long long>(bootstrap.last_candidate_null),
        bootstrap.last_validation_error,
        bootstrap_status == DARTPLANT_OK ? "none" : dartplant_last_error());
    if (bootstrap_status != DARTPLANT_OK) {
        g_cold_bootstrap_status.store(bootstrap_status, std::memory_order_release);
        return;
    }

    DartPlantRuntimeInfo runtime_info{};
    runtime_info.struct_size = sizeof(runtime_info);
    const DartPlantStatus info_status = dartplant_runtime_get_info(g_runtime, &runtime_info);
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "cold runtime info status=%d state=%u live_index_ready=%u profile_matched=%u modules=%u",
        info_status, static_cast<unsigned>(runtime_info.state),
        static_cast<unsigned>(runtime_info.live_function_index_ready),
        static_cast<unsigned>(runtime_info.profile_matched), runtime_info.loaded_module_count);
    if (info_status != DARTPLANT_OK || runtime_info.live_function_index_ready == 0 ||
        runtime_info.state != DARTPLANT_RUNTIME_READY) {
        g_cold_bootstrap_status.store(DARTPLANT_RUNTIME_NOT_READY, std::memory_order_release);
        return;
    }

    // A root/engine incarnation change advances the runtime generation. Any
    // fixture-owned method/hook handles from the previous generation must be
    // released before this bootstrap republishes the current live graph.
    // Secondary image add/remove keeps the generation stable and therefore
    // does not disturb valid root bindings.
    ReleaseStaleFixtureGenerationBindings();

    // Bind the generated artifact/evidence to this advanced runtime while the
    // target bytes are still pristine. The independent simple consumer will
    // shortly install a physical hook on verifiedAbiDouble; a runtime that has
    // never validated the artifact must not accept already-patched code as the
    // compiler fingerprint source of truth.
    DartPlantMethod* artifact_prime = nullptr;
    const DartPlantMethodQuery artifact_prime_query = {
        .struct_size = sizeof(DartPlantMethodQuery),
        .library_uri = "package:dartplant_fixture/main.dart",
        .class_name = "Global",
        .function_name = "verifiedAbiDouble",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    const DartPlantStatus artifact_prime_status =
        dartplant_runtime_find_method(g_runtime, &artifact_prime_query, &artifact_prime);
    if (artifact_prime != nullptr) dartplant_release_method(artifact_prime);
    __android_log_print(
        artifact_prime_status == DARTPLANT_OK ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "advanced artifact prebind status=%d error=%s", artifact_prime_status,
        artifact_prime_status == DARTPLANT_OK ? "none" : dartplant_last_error());
    if (artifact_prime_status != DARTPLANT_OK) {
        g_cold_bootstrap_status.store(artifact_prime_status, std::memory_order_release);
        return;
    }

    DartPlantLiveVmFunctionIndexInfo function_index{};
    function_index.struct_size = sizeof(function_index);
    if (dartplant_runtime_get_function_index_info(g_runtime, &function_index) != DARTPLANT_OK ||
        function_index.function_count == 0 || function_index.code_target_count == 0) {
        LogFailure("automatic live Function index");
        g_cold_bootstrap_status.store(DARTPLANT_RUNTIME_NOT_READY, std::memory_order_release);
        return;
    }
    const bool dedup_instructions =
        SnapshotHasExactFeature(g_snapshot_info.snapshot_features, "dedup_instructions");
    const bool no_dedup_instructions =
        SnapshotHasExactFeature(g_snapshot_info.snapshot_features, "no-dedup_instructions");
    if (dedup_instructions == no_dedup_instructions) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "live Function index producer mode is ambiguous dedup=%u no_dedup=%u features=%s",
            static_cast<unsigned>(dedup_instructions), static_cast<unsigned>(no_dedup_instructions),
            g_snapshot_info.snapshot_features == nullptr ? "" : g_snapshot_info.snapshot_features);
        g_cold_bootstrap_status.store(DARTPLANT_PROFILE_MISMATCH, std::memory_order_release);
        return;
    }
    g_expect_deduplicated_shared_code.store(dedup_instructions, std::memory_order_release);
    const uint32_t expected_instrumented_aliases = dedup_instructions ? 2U : 1U;
    bool indexed_instrumented_add = false;
    bool indexed_add_int = false;
    bool indexed_echo_object = false;
    bool indexed_closure_entry_proof = false;
    uint64_t indexed_entry_va = 0;
    uint32_t instrumented_owner_class_id = 0;
    uint32_t instrumented_owner_function_index = UINT32_MAX;
    uint64_t instrumented_runtime_entry = 0;
    uint32_t add_int_owner_class_id = 0;
    uint32_t add_int_owner_function_index = UINT32_MAX;
    uint64_t add_int_runtime_entry = 0;
    for (uint32_t position = 0; position < function_index.function_count; ++position) {
        DartPlantLiveVmFunctionInfo function{};
        function.struct_size = sizeof(function);
        if (dartplant_runtime_get_function_info(g_runtime, position, &function) != DARTPLANT_OK) {
            LogFailure("live FunctionInfo enumeration");
            g_cold_bootstrap_status.store(DARTPLANT_RUNTIME_NOT_READY, std::memory_order_release);
            return;
        }
        if (std::strcmp(function.library_uri, "package:dartplant_fixture/main.dart") == 0 &&
            std::strcmp(function.class_name, "Global") == 0 &&
            std::strcmp(function.function_name, "instrumentedAdd") == 0) {
            __android_log_print(
                ANDROID_LOG_INFO, kTag,
                "entry-family instrumentedAdd mask=0x%x aliases=%u/%u/%u/%u aggregate=%u expected=%u dedup=%u fn=0x%llx fn_u=0x%llx code=0x%llx code_u=0x%llx mono=0x%llx mono_u=0x%llx",
                function.entry_kind_mask, function.entry_alias_counts[0],
                function.entry_alias_counts[1], function.entry_alias_counts[2],
                function.entry_alias_counts[3], function.entry_alias_count,
                expected_instrumented_aliases, static_cast<unsigned>(dedup_instructions),
                static_cast<unsigned long long>(function.function_entry_point),
                static_cast<unsigned long long>(function.function_unchecked_entry_point),
                static_cast<unsigned long long>(function.code_entry_point),
                static_cast<unsigned long long>(function.code_unchecked_entry_point),
                static_cast<unsigned long long>(function.code_monomorphic_entry_point),
                static_cast<unsigned long long>(function.code_monomorphic_unchecked_entry_point));
            indexed_instrumented_add =
                function.function == 0 && function.code == 0 && function.code_object_pool == 0 &&
                function.owner_class == 0 && function.library == 0 && function.code_size != 0 &&
                function.owner_class_id != 0 && function.owner_function_index != UINT32_MAX &&
                function.entry_alias_count == expected_instrumented_aliases &&
                function.entry_va + g_snapshot_info.load_bias == function.function_entry_point &&
                function.entry_kind_mask == 0x0f &&
                function.function_entry_point == function.code_entry_point &&
                function.function_unchecked_entry_point == function.code_unchecked_entry_point &&
                function.code_monomorphic_entry_point != 0 &&
                function.code_monomorphic_unchecked_entry_point != 0;
            indexed_entry_va = function.entry_va;
            instrumented_owner_class_id = function.owner_class_id;
            instrumented_owner_function_index = function.owner_function_index;
            instrumented_runtime_entry = function.function_entry_point;
        }
        if (std::strcmp(function.library_uri, "package:dartplant_fixture/main.dart") == 0 &&
            std::strcmp(function.class_name, "DartPlantFixture") == 0 &&
            std::strcmp(function.function_name, "addInt") == 0) {
            indexed_add_int =
                function.function == 0 && function.code == 0 && function.code_object_pool == 0 &&
                function.owner_class == 0 && function.library == 0 && function.code_size != 0 &&
                function.owner_class_id != 0 && function.owner_function_index != UINT32_MAX &&
                function.entry_alias_count == expected_instrumented_aliases &&
                function.function_entry_point == function.code_entry_point;
            add_int_owner_class_id = function.owner_class_id;
            add_int_owner_function_index = function.owner_function_index;
            add_int_runtime_entry = function.function_entry_point;
            __android_log_print(
                ANDROID_LOG_INFO, kTag,
                "entry-family addInt aliases=%u expected=%u dedup=%u owner_slot=%u/%u entry=0x%llx",
                function.entry_alias_count, expected_instrumented_aliases,
                static_cast<unsigned>(dedup_instructions), function.owner_class_id,
                function.owner_function_index,
                static_cast<unsigned long long>(function.function_entry_point));
        }
        if (std::strcmp(function.library_uri, "package:dartplant_fixture/main.dart") == 0 &&
            std::strcmp(function.class_name, "Global") == 0 &&
            std::strcmp(function.function_name, "nullableEchoObject") == 0) {
            indexed_echo_object =
                function.function == 0 && function.code == 0 && function.code_object_pool == 0 &&
                function.owner_class == 0 && function.library == 0 && function.code_size != 0 &&
                function.owner_class_id != 0 && function.owner_function_index != UINT32_MAX &&
                function.entry_alias_count == 1;
        }
        if (function.function_kind == 1 || function.function_kind == 2) {
            __android_log_print(
                ANDROID_LOG_INFO, kTag,
                "closure-entry name=%s kind=%u only=%u mask=0x%x aliases=%u/%u/%u/%u fn=0x%llx fn_u=0x%llx code=0x%llx code_u=0x%llx mono=0x%llx mono_u=0x%llx",
                function.function_name, function.function_kind, function.closure_call_entry_only,
                function.entry_kind_mask, function.entry_alias_counts[0],
                function.entry_alias_counts[1], function.entry_alias_counts[2],
                function.entry_alias_counts[3],
                static_cast<unsigned long long>(function.function_entry_point),
                static_cast<unsigned long long>(function.function_unchecked_entry_point),
                static_cast<unsigned long long>(function.code_entry_point),
                static_cast<unsigned long long>(function.code_unchecked_entry_point),
                static_cast<unsigned long long>(function.code_monomorphic_entry_point),
                static_cast<unsigned long long>(function.code_monomorphic_unchecked_entry_point));
        }
        if (function.function_kind == 2 && function.closure_call_entry_only != 0 &&
            function.entry_kind_mask == 0x01 && function.function_entry_point != 0 &&
            function.function_entry_point == function.code_entry_point &&
            function.entry_alias_counts[DARTPLANT_ENTRY_DEFAULT] != 0 &&
            function.entry_alias_counts[DARTPLANT_ENTRY_UNCHECKED] == 0 &&
            function.entry_alias_counts[DARTPLANT_ENTRY_MONOMORPHIC] == 0 &&
            function.entry_alias_counts[DARTPLANT_ENTRY_MONOMORPHIC_UNCHECKED] == 0) {
            indexed_closure_entry_proof = true;
        }
    }
    DartPlantObjectPoolEntryInfo unsafe_pool_entry{};
    unsafe_pool_entry.struct_size = sizeof(unsafe_pool_entry);
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
    const DartPlantStatus unsafe_pool_status =
        dartplant_runtime_read_global_object_pool_entry(g_runtime, 0, &unsafe_pool_entry);
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
    const bool pool_live_read_fail_closed = unsafe_pool_status == DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    if (!pool_live_read_fail_closed) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "ObjectPool lease boundary violated status=%d expected=%d",
                            unsafe_pool_status, DARTPLANT_VM_BRIDGE_UNAVAILABLE);
        LogFailure("ObjectPool observation lease boundary");
        g_cold_bootstrap_status.store(DARTPLANT_PROFILE_MISMATCH, std::memory_order_release);
        return;
    }

    // ObjectPool entries may contain tagged heap objects, so their values must
    // never escape a moving-GC observation lease. CompleteBootstrap runs on an
    // ordinary native worker after that lease has ended. Keep the public
    // runtime API fail-closed here and test only the immutable index-space
    // arithmetic that does not dereference ObjectPool/heap memory.
    uint32_t decoded_pool_entries = 0;
    for (uint32_t index = 0; index < 32; ++index) {
        uint64_t offset = 0;
        uint32_t round_trip_index = UINT32_MAX;
        if (dartplant_live_vm_object_pool_offset_from_index(&g_snapshot_info, index, &offset) !=
                DARTPLANT_OK ||
            dartplant_live_vm_object_pool_index_from_offset(&g_snapshot_info, offset,
                                                            &round_trip_index) != DARTPLANT_OK ||
            round_trip_index != index) {
            LogFailure("ObjectPool index-space decode");
            g_cold_bootstrap_status.store(DARTPLANT_PROFILE_MISMATCH, std::memory_order_release);
            return;
        }
        ++decoded_pool_entries;
    }
    const bool distinct_stable_owner_slots =
        instrumented_owner_class_id != add_int_owner_class_id ||
        instrumented_owner_function_index != add_int_owner_function_index;
    const bool producer_identity_ok =
        indexed_add_int && distinct_stable_owner_slots &&
        (dedup_instructions ? instrumented_runtime_entry == add_int_runtime_entry
                            : instrumented_runtime_entry != add_int_runtime_entry);
    if (!indexed_instrumented_add || !indexed_echo_object || !producer_identity_ok) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "live FunctionInfo producer verification instrumented=%u add_int=%u echo=%u identity=%u dedup=%u instrumented_slot=%u/%u add_int_slot=%u/%u instrumented_entry=0x%llx add_int_entry=0x%llx",
            static_cast<unsigned>(indexed_instrumented_add), static_cast<unsigned>(indexed_add_int),
            static_cast<unsigned>(indexed_echo_object), static_cast<unsigned>(producer_identity_ok),
            static_cast<unsigned>(dedup_instructions), instrumented_owner_class_id,
            instrumented_owner_function_index, add_int_owner_class_id, add_int_owner_function_index,
            static_cast<unsigned long long>(instrumented_runtime_entry),
            static_cast<unsigned long long>(add_int_runtime_entry));
        LogFailure("live FunctionInfo entry verification");
        g_cold_bootstrap_status.store(DARTPLANT_METHOD_NOT_FOUND, std::memory_order_release);
        return;
    }
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "live-index functions=%u entry_targets=%u shared_payloads=%u skipped=%u instrumented_entry_va=0x%llx pool_index_space=%u pool_live_fail_closed=%u retained_closure_proof=%u dedup=%u producer_identity=%u",
        function_index.function_count, function_index.code_target_count,
        function_index.shared_code_target_count, function_index.skipped_function_count,
        static_cast<unsigned long long>(indexed_entry_va), decoded_pool_entries,
        static_cast<unsigned>(pool_live_read_fail_closed),
        static_cast<unsigned>(indexed_closure_entry_proof),
        static_cast<unsigned>(dedup_instructions), static_cast<unsigned>(producer_identity_ok));

    if (!FindLiveTopLevelMethod("instrumentedAdd", &g_instrumented_add)) {
        LogFailure("live VM method resolution");
        g_cold_bootstrap_status.store(DARTPLANT_METHOD_NOT_FOUND, std::memory_order_release);
        return;
    }

    DartPlantRuntimeProfile instrumented_add_profile{};
    dartplant_runtime_profile_init_arm64_aot(&instrumented_add_profile);
    instrumented_add_profile.flags =
        DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT |
        DARTPLANT_PROFILE_TAGGED_GP_ARGUMENTS | DARTPLANT_PROFILE_TAGGED_GP_RESULT;
    instrumented_add_profile.argument_count = 2;
    instrumented_add_profile.argument_locations[0] = {DARTPLANT_ABI_GP_REGISTER, 1, {0, 0}};
    instrumented_add_profile.argument_locations[1] = {DARTPLANT_ABI_GP_REGISTER, 2, {0, 0}};
    instrumented_add_profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};
    if (dedup_instructions) {
        DartPlantHook* rejected_hook = nullptr;
        const DartPlantStatus fail_closed_status =
            InstallMethodHook(g_instrumented_add, instrumented_add_profile, OnInstrumentedAddLeave,
                              &rejected_hook, OnInstrumentedAddEnter);
        if (fail_closed_status != DARTPLANT_SHARED_CODE_ENTRY || rejected_hook != nullptr) {
            __android_log_print(ANDROID_LOG_ERROR, kTag,
                                "shared-code fail-closed check failed status=%d hook=%p error=%s",
                                fail_closed_status, rejected_hook, dartplant_last_error());
            g_cold_bootstrap_status.store(DARTPLANT_HOOK_FAILED, std::memory_order_release);
            return;
        }
        const DartPlantStatus hook_status = InstallMethodHook(
            g_instrumented_add, instrumented_add_profile, OnInstrumentedAddLeave,
            &g_instrumented_add_hook, OnInstrumentedAddEnter, DARTPLANT_HOOK_ALLOW_SHARED_CODE);
        if (hook_status != DARTPLANT_OK) {
            LogFailure("shared-code hook installation");
            g_cold_bootstrap_status.store(hook_status, std::memory_order_release);
            return;
        }
    } else {
        const DartPlantStatus hook_status =
            InstallMethodHook(g_instrumented_add, instrumented_add_profile, OnInstrumentedAddLeave,
                              &g_instrumented_add_hook, OnInstrumentedAddEnter);
        if (hook_status != DARTPLANT_OK || g_instrumented_add_hook == nullptr ||
            g_instrumented_add->function == nullptr ||
            g_instrumented_add->function->code_target == nullptr ||
            g_instrumented_add->function->code_target->IsShared() ||
            g_instrumented_add->function->code_target->AliasCount() != 1) {
            __android_log_print(
                ANDROID_LOG_ERROR, kTag,
                "no-dedup unique hook check failed status=%d hook=%p shared=%u aliases=%u error=%s",
                hook_status, g_instrumented_add_hook,
                static_cast<unsigned>(g_instrumented_add != nullptr &&
                                      g_instrumented_add->function != nullptr &&
                                      g_instrumented_add->function->code_target != nullptr &&
                                      g_instrumented_add->function->code_target->IsShared()),
                g_instrumented_add == nullptr || g_instrumented_add->function == nullptr ||
                        g_instrumented_add->function->code_target == nullptr
                    ? 0U
                    : g_instrumented_add->function->code_target->AliasCount(),
                dartplant_last_error());
            g_cold_bootstrap_status.store(
                hook_status != DARTPLANT_OK ? hook_status : DARTPLANT_HOOK_FAILED,
                std::memory_order_release);
            return;
        }
    }

    const DartPlantMethodQuery add_int_query = {
        .struct_size = sizeof(DartPlantMethodQuery),
        .library_uri = "package:dartplant_fixture/main.dart",
        .class_name = "DartPlantFixture",
        .function_name = "addInt",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    const DartPlantStatus add_int_status =
        dartplant_runtime_find_method(g_runtime, &add_int_query, &g_add_int);
    const bool add_int_model_ok =
        add_int_status == DARTPLANT_OK && g_add_int != nullptr && g_add_int->function != nullptr &&
        g_add_int->function->code_target != nullptr && g_instrumented_add->function != nullptr &&
        g_instrumented_add->function->code_target != nullptr &&
        g_add_int->function->function_object == 0 && g_add_int->function->code_object == 0 &&
        g_instrumented_add->function->function_object == 0 &&
        g_instrumented_add->function->code_object == 0 &&
        !dartplant::SameLogicalFunctionIdentity(g_add_int->function->identity,
                                                g_instrumented_add->function->identity) &&
        (dedup_instructions
             ? (g_add_int->function->code_target == g_instrumented_add->function->code_target &&
                g_add_int->function->code_target->IsShared())
             : (g_add_int->function->code_target != g_instrumented_add->function->code_target &&
                !g_add_int->function->code_target->IsShared() &&
                !g_instrumented_add->function->code_target->IsShared()));
    if (!add_int_model_ok) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "addInt producer identity failed status=%d dedup=%u instrumented_fn=0x%llx add_int_fn=0x%llx instrumented_code=0x%llx add_int_code=0x%llx instrumented_target=%p add_int_target=%p error=%s",
            add_int_status, static_cast<unsigned>(dedup_instructions),
            static_cast<unsigned long long>(g_instrumented_add == nullptr ||
                                                    g_instrumented_add->function == nullptr
                                                ? 0
                                                : g_instrumented_add->function->function_object),
            static_cast<unsigned long long>(g_add_int == nullptr || g_add_int->function == nullptr
                                                ? 0
                                                : g_add_int->function->function_object),
            static_cast<unsigned long long>(g_instrumented_add == nullptr ||
                                                    g_instrumented_add->function == nullptr
                                                ? 0
                                                : g_instrumented_add->function->code_object),
            static_cast<unsigned long long>(g_add_int == nullptr || g_add_int->function == nullptr
                                                ? 0
                                                : g_add_int->function->code_object),
            g_instrumented_add == nullptr || g_instrumented_add->function == nullptr
                ? nullptr
                : static_cast<void*>(g_instrumented_add->function->code_target.get()),
            g_add_int == nullptr || g_add_int->function == nullptr
                ? nullptr
                : static_cast<void*>(g_add_int->function->code_target.get()),
            dartplant_last_error());
        LogFailure(dedup_instructions ? "shared addInt live resolution"
                                      : "no-dedup addInt live resolution");
        g_cold_bootstrap_status.store(DARTPLANT_METHOD_NOT_FOUND, std::memory_order_release);
        return;
    }
    if (dedup_instructions) {
        DartPlantHookOptions add_int_listener_options = {
            .struct_size = sizeof(DartPlantHookOptions),
            .flags = DARTPLANT_HOOK_ALLOW_SHARED_CODE,
            .on_enter = OnSharedAddIntListenerEnter,
            .on_leave = nullptr,
            .user_data = nullptr,
            .vm_adapter = nullptr,
        };
        const DartPlantStatus listener_status = dartplant_runtime_add_listener(
            g_runtime, g_add_int, &add_int_listener_options, -100, &g_add_int_listener);
        if (listener_status != DARTPLANT_OK) {
            LogFailure("shared addInt listener");
            g_cold_bootstrap_status.store(listener_status, std::memory_order_release);
            return;
        }
    }
    g_shared_policy_ok.store(true, std::memory_order_release);
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "producer code-identity policy verified mode=%s instrumented_target=%p add_int_target=%p instrumented_aliases=%u add_int_aliases=%u",
        dedup_instructions ? "dedup-shared" : "no-dedup-unique",
        static_cast<void*>(g_instrumented_add->function->code_target.get()),
        static_cast<void*>(g_add_int->function->code_target.get()),
        g_instrumented_add->function->code_target->AliasCount(),
        g_add_int->function->code_target->AliasCount());

    if (!FindLiveTopLevelMethod("nullableEchoObject", &g_echo_object)) {
        LogFailure("nullable object live resolution");
        g_cold_bootstrap_status.store(DARTPLANT_METHOD_NOT_FOUND, std::memory_order_release);
        return;
    }
    DartPlantRuntimeProfile echo_object_profile{};
    dartplant_runtime_profile_init_arm64_aot(&echo_object_profile);
    echo_object_profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS |
                                DARTPLANT_PROFILE_RAW_GP_RESULT |
                                DARTPLANT_PROFILE_TAGGED_GP_RESULT;
    // Optimized nullable object arguments are not assumed to remain in a GP
    // register at this entry. This fixture validates semantic result handling.
    echo_object_profile.argument_count = 0;
    echo_object_profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};
    const DartPlantStatus echo_hook_status =
        InstallMethodHook(g_echo_object, echo_object_profile, OnEchoObjectLeave,
                          &g_echo_object_hook, OnEchoObjectEnter);
    if (echo_hook_status != DARTPLANT_OK) {
        LogFailure("nullable object semantic hook");
        g_cold_bootstrap_status.store(echo_hook_status, std::memory_order_release);
        return;
    }

    if (!FindLiveTopLevelMethod("negateBool", &g_negate_bool)) {
        LogFailure("bool live resolution");
        g_cold_bootstrap_status.store(DARTPLANT_METHOD_NOT_FOUND, std::memory_order_release);
        return;
    }

    DartPlantDartFunctionSignatureInfo bool_signature{};
    bool_signature.struct_size = sizeof(bool_signature);
    DartPlantDartParameterInfo bool_parameter{};
    bool_parameter.struct_size = sizeof(bool_parameter);
    DartPlantLiveVmProfile live_profile{};
    live_profile.struct_size = sizeof(live_profile);
    const DartPlantStatus signature_status =
        dartplant_runtime_get_method_signature(g_runtime, g_negate_bool, &bool_signature);
    const DartPlantStatus parameter_status =
        dartplant_runtime_get_method_parameter(g_runtime, g_negate_bool, 0, &bool_parameter);
    const DartPlantStatus profile_status =
        dartplant_live_vm_select_profile(&g_snapshot_info, &live_profile);
    const auto* live_record = dartplant::FindRuntimeProfileByVersion(live_profile.profile_version);
    const uint32_t expected_bool_cid = live_record == nullptr ? 0 : live_record->canonical_bool.cid;
    const bool signature_ok =
        signature_status == DARTPLANT_OK && parameter_status == DARTPLANT_OK &&
        profile_status == DARTPLANT_OK && live_record != nullptr && expected_bool_cid != 0 &&
        bool_signature.parameter_count == 1 && bool_signature.implicit_parameter_count == 0 &&
        bool_signature.fixed_parameter_count == 1 && bool_signature.optional_parameter_count == 0 &&
        bool_signature.type_parameter_count == 0 &&
        bool_signature.parent_type_argument_count == 0 &&
        !bool_signature.has_named_optional_parameters &&
        bool_signature.result_type.kind == DARTPLANT_DART_TYPE_INTERFACE &&
        bool_signature.result_type.nullability == DARTPLANT_DART_NULLABILITY_NON_NULLABLE &&
        bool_signature.result_type.type_class_id == expected_bool_cid &&
        bool_parameter.kind == DARTPLANT_DART_PARAMETER_REQUIRED_POSITIONAL &&
        bool_parameter.is_required && bool_parameter.type.kind == DARTPLANT_DART_TYPE_INTERFACE &&
        bool_parameter.type.nullability == DARTPLANT_DART_NULLABILITY_NON_NULLABLE &&
        bool_parameter.type.type_class_id == expected_bool_cid;
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "FunctionType semantic probe status=%d parameter_status=%d profile=%u params=%u implicit=%u fixed=%u optional=%u result_cid=%u parameter_cid=%u passed=%u",
        signature_status, parameter_status, live_profile.profile_version,
        bool_signature.parameter_count, bool_signature.implicit_parameter_count,
        bool_signature.fixed_parameter_count, bool_signature.optional_parameter_count,
        bool_signature.result_type.type_class_id, bool_parameter.type.type_class_id,
        static_cast<unsigned>(signature_ok));
    __android_log_print(ANDROID_LOG_INFO, kTag, "DartPlant FunctionType semantic probe: %u",
                        static_cast<unsigned>(signature_ok));
    if (!signature_ok) {
        LogFailure("FunctionType semantic parser");
        g_cold_bootstrap_status.store(
            signature_status != DARTPLANT_OK ? signature_status : DARTPLANT_PROFILE_MISMATCH,
            std::memory_order_release);
        return;
    }

    if (!FindLiveTopLevelMethod("signatureProbe", &g_signature_probe)) {
        LogFailure("generic FunctionType live resolution");
        g_cold_bootstrap_status.store(DARTPLANT_METHOD_NOT_FOUND, std::memory_order_release);
        return;
    }
    DartPlantDartFunctionSignatureInfo generic_signature{};
    generic_signature.struct_size = sizeof(generic_signature);
    DartPlantDartParameterInfo generic_parameters[3] = {};
    for (auto& parameter : generic_parameters) parameter.struct_size = sizeof(parameter);
    const DartPlantStatus generic_signature_status =
        dartplant_runtime_get_method_signature(g_runtime, g_signature_probe, &generic_signature);
    DartPlantStatus generic_parameter_status = DARTPLANT_OK;
    for (uint32_t index = 0; index < 3 && generic_parameter_status == DARTPLANT_OK; ++index) {
        generic_parameter_status = dartplant_runtime_get_method_parameter(
            g_runtime, g_signature_probe, index, &generic_parameters[index]);
    }
    const auto& generic_value = generic_parameters[0];
    const bool type_parameter_matches =
        generic_signature.result_type.kind == DARTPLANT_DART_TYPE_PARAMETER &&
        generic_value.type.kind == DARTPLANT_DART_TYPE_PARAMETER &&
        generic_signature.result_type.is_function_type_parameter &&
        generic_value.type.is_function_type_parameter &&
        generic_signature.result_type.type_parameter_base ==
            generic_value.type.type_parameter_base &&
        generic_signature.result_type.type_parameter_index ==
            generic_value.type.type_parameter_index;
    bool enabled_ok = false;
    bool count_ok = false;
    for (uint32_t index = 1; index < 3; ++index) {
        const auto& parameter = generic_parameters[index];
        if (std::strcmp(parameter.name, "enabled") == 0) {
            enabled_ok = parameter.kind == DARTPLANT_DART_PARAMETER_NAMED &&
                         parameter.is_required &&
                         parameter.type.kind == DARTPLANT_DART_TYPE_INTERFACE &&
                         parameter.type.nullability == DARTPLANT_DART_NULLABILITY_NON_NULLABLE &&
                         parameter.type.type_class_id == expected_bool_cid;
        } else if (std::strcmp(parameter.name, "count") == 0) {
            count_ok = parameter.kind == DARTPLANT_DART_PARAMETER_NAMED && !parameter.is_required &&
                       parameter.type.kind == DARTPLANT_DART_TYPE_INTERFACE &&
                       parameter.type.nullability == DARTPLANT_DART_NULLABILITY_NON_NULLABLE;
        }
    }
    const bool generic_signature_ok =
        generic_signature_status == DARTPLANT_OK && generic_parameter_status == DARTPLANT_OK &&
        generic_signature.parameter_count == 3 && generic_signature.implicit_parameter_count == 0 &&
        generic_signature.fixed_parameter_count == 1 &&
        generic_signature.optional_parameter_count == 2 &&
        generic_signature.type_parameter_count == 1 &&
        generic_signature.parent_type_argument_count == 0 &&
        generic_signature.has_named_optional_parameters &&
        generic_value.kind == DARTPLANT_DART_PARAMETER_REQUIRED_POSITIONAL &&
        generic_value.is_required && type_parameter_matches && enabled_ok && count_ok;
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "FunctionType named semantic probe signature_status=%d parameter_status=%d params=%u fixed=%u optional=%u type_params=%u names=%s/%s required=%u/%u passed=%u",
        generic_signature_status, generic_parameter_status, generic_signature.parameter_count,
        generic_signature.fixed_parameter_count, generic_signature.optional_parameter_count,
        generic_signature.type_parameter_count, generic_parameters[1].name,
        generic_parameters[2].name, static_cast<unsigned>(generic_parameters[1].is_required),
        static_cast<unsigned>(generic_parameters[2].is_required),
        static_cast<unsigned>(generic_signature_ok));
    __android_log_print(ANDROID_LOG_INFO, kTag, "DartPlant FunctionType named semantic probe: %u",
                        static_cast<unsigned>(generic_signature_ok));
    if (!generic_signature_ok) {
        LogFailure("generic/named FunctionType semantic parser");
        g_cold_bootstrap_status.store(generic_signature_status != DARTPLANT_OK
                                          ? generic_signature_status
                                          : DARTPLANT_PROFILE_MISMATCH,
                                      std::memory_order_release);
        return;
    }

    DartPlantRuntimeProfile bool_profile{};
    dartplant_runtime_profile_init_arm64_aot(&bool_profile);
    bool_profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT |
                         DARTPLANT_PROFILE_TAGGED_GP_RESULT;
    // This milestone proves result semantics only. Argument locations remain
    // unavailable until typed Function/ABI metadata is implemented.
    bool_profile.argument_count = 0;
    bool_profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};
    const DartPlantStatus bool_status =
        InstallMethodHook(g_negate_bool, bool_profile, OnBoolLeave, &g_negate_bool_hook, nullptr,
                          DARTPLANT_HOOK_ALLOW_SHARED_CODE);
    if (bool_status != DARTPLANT_OK) {
        LogFailure("bool semantic callback installation");
        g_cold_bootstrap_status.store(bool_status, std::memory_order_release);
        return;
    }

    g_runtime_live_vm_ready.store(true, std::memory_order_release);

    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "live-vm hook ready method=%s/%s/%s entry=0x%llx function=0x%llx code=0x%llx aliases=%u known_aliases=%u shared=%u explicit_opt_in=1 fail_closed=1 second_listener=1",
        g_instrumented_add->record.library_uri.c_str(),
        g_instrumented_add->record.class_name.c_str(),
        g_instrumented_add->record.function_name.c_str(),
        static_cast<unsigned long long>(dartplant_method_runtime_address(g_instrumented_add)),
        static_cast<unsigned long long>(g_instrumented_add->function->function_object),
        static_cast<unsigned long long>(g_instrumented_add->function->code_object),
        g_instrumented_add->function->code_target->AliasCount(),
        g_instrumented_add->function->code_target->KnownAliasCount(),
        static_cast<unsigned>(g_instrumented_add->function->code_target->IsShared()));
    g_cold_bootstrap_status.store(DARTPLANT_OK, std::memory_order_release);
}

uint64_t ActivateMultiOwnerForRegisters(uint32_t label, uint64_t null_value, uint64_t thr,
                                        uint64_t pp, uint64_t heap_bits, bool refresh_modules,
                                        bool require_deferred) {
    if (g_runtime == nullptr || label == 0 || label >= g_multi_owner_observations.size()) return 0;

    const DartPlantStatus refresh_status =
        refresh_modules ? dartplant_runtime_refresh_modules(g_runtime) : DARTPLANT_OK;
    if (refresh_status != DARTPLANT_OK) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "multi-owner module refresh failed label=%u status=%d error=%s", label,
                            refresh_status, dartplant_last_error());
        return 0;
    }

    DartPlantLiveVmArm64Registers registers{};
    registers.struct_size = sizeof(registers);
    registers.thr = thr;
    registers.pp = pp;
    registers.heap_bits = heap_bits;
    registers.null_value = null_value;
    DartPlantLiveVmBootstrapInfo bootstrap{};
    bootstrap.struct_size = sizeof(bootstrap);
    const DartPlantFlutterVmAdapterOptions adapter_options = {
        .struct_size = sizeof(DartPlantFlutterVmAdapterOptions),
        .api_version = DARTPLANT_FLUTTER_VM_ADAPTER_API_VERSION,
        .api_dl_data = g_api_dl_data,
        .thread = thr,
        .isolate_generation = label,
        .snapshot_hash = g_snapshot_info.snapshot_hash,
        .snapshot_features = g_snapshot_info.snapshot_features,
    };
    DartPlantFlutterVmAdapter* owner_adapter = nullptr;
    const DartPlantStatus adapter_status =
        dartplant_flutter_vm_adapter_create(&adapter_options, &owner_adapter);
    const DartPlantStatus bootstrap_status =
        adapter_status == DARTPLANT_OK
            ? dartplant_runtime_bootstrap_live_vm_from_arm64_registers_with_adapter(
                  g_runtime, &registers, dartplant_flutter_vm_adapter_get(owner_adapter),
                  &bootstrap)
            : adapter_status;
    const DartPlantStatus adapter_destroy_status =
        dartplant_flutter_vm_adapter_destroy(owner_adapter);
    if (bootstrap_status != DARTPLANT_OK) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "multi-owner bootstrap failed label=%u create=%d bootstrap=%d "
                            "destroy=%d error=%s",
                            label, adapter_status, bootstrap_status, adapter_destroy_status,
                            dartplant_last_error());
        return 0;
    }
    if (adapter_destroy_status != DARTPLANT_OK) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "multi-owner adapter destroy failed label=%u status=%d error=%s", label,
                            adapter_destroy_status, dartplant_last_error());
        return 0;
    }

    MultiOwnerObservation observation{};
    {
        std::lock_guard runtime_lock(g_runtime->mutex);
        const auto& group = dartplant::RuntimeIsolateGroup(g_runtime);
        observation.isolate_group = group.isolate_group_identity;
        observation.engine_epoch = dartplant::RuntimeEngine(g_runtime).incarnation_epoch;
        observation.group_epoch = group.incarnation_epoch;
        observation.generation =
            group.generation == nullptr ? 0 : group.generation->load(std::memory_order_acquire);
        observation.image_count = static_cast<uint32_t>(group.image_set.size());
    }

    DartPlantMethod* proof_method = nullptr;
    const bool proof_found = FindLiveTopLevelMethod("instrumentedAdd", &proof_method);
    const bool proof_owner_ok =
        proof_found && proof_method != nullptr && proof_method->function != nullptr &&
        proof_method->function->owner.isolate_group_incarnation_epoch == observation.group_epoch;
    bool stale_handle_ok = true;
    if (label == 2 && proof_method != nullptr) {
        std::lock_guard lock(g_multi_owner_mutex);
        if (g_multi_owner_retained_b_method == nullptr) {
            // Hold one real B-generation Function handle through engine
            // destruction/recreation. B2 must never make this owner receipt
            // current again, even if the VM allocator reuses the same native
            // IsolateGroup address.
            g_multi_owner_retained_b_method = proof_method;
            proof_method = nullptr;
        } else {
            stale_handle_ok =
                dartplant::IsCurrentRuntimeMethod(g_runtime, g_multi_owner_retained_b_method);
        }
    } else if (label == 3) {
        std::lock_guard lock(g_multi_owner_mutex);
        stale_handle_ok =
            g_multi_owner_retained_b_method != nullptr &&
            !dartplant::IsCurrentRuntimeMethod(g_runtime, g_multi_owner_retained_b_method);
    }
    if (label >= 4 && proof_method != nullptr) {
        std::lock_guard lock(g_multi_owner_mutex);
        if (g_multi_group_methods[label] == nullptr) {
            g_multi_group_methods[label] = proof_method;
            proof_method = nullptr;
        }
    }
    if (proof_method != nullptr) dartplant_release_method(proof_method);

    bool deferred_ok = !require_deferred;
    if (require_deferred) {
        const DartPlantMethodQuery deferred_query = {
            .struct_size = sizeof(DartPlantMethodQuery),
            .library_uri = "package:dartplant_fixture/deferred_probe.dart",
            .class_name = "Global",
            .function_name = "deferredAdd",
            .signature = "",
            .entry_kind = DARTPLANT_ENTRY_DEFAULT,
        };
        DartPlantMethod* deferred_method = nullptr;
        const DartPlantStatus deferred_status =
            dartplant_runtime_find_method(g_runtime, &deferred_query, &deferred_method);
        deferred_ok = deferred_status == DARTPLANT_OK && deferred_method != nullptr &&
                      deferred_method->function != nullptr &&
                      deferred_method->function->owner.isolate_group_incarnation_epoch ==
                          observation.group_epoch;
        if (deferred_method != nullptr) dartplant_release_method(deferred_method);
    }

    MultiOwnerObservation previous{};
    {
        std::lock_guard lock(g_multi_owner_mutex);
        previous = g_multi_owner_observations[label];
        g_multi_owner_observations[label] = observation;
    }
    const bool stable_reactivation =
        previous.group_epoch == 0 || (previous.group_epoch == observation.group_epoch &&
                                      previous.isolate_group == observation.isolate_group &&
                                      previous.generation == observation.generation);
    const bool passed = observation.isolate_group != 0 && observation.group_epoch != 0 &&
                        observation.generation != 0 && proof_owner_ok && deferred_ok &&
                        stable_reactivation && stale_handle_ok;
    __android_log_print(
        passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "DARTPLANT_CI {\"event\":\"multi_owner_activate\",\"state\":\"%s\","
        "\"label\":%u,\"group\":\"0x%llx\",\"epoch\":%llu,"
        "\"generation\":%llu,\"images\":%u,\"proof_owner\":%u,"
        "\"deferred\":%u,\"stable_reactivation\":%u,\"stale_handle\":%u}",
        passed ? "pass" : "fail", label, static_cast<unsigned long long>(observation.isolate_group),
        static_cast<unsigned long long>(observation.group_epoch),
        static_cast<unsigned long long>(observation.generation), observation.image_count,
        static_cast<unsigned>(proof_owner_ok), static_cast<unsigned>(deferred_ok),
        static_cast<unsigned>(stable_reactivation), static_cast<unsigned>(stale_handle_ok));
    return passed ? observation.group_epoch : 0;
}

void ReleaseMultiOwnerListener() {
    if (g_multi_owner_listener == nullptr) return;
    (void) dartplant_remove_listener(g_multi_owner_listener);
    dartplant_release_listener(g_multi_owner_listener);
    g_multi_owner_listener = nullptr;
}

void ReleaseMultiOwnerExceptionListener() {
    if (g_multi_owner_exception_listener == nullptr) return;
    (void) dartplant_remove_listener(g_multi_owner_exception_listener);
    dartplant_release_listener(g_multi_owner_exception_listener);
    g_multi_owner_exception_listener = nullptr;
}

void ReleaseMultiOwnerExceptionHook() {
    ReleaseMultiOwnerExceptionListener();
    ReleaseHookBinding(&g_multi_owner_exception_hook);
    ReleaseMethodBinding(&g_multi_owner_exception_method);
}

struct LayoutProbeCounts {
    uint32_t enter = 0;
    uint32_t leave = 0;
};

void OnLayoutProbeEnter(DartPlantInvocation*, void* user_data) {
    ++static_cast<LayoutProbeCounts*>(user_data)->enter;
}

void OnLayoutProbeLeave(DartPlantInvocation*, void* user_data) {
    ++static_cast<LayoutProbeCounts*>(user_data)->leave;
}

}  // namespace

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_multi_owner_exception_prepare() {
    if (g_runtime == nullptr) return 0;
    ReleaseMultiOwnerExceptionHook();
    if (!FindLiveTopLevelMethod("verifiedAbiThrowingStack", &g_multi_owner_exception_method) ||
        g_multi_owner_exception_method == nullptr) {
        LogFailure("multi-owner exception physical lookup");
        return 0;
    }
    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    const DartPlantStatus status = InstallMethodHook(
        g_multi_owner_exception_method, profile, nullptr, &g_multi_owner_exception_hook,
        OnMultiOwnerExceptionPhysicalEnter, DARTPLANT_HOOK_ALLOW_SHARED_CODE);
    const bool installed = status == DARTPLANT_OK && g_multi_owner_exception_hook != nullptr &&
                           g_multi_owner_exception_hook->code_target != nullptr &&
                           g_multi_owner_exception_hook->code_target->payload != nullptr;
    __android_log_print(installed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
                        "DARTPLANT_CI {\"event\":\"multi_owner_exception_prepare\","
                        "\"state\":\"%s\",\"status\":%d}",
                        installed ? "pass" : "fail", status);
    if (!installed) ReleaseMultiOwnerExceptionHook();
    return installed ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_multi_owner_exception_install(uint32_t label) {
    if (g_runtime == nullptr || g_multi_owner_exception_hook == nullptr || label == 0 ||
        label >= g_multi_owner_observations.size()) {
        return 0;
    }
    ReleaseMultiOwnerExceptionListener();
    g_multi_owner_exception_label.store(label, std::memory_order_release);
    g_multi_owner_exception_enter.store(0, std::memory_order_relaxed);
    g_multi_owner_exception_leave.store(0, std::memory_order_relaxed);
    g_multi_owner_exception_unwind.store(0, std::memory_order_relaxed);
    g_multi_owner_exception_owner_ok.store(false, std::memory_order_release);
    g_multi_owner_exception_objects_ok.store(false, std::memory_order_release);
    g_multi_owner_exception_objects_available.store(false, std::memory_order_release);
    g_multi_owner_exception_phase_ok.store(false, std::memory_order_release);

    DartPlantMethod* method = nullptr;
    if (!FindLiveTopLevelMethod("verifiedAbiThrowingStack", &method) || method == nullptr ||
        method->function == nullptr || method->function->code_target == nullptr ||
        method->function->code_target->payload == nullptr) {
        if (method != nullptr) dartplant_release_method(method);
        return 0;
    }
    const bool distinct =
        method->function->code_target.get() != g_multi_owner_exception_hook->code_target.get() &&
        method->function->code_target->entry == g_multi_owner_exception_hook->code_target->entry &&
        method->function->code_target->payload.get() !=
            g_multi_owner_exception_hook->code_target->payload.get();
    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = DARTPLANT_HOOK_ALLOW_SHARED_CODE,
        .on_enter = OnMultiOwnerExceptionEnter,
        .on_leave = OnMultiOwnerExceptionLeave,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    const DartPlantStatus status =
        distinct ? dartplant_runtime_add_listener(g_runtime, method, &options, 100,
                                                  &g_multi_owner_exception_listener)
                 : DARTPLANT_RUNTIME_NOT_READY;
    dartplant_release_method(method);
    const bool installed = status == DARTPLANT_OK && g_multi_owner_exception_listener != nullptr &&
                           g_multi_owner_exception_listener->record != nullptr;
    if (installed) {
        g_multi_owner_exception_listener->record->on_exception.store(OnMultiOwnerExceptionUnwind,
                                                                     std::memory_order_release);
    } else {
        ReleaseMultiOwnerExceptionListener();
    }
    __android_log_print(installed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
                        "DARTPLANT_CI {\"event\":\"multi_owner_exception_install\","
                        "\"state\":\"%s\",\"label\":%u,\"status\":%d,\"distinct\":%u}",
                        installed ? "pass" : "fail", label, status,
                        static_cast<unsigned>(distinct));
    return installed ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_multi_owner_exception_probe(uint32_t label) {
    const uint64_t enter = g_multi_owner_exception_enter.load(std::memory_order_relaxed);
    const uint64_t leave = g_multi_owner_exception_leave.load(std::memory_order_relaxed);
    const uint64_t unwind = g_multi_owner_exception_unwind.load(std::memory_order_relaxed);
    const bool owner = g_multi_owner_exception_owner_ok.load(std::memory_order_acquire);
    const bool objects = g_multi_owner_exception_objects_ok.load(std::memory_order_acquire);
    const bool objects_available =
        g_multi_owner_exception_objects_available.load(std::memory_order_acquire);
    const bool phase = g_multi_owner_exception_phase_ok.load(std::memory_order_acquire);
    const bool listener_idle =
        g_multi_owner_exception_listener != nullptr &&
        g_multi_owner_exception_listener->record != nullptr &&
        g_multi_owner_exception_listener->record->in_flight.load(std::memory_order_acquire) == 0;
    const bool hook_idle =
        g_multi_owner_exception_hook != nullptr && g_multi_owner_exception_hook->in_flight == 0;
    const bool passed = g_multi_owner_exception_label.load(std::memory_order_acquire) == label &&
                        enter == 1 && leave == 0 && unwind == 1 && owner && phase && objects &&
                        listener_idle && hook_idle;
    __android_log_print(passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
                        "DARTPLANT_CI {\"event\":\"multi_owner_exception_unwind\","
                        "\"state\":\"%s\",\"label\":%u,\"enter\":%llu,\"leave\":%llu,"
                        "\"exception\":%llu,\"owner\":%u,\"phase\":%u,\"object_contract\":%u,"
                        "\"object_api_available\":%u,"
                        "\"listener_idle\":%u,\"hook_idle\":%u}",
                        passed ? "pass" : "fail", label, static_cast<unsigned long long>(enter),
                        static_cast<unsigned long long>(leave),
                        static_cast<unsigned long long>(unwind), static_cast<unsigned>(owner),
                        static_cast<unsigned>(phase), static_cast<unsigned>(objects),
                        static_cast<unsigned>(objects_available),
                        static_cast<unsigned>(listener_idle), static_cast<unsigned>(hook_idle));
    ReleaseMultiOwnerExceptionListener();
    return passed ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) void
dartplant_fixture_multi_owner_exception_cleanup() {
    ReleaseMultiOwnerExceptionHook();
}

// Construct a deliberately corrupted *copy* of the live stable directory for
// the actual loaded deferred RuntimeImage. The production VM/index state and
// the heap are untouched. The incremental builder must reject this before
// trying to observe moving Function objects.
extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_changed_slotless_reject_probe() {
    if (g_runtime == nullptr) return 0;
    dartplant::SnapshotIndex base;
    DartPlantLiveVmFunctionIndexInfo base_info{};
    dartplant::RuntimeImage deferred{};
    bool real_image = false;
    bool stable = false;
    const dartplant::RuntimeProfileRecord* vm_profile = nullptr;
    {
        std::lock_guard lock(g_runtime->mutex);
        const auto& group = dartplant::RuntimeIsolateGroup(g_runtime);
        const auto* image = group.image_set.FindByLoadingUnitId(2);
        if (image != nullptr && group.live_snapshot_index.has_value()) {
            deferred = *image;
            base = *group.live_snapshot_index;
            base_info = group.live_function_index_info;
            vm_profile = dartplant::FindRuntimeProfileByVersion(base.vm_profile_version);
            real_image =
                image->IsActive() &&
                image->deferred_load_state == dartplant::RuntimeDeferredLoadState::kLoaded &&
                image->live_entry_count != 0;
            stable = base.stable_live_directory && base_info.struct_size >= sizeof(base_info) &&
                     base_info.function_count == base.live_function_infos.size() &&
                     !base.live_function_infos.empty();
        }
    }
    bool rejected = false;
    bool unchanged = false;
    std::string rejection;
    if (real_image && stable && vm_profile != nullptr) {
        auto bad_base = base;
        auto record = base.live_function_infos.front();
        record.runtime_image_id = deferred.id;
        record.runtime_image_incarnation_epoch = deferred.incarnation_epoch;
        record.engine_incarnation_epoch = deferred.engine_incarnation_epoch;
        record.isolate_group_incarnation_epoch = deferred.isolate_group_incarnation_epoch;
        record.runtime_generation = deferred.runtime_generation;
        record.loading_unit_id = deferred.loading_unit_id;
        record.owner_class_id = 0;
        record.owner_function_index = UINT32_MAX;
        bad_base.live_function_infos.push_back(record);
        auto corrupt_info = base_info;
        corrupt_info.function_count = static_cast<uint32_t>(bad_base.live_function_infos.size());
        DartPlantLiveVmFunctionIndexInfo out_info{};
        out_info.struct_size = sizeof(out_info);
        DartPlantLiveVmContext context{};
        context.struct_size = sizeof(context);
        const std::array<uint64_t, 1> changed = {deferred.id};
        const auto result = dartplant::BuildDeferredLiveSnapshotIndexIncrement(
            bad_base, context, {}, changed, *vm_profile, *vm_profile, *vm_profile, nullptr, nullptr,
            corrupt_info, &out_info, &rejection,
            base.exception_metadata_abi_key.empty() ? nullptr : vm_profile);
        rejected =
            !result.has_value() &&
            rejection == "changed deferred image contains a slotless stable-directory record";
        // No partial directory publication or output from the rejected
        // incremental attempt, including on the original live owner.
        unchanged = base.stable_live_directory &&
                    base.live_function_infos.size() + 1 == bad_base.live_function_infos.size() &&
                    out_info.function_count == 0;
        {
            std::lock_guard lock(g_runtime->mutex);
            const auto& current = dartplant::RuntimeIsolateGroup(g_runtime);
            const auto* live = current.image_set.FindById(deferred.id);
            unchanged = unchanged && current.live_snapshot_index.has_value() &&
                        current.live_snapshot_index->stable_live_directory &&
                        current.live_snapshot_index->live_function_infos.size() ==
                            base.live_function_infos.size() &&
                        live != nullptr && live->incarnation_epoch == deferred.incarnation_epoch &&
                        live->live_entry_count == deferred.live_entry_count;
        }
    }
    const bool passed = real_image && stable && vm_profile != nullptr && rejected && unchanged;
    __android_log_print(passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
                        "DARTPLANT_CI {\"event\":\"changed_slotless_reject\","
                        "\"state\":\"%s\",\"loaded_image\":%u,\"stable_base\":%u,"
                        "\"rejected\":%u,\"unchanged\":%u,\"loading_unit\":%u,"
                        "\"error\":\"%s\"}",
                        passed ? "pass" : "fail", static_cast<unsigned>(real_image),
                        static_cast<unsigned>(stable), static_cast<unsigned>(rejected),
                        static_cast<unsigned>(unchanged), deferred.loading_unit_id,
                        rejection.c_str());
    return passed ? 1 : 0;
}

// Exercise the production ARM64 dispatcher from inside a release Flutter
// process, without forging a real Dart Function's compiler-proven ABI. Real
// AOT calls keep their own exact call layout; only these synthetic listeners
// deliberately supply incompatible layouts to test fail-closed admission.
extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_call_layout_binding_probe() {
    using Layout = dartplant::abi::DartCallLayout;
    using Kind = dartplant::abi::DartAbiLocationKind;
    using Representation = dartplant::abi::DartAbiRepresentation;
    Layout base{};
    base.vm_artifact_generation = 7;
    base.vm_isolate_generation = 11;
    base.vm_semantic_observation_receipt = true;
    base.dart_sp_register = 15;
    base.parameters.resize(1);
    base.parameters[0].representation = Representation::kTagged;
    base.parameters[0].location.count = 1;
    base.parameters[0].location.locations[0] = {.kind = Kind::kGpRegister, .register_index = 1};
    base.result.representation = Representation::kTagged;
    base.result.location.count = 1;
    base.result.location.locations[0] = {.kind = Kind::kGpRegister, .register_index = 0};
    base.has_closure_receiver = true;
    base.closure_receiver_location = {.kind = Kind::kGpRegister, .register_index = 0};
    base.has_arguments_descriptor = true;
    base.arguments_descriptor_location = {.kind = Kind::kGpRegister, .register_index = 4};
    base.closure_signature = dartplant::abi::DartClosureSignatureLayout{};
    base.closure_signature->fixed_parameter_count = 1;
    base.closure_signature->formals.push_back(
        {.signature_index = 0,
         .kind = dartplant::abi::DartClosureFormalKind::kNamed,
         .is_required = true,
         .name = "value"});

    const auto run_case = [&](const Layout& second_layout, bool equivalent) {
        auto generation = std::make_shared<std::atomic_uint64_t>(11);
        auto target = std::make_shared<dartplant::DartEntryTarget>();
        target->entry = 0x1234;
        DartPlantMethod method{};
        method.runtime_generation = generation;
        method.expected_runtime_generation = 11;
        method.function = std::make_shared<dartplant::DartFunctionHandle>();
        method.function->source = dartplant::DartFunctionSource::kSynthetic;
        method.function->code_target = target;

        DartPlantHook hook{};
        hook.active = true;
        hook.has_method = true;
        hook.state = dartplant::HookRecordState::kInstalled;
        hook.code_target = target;
        hook.method_storage = std::make_unique<DartPlantMethod>(method);
        dartplant_runtime_profile_init_arm64_aot(&hook.profile);
        hook.backup = reinterpret_cast<void*>(static_cast<uintptr_t>(0x1234));

        LayoutProbeCounts first_counts{};
        LayoutProbeCounts second_counts{};
        DartPlantHookOptions options = {
            .struct_size = sizeof(DartPlantHookOptions),
            .flags = 0,
            .on_enter = OnLayoutProbeEnter,
            .on_leave = OnLayoutProbeLeave,
            .user_data = &first_counts,
            .vm_adapter = nullptr,
        };
        DartPlantListener* first = nullptr;
        DartPlantListener* second = nullptr;
        const bool first_ok =
            dartplant::AddCallbackListener(&hook, &method, options, 0, &first, generation, 11, 0, 0,
                                           0, std::make_shared<const Layout>(base)) == DARTPLANT_OK;
        options.user_data = &second_counts;
        const bool second_ok =
            first_ok && dartplant::AddCallbackListener(
                            &hook, &method, options, 0, &second, generation, 11, 0, 0, 0,
                            std::make_shared<const Layout>(second_layout)) == DARTPLANT_OK;
        bool passed = false;
        if (second_ok) {
            DartPlantArm64Context context{};
            const auto enter = dartplant_arm64_dispatch_enter(&context, &hook);
            const bool admitted =
                enter.original != nullptr && first_counts.enter == 1 &&
                second_counts.enter == (equivalent ? 1U : 0U) &&
                second->record->in_flight.load(std::memory_order_acquire) == (equivalent ? 1U : 0U);
            (void) dartplant_arm64_dispatch_leave_from_tls(5, 0, 0);
            passed = admitted && first_counts.leave == 1 &&
                     second_counts.leave == (equivalent ? 1U : 0U) &&
                     first->record->in_flight.load(std::memory_order_acquire) == 0 &&
                     second->record->in_flight.load(std::memory_order_acquire) == 0 &&
                     hook.in_flight == 0;
        }
        if (first != nullptr) {
            (void) dartplant_remove_listener(first);
            dartplant_release_listener(first);
        }
        if (second != nullptr) {
            (void) dartplant_remove_listener(second);
            dartplant_release_listener(second);
        }
        return passed;
    };

    bool passed = run_case(base, true);
    uint32_t rejected = 0;
    for (uint32_t index = 0; index < 8; ++index) {
        Layout mismatched = base;
        switch (index) {
        case 0:
            mismatched.parameters[0].location.locations[0].register_index = 2;
            break;
        case 1:
            mismatched.result.location.locations[0].register_index = 1;
            break;
        case 2:
            mismatched.stack_words = 1;
            break;
        case 3:
            mismatched.dart_sp_register = 14;
            break;
        case 4:
            mismatched.closure_receiver_location.register_index = 1;
            break;
        case 5:
            mismatched.arguments_descriptor_location.register_index = 5;
            break;
        case 6:
            mismatched.closure_signature->formals[0].name = "other";
            break;
        case 7:
            mismatched.vm_semantic_observation_receipt = false;
            break;
        }
        if (run_case(mismatched, false)) {
            ++rejected;
        } else {
            passed = false;
        }
    }
    __android_log_print(passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
                        "DARTPLANT_CI {\"event\":\"call_layout_binding\",\"state\":\"%s\","
                        "\"mode\":\"native_dispatch_in_flutter_process\",\"positive\":%u,"
                        "\"rejected\":%u}",
                        passed ? "pass" : "fail", 1U, rejected);
    return passed ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) void dartplant_fixture_begin_object_probe() {
    __android_log_print(ANDROID_LOG_WARN, kTag,
                        "Object probe unavailable: no engine-owned VM object shim");
}

extern "C" __attribute__((visibility("default"))) void dartplant_fixture_release_object_root() {
    if (g_replacement_object_handle == nullptr) return;
    const DartPlantStatus status = dartplant_object_release(g_replacement_object_handle);
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "Dart consumed object result; strong root released status=%d", status);
    g_replacement_object_handle = nullptr;
}

extern "C" __attribute__((visibility("default"))) void
dartplant_fixture_reset_instrumented_add_probe() {
    const DartPlantStatus rebind_status = EnsureInstrumentedAddBindingsCurrent();
    if (rebind_status != DARTPLANT_OK) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "instrumentedAdd interactive rebind failed status=%d error=%s",
                            rebind_status, dartplant_last_error());
    }
    g_instrumented_add_enter.store(0, std::memory_order_relaxed);
    g_instrumented_add_leave.store(0, std::memory_order_relaxed);
    g_instrumented_add_last_result.store(0, std::memory_order_relaxed);
    g_live_vm_probe_ok.store(0, std::memory_order_relaxed);
    g_live_vm_probe_failed.store(0, std::memory_order_relaxed);
    g_shared_identity_ambiguous_seen.store(false, std::memory_order_release);
    g_add_int_listener_enter.store(0, std::memory_order_relaxed);
    g_add_int_listener_identity_ok.store(false, std::memory_order_release);
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_multi_owner_install_listener(uint32_t label) {
    if (g_runtime == nullptr || g_instrumented_add_hook == nullptr || label == 0 ||
        label >= g_multi_owner_observations.size()) {
        return 0;
    }
    ReleaseMultiOwnerListener();
    g_multi_owner_listener_label.store(label, std::memory_order_release);
    g_multi_owner_listener_enter.store(0, std::memory_order_relaxed);
    g_multi_owner_listener_leave.store(0, std::memory_order_relaxed);
    g_multi_owner_listener_logical_target_ok.store(false, std::memory_order_release);

    DartPlantMethod* method = nullptr;
    if (!FindLiveTopLevelMethod("instrumentedAdd", &method) || method == nullptr ||
        method->function == nullptr || method->function->code_target == nullptr ||
        method->function->code_target->payload == nullptr ||
        g_instrumented_add_hook->code_target == nullptr ||
        g_instrumented_add_hook->code_target->payload == nullptr) {
        if (method != nullptr) dartplant_release_method(method);
        return 0;
    }
    const bool distinct_logical_target =
        method->function->code_target.get() != g_instrumented_add_hook->code_target.get() &&
        method->function->code_target->entry == g_instrumented_add_hook->code_target->entry &&
        method->function->code_target->payload.get() !=
            g_instrumented_add_hook->code_target->payload.get();
    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = DARTPLANT_HOOK_ALLOW_SHARED_CODE,
        .on_enter = OnMultiOwnerListenerEnter,
        .on_leave = OnMultiOwnerListenerLeave,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    const DartPlantStatus status =
        distinct_logical_target ? dartplant_runtime_add_listener(g_runtime, method, &options, 100,
                                                                 &g_multi_owner_listener)
                                : DARTPLANT_RUNTIME_NOT_READY;
    const uint64_t group_epoch = method->function->owner.isolate_group_incarnation_epoch;
    dartplant_release_method(method);
    const bool installed = status == DARTPLANT_OK && g_multi_owner_listener != nullptr;
    if (!installed) ReleaseMultiOwnerListener();
    __android_log_print(installed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
                        "DARTPLANT_CI {\"event\":\"multi_owner_listener_install\",\"state\":\"%s\","
                        "\"label\":%u,\"status\":%d,\"group_epoch\":%llu,\"distinct_target\":%u}",
                        installed ? "pass" : "fail", label, status,
                        static_cast<unsigned long long>(group_epoch),
                        static_cast<unsigned>(distinct_logical_target));
    return installed ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_multi_owner_listener_probe(uint32_t label) {
    const uint64_t enter = g_multi_owner_listener_enter.load(std::memory_order_relaxed);
    const uint64_t leave = g_multi_owner_listener_leave.load(std::memory_order_relaxed);
    const bool target_ok = g_multi_owner_listener_logical_target_ok.load(std::memory_order_acquire);
    const bool label_ok = g_multi_owner_listener_label.load(std::memory_order_acquire) == label;
    const bool listener_idle =
        g_multi_owner_listener != nullptr && g_multi_owner_listener->record != nullptr &&
        g_multi_owner_listener->record->in_flight.load(std::memory_order_acquire) == 0;
    bool hook_idle = false;
    if (g_instrumented_add_hook != nullptr) {
        std::lock_guard lock(g_instrumented_add_hook->mutex);
        hook_idle = g_instrumented_add_hook->in_flight == 0;
    }
    const bool passed =
        label_ok && enter == 1 && leave == 1 && target_ok && listener_idle && hook_idle;
    __android_log_print(passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
                        "DARTPLANT_CI {\"event\":\"multi_owner_listener_return\",\"state\":\"%s\","
                        "\"label\":%u,\"enter\":%llu,\"leave\":%llu,\"distinct_target\":%u,"
                        "\"listener_idle\":%u,\"hook_idle\":%u}",
                        passed ? "pass" : "fail", label, static_cast<unsigned long long>(enter),
                        static_cast<unsigned long long>(leave), static_cast<unsigned>(target_ok),
                        static_cast<unsigned>(listener_idle), static_cast<unsigned>(hook_idle));
    ReleaseMultiOwnerListener();
    return passed ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_multi_owner_retire_race_start(uint32_t label) {
    if (g_multi_owner_retire_worker.joinable() || g_multi_owner_listener == nullptr ||
        g_multi_owner_listener->record == nullptr || g_instrumented_add_hook == nullptr ||
        g_multi_owner_listener_label.load(std::memory_order_acquire) != label) {
        return 0;
    }
    const auto record = g_multi_owner_listener->record;
    const auto generation = record->runtime_generation;
    const bool distinct_owner =
        generation != nullptr && generation != g_instrumented_add_hook->runtime_generation;
    if (!distinct_owner) return 0;
    g_multi_owner_retire_enabled.store(true, std::memory_order_release);
    g_multi_owner_retire_entered.store(false, std::memory_order_release);
    g_multi_owner_retire_finished.store(false, std::memory_order_release);
    g_multi_owner_retire_overlap_ok.store(false, std::memory_order_release);
    g_multi_owner_retire_owner_ok.store(false, std::memory_order_release);
    g_multi_owner_retire_timeout.store(false, std::memory_order_release);
    g_multi_owner_retire_status.store(0, std::memory_order_release);
    g_multi_owner_retire_worker = std::thread([record, generation] {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!g_multi_owner_retire_entered.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::yield();
        }
        if (g_multi_owner_retire_entered.load(std::memory_order_acquire)) {
            // Same production owner-unload path as runtime owner retirement.
            // The physical hook and A listener must remain installed while
            // this B invocation is still in flight.
            dartplant::RetireRuntimeHooks(generation);
            bool survived = false;
            {
                std::lock_guard lock(g_instrumented_add_hook->mutex);
                survived =
                    g_instrumented_add_hook->active.load(std::memory_order_acquire) &&
                    g_instrumented_add_hook->state == dartplant::HookRecordState::kInstalled &&
                    !g_instrumented_add_hook->listeners.empty() &&
                    std::none_of(
                        g_instrumented_add_hook->listeners.begin(),
                        g_instrumented_add_hook->listeners.end(),
                        [&](const auto& listener) { return listener.get() == record.get(); }) &&
                    g_instrumented_add_hook->in_flight != 0;
            }
            const bool retired = !record->active.load(std::memory_order_acquire) &&
                                 record->in_flight.load(std::memory_order_acquire) != 0;
            g_multi_owner_retire_owner_ok.store(survived && retired, std::memory_order_release);
            g_multi_owner_retire_status.store(survived && retired ? 1 : 0,
                                              std::memory_order_release);
        } else {
            g_multi_owner_retire_timeout.store(true, std::memory_order_release);
        }
        g_multi_owner_retire_finished.store(true, std::memory_order_release);
    });
    return 1;
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_multi_owner_retire_race_probe(uint32_t label) {
    if (g_multi_owner_retire_worker.joinable()) g_multi_owner_retire_worker.join();
    g_multi_owner_retire_enabled.store(false, std::memory_order_release);
    const auto record = g_multi_owner_listener == nullptr
                            ? std::shared_ptr<dartplant::DartPlantListenerRecord>{}
                            : g_multi_owner_listener->record;
    const uint64_t enter = g_multi_owner_listener_enter.load(std::memory_order_relaxed);
    const uint64_t leave = g_multi_owner_listener_leave.load(std::memory_order_relaxed);
    const bool listener_idle =
        record != nullptr && record->in_flight.load(std::memory_order_acquire) == 0;
    bool hook_idle = false;
    if (g_instrumented_add_hook != nullptr) {
        std::lock_guard lock(g_instrumented_add_hook->mutex);
        hook_idle = g_instrumented_add_hook->in_flight == 0;
    }
    const bool passed = g_multi_owner_listener_label.load(std::memory_order_acquire) == label &&
                        g_multi_owner_retire_overlap_ok.load(std::memory_order_acquire) &&
                        g_multi_owner_retire_owner_ok.load(std::memory_order_acquire) &&
                        !g_multi_owner_retire_timeout.load(std::memory_order_acquire) &&
                        g_multi_owner_retire_status.load(std::memory_order_acquire) == 1 &&
                        enter == 1 &&
                        // Pine-style pairing preserves the leave callback for
                        // listeners already admitted before concurrent removal.
                        // Retirement prevents *new* enters, not an in-flight leave.
                        leave == 1 && listener_idle && hook_idle;
    __android_log_print(
        passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "DARTPLANT_CI {\"event\":\"multi_owner_concurrent_retire\","
        "\"state\":\"%s\",\"label\":%u,\"enter\":%llu,\"leave\":%llu,"
        "\"overlap\":%u,\"owner_retired\":%u,\"timeout\":%u,"
        "\"listener_idle\":%u,\"hook_idle\":%u}",
        passed ? "pass" : "fail", label, static_cast<unsigned long long>(enter),
        static_cast<unsigned long long>(leave),
        static_cast<unsigned>(g_multi_owner_retire_overlap_ok.load(std::memory_order_acquire)),
        static_cast<unsigned>(g_multi_owner_retire_owner_ok.load(std::memory_order_acquire)),
        static_cast<unsigned>(g_multi_owner_retire_timeout.load(std::memory_order_acquire)),
        static_cast<unsigned>(listener_idle), static_cast<unsigned>(hook_idle));
    ReleaseMultiOwnerListener();
    return passed ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) void
dartplant_fixture_reset_null_semantic_probe() {
    g_null_passthrough_count.store(0, std::memory_order_relaxed);
    g_null_result_overrides.store(0, std::memory_order_relaxed);
    g_null_result_count.store(0, std::memory_order_relaxed);
    g_null_semantic_failures.store(0, std::memory_order_relaxed);
}

extern "C" __attribute__((visibility("default"))) uint64_t dartplant_fixture_null_semantic_probe() {
    const uint64_t passthrough = g_null_passthrough_count.load(std::memory_order_relaxed);
    const uint64_t result_overrides = g_null_result_overrides.load(std::memory_order_relaxed);
    const uint64_t null_results = g_null_result_count.load(std::memory_order_relaxed);
    const uint64_t failures = g_null_semantic_failures.load(std::memory_order_relaxed);
    const bool passed =
        passthrough == 1 && result_overrides == 1 && null_results == 2 && failures == 0;
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "null semantic probe passthrough=%llu result_overrides=%llu null_results=%llu failures=%llu passed=%u",
        static_cast<unsigned long long>(passthrough),
        static_cast<unsigned long long>(result_overrides),
        static_cast<unsigned long long>(null_results), static_cast<unsigned long long>(failures),
        static_cast<unsigned>(passed));
    return passed ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) void
dartplant_fixture_reset_bool_semantic_probe() {
    g_bool_true_results.store(0, std::memory_order_relaxed);
    g_bool_false_results.store(0, std::memory_order_relaxed);
    g_bool_semantic_failures.store(0, std::memory_order_relaxed);
}

extern "C" __attribute__((visibility("default"))) uint64_t dartplant_fixture_bool_semantic_probe() {
    const uint64_t true_results = g_bool_true_results.load(std::memory_order_relaxed);
    const uint64_t false_results = g_bool_false_results.load(std::memory_order_relaxed);
    const uint64_t failures = g_bool_semantic_failures.load(std::memory_order_relaxed);
    const bool passed = true_results == 1 && false_results == 1 && failures == 0;
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "bool semantic probe true=%llu false=%llu failures=%llu passed=%u",
                        static_cast<unsigned long long>(true_results),
                        static_cast<unsigned long long>(false_results),
                        static_cast<unsigned long long>(failures), static_cast<unsigned>(passed));
    return passed ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) void
dartplant_fixture_reset_verified_abi_double_probe() {
    g_verified_abi_double_enter.store(0, std::memory_order_relaxed);
    g_verified_abi_double_leave.store(0, std::memory_order_relaxed);
    g_verified_abi_double_failures.store(0, std::memory_order_relaxed);
    g_verified_abi_double_observer_enter.store(0, std::memory_order_relaxed);
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_mark_verified_abi_double_shared() {
    if (g_runtime == nullptr || g_verified_abi_double == nullptr ||
        g_verified_abi_double->function == nullptr ||
        g_verified_abi_double->function->code_target == nullptr ||
        g_verified_abi_double_hook == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kTag, "late shared fixture marker unavailable");
        return 0;
    }

    // The observer is a second logical subscription to the same physical
    // entry target. Remove it independently before mutating alias identity; the
    // primary handle must remain active and keep owning the physical hook.
    if (g_verified_abi_double_observer_hook == nullptr ||
        g_verified_abi_double_observer_enter.load(std::memory_order_relaxed) != 1 ||
        dartplant_unhook_handle(g_verified_abi_double_observer_hook) != DARTPLANT_OK ||
        dartplant_hook_handle_is_idle(g_verified_abi_double_observer_hook) == 0) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "logical HookHandle observer removal failed error=%s",
                            dartplant_last_error());
        return 0;
    }
    dartplant_release_hook_handle(g_verified_abi_double_observer_hook);
    g_verified_abi_double_observer_hook = nullptr;
    if (dartplant_hook_handle_is_active(g_verified_abi_double_hook) == 0) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "primary logical HookHandle was removed with observer");
        return 0;
    }

    const dartplant::DartMethodIdentity late_alias = {
        .library_uri = "package:dartplant_fixture/main.dart",
        .class_name = "Global",
        .function_name = "verifiedAbiDoubleLateAlias",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    g_verified_abi_double->function->code_target->AddAlias(late_alias);

    DartPlantMethodAbiInfo abi_info{};
    abi_info.struct_size = sizeof(abi_info);
    const DartPlantStatus info_status =
        dartplant_runtime_get_method_abi_info(g_runtime, g_verified_abi_double, &abi_info);
    DartPlantHookCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    const bool passed =
        g_verified_abi_double->function->code_target->IsShared() &&
        dartplant_hook_handle_get_coverage(g_verified_abi_double_hook, &receipt) == DARTPLANT_OK &&
        receipt.entries[DARTPLANT_ENTRY_DEFAULT] == DARTPLANT_COVERAGE_AMBIGUOUS &&
        receipt.installed_entry_mask == 0 && !receipt.requested_coverage_complete &&
        info_status == DARTPLANT_OK && abi_info.state == DARTPLANT_METHOD_ABI_UNSUPPORTED &&
        abi_info.has_verified_call_layout == 0 &&
        dartplant_hook_handle_is_active(g_verified_abi_double_hook) != 0;
    __android_log_print(
        passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "DartPlant late shared transition: %u info_status=%d abi_state=%u verified_layout=%u aliases=%u opt_in=%u",
        static_cast<unsigned>(passed), info_status, static_cast<unsigned>(abi_info.state),
        static_cast<unsigned>(abi_info.has_verified_call_layout),
        g_verified_abi_double->function->code_target->AliasCount(), 0U);
    return passed ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_verified_abi_double_probe() {
    const uint64_t enter = g_verified_abi_double_enter.load(std::memory_order_relaxed);
    const uint64_t leave = g_verified_abi_double_leave.load(std::memory_order_relaxed);
    const uint64_t failures = g_verified_abi_double_failures.load(std::memory_order_relaxed);
    const uint64_t observer_enter =
        g_verified_abi_double_observer_enter.load(std::memory_order_relaxed);
    // The second call occurs after the fixture marks this physical target as
    // shared. The hook has no shared-code opt-in, so only the first invocation
    // is allowed to reach the typed callbacks.
    const bool passed = enter == 1 && leave == 1 && observer_enter == 1 && failures == 0;
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "verified ordinary AOT double probe enter=%llu leave=%llu observer=%llu failures=%llu passed=%u",
        static_cast<unsigned long long>(enter), static_cast<unsigned long long>(leave),
        static_cast<unsigned long long>(observer_enter), static_cast<unsigned long long>(failures),
        static_cast<unsigned>(passed));
    return passed ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_forced_stack_closure_probe() {
    const uint64_t enter = g_forced_stack_closure_enter.load(std::memory_order_relaxed);
    const uint64_t failures = g_forced_stack_closure_failures.load(std::memory_order_relaxed);
    const bool source_offline = g_forced_stack_closure != nullptr &&
                                g_forced_stack_closure->function != nullptr &&
                                g_forced_stack_closure->function->source ==
                                    dartplant::DartFunctionSource::kOfflineSnapshotIndex;
    const bool source_live =
        g_forced_stack_closure != nullptr && g_forced_stack_closure->function != nullptr &&
        g_forced_stack_closure->function->source == dartplant::DartFunctionSource::kLiveVm;
    const bool identity_ok = HasForcedStackClosureIdentityReceipt(g_forced_stack_closure);
    const bool receiver_x0 = g_forced_stack_closure != nullptr &&
                             g_forced_stack_closure->function != nullptr &&
                             g_forced_stack_closure->function->closure_call_entry_only;
    const bool active =
        g_forced_stack_closure_hook != nullptr && g_forced_stack_closure_hook->active;
    const bool passed = enter == 1 && failures == 0 && identity_ok && receiver_x0 && active;
    __android_log_print(
        passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "artifact closure receiver probe enter=%llu failures=%llu source_live=%u source_offline=%u identity_receipt=%u receiver_x0=%u active=%u passed=%u",
        static_cast<unsigned long long>(enter), static_cast<unsigned long long>(failures),
        static_cast<unsigned>(source_live), static_cast<unsigned>(source_offline),
        static_cast<unsigned>(identity_ok), static_cast<unsigned>(receiver_x0),
        static_cast<unsigned>(active), static_cast<unsigned>(passed));
    return passed ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_instrumented_add_probe() {
    const uint64_t enter = g_instrumented_add_enter.load(std::memory_order_relaxed);
    const uint64_t leave = g_instrumented_add_leave.load(std::memory_order_relaxed);
    const uint64_t result = g_instrumented_add_last_result.load(std::memory_order_relaxed) >> 1;
    const uint64_t live_ok = g_live_vm_probe_ok.load(std::memory_order_relaxed);
    const uint64_t live_failed = g_live_vm_probe_failed.load(std::memory_order_relaxed);
    const bool shared_policy_ok = g_shared_policy_ok.load(std::memory_order_acquire);
    const bool ambiguous_seen = g_shared_identity_ambiguous_seen.load(std::memory_order_acquire);
    const uint64_t add_int_listener_enter =
        g_add_int_listener_enter.load(std::memory_order_relaxed);
    const bool add_int_listener_identity_ok =
        g_add_int_listener_identity_ok.load(std::memory_order_acquire);

    DartPlantMethod* add_int = nullptr;
    const DartPlantMethodQuery add_int_query = {
        .struct_size = sizeof(DartPlantMethodQuery),
        .library_uri = "package:dartplant_fixture/main.dart",
        .class_name = "DartPlantFixture",
        .function_name = "addInt",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    const DartPlantStatus lookup_status =
        g_runtime_live_vm_ready.load(std::memory_order_acquire)
            ? dartplant_runtime_find_method(g_runtime, &add_int_query, &add_int)
            : DARTPLANT_RUNTIME_NOT_READY;
    const uintptr_t add_int_entry =
        add_int == nullptr ? 0 : dartplant_method_runtime_address(add_int);
    const bool lookup_ok = lookup_status == DARTPLANT_OK && add_int_entry != 0;
    const auto bootstrap_function =
        g_instrumented_add == nullptr ? nullptr : g_instrumented_add->function;
    const auto add_int_function = add_int == nullptr ? nullptr : add_int->function;
    const auto bootstrap_target =
        bootstrap_function == nullptr ? nullptr : bootstrap_function->code_target;
    const auto add_int_target =
        add_int_function == nullptr ? nullptr : add_int_function->code_target;
    const bool expect_dedup = g_expect_deduplicated_shared_code.load(std::memory_order_acquire);
    const bool common_model_ok =
        lookup_ok && bootstrap_function != nullptr && add_int_function != nullptr &&
        bootstrap_target != nullptr && add_int_target != nullptr &&
        bootstrap_function->function_object == 0 && add_int_function->function_object == 0 &&
        bootstrap_function->code_object == 0 && add_int_function->code_object == 0 &&
        !dartplant::SameLogicalFunctionIdentity(bootstrap_function->identity,
                                                add_int_function->identity) &&
        shared_policy_ok && g_instrumented_add_hook != nullptr &&
        g_instrumented_add_hook->code_target == bootstrap_target &&
        bootstrap_target->HookRecord() == g_instrumented_add_hook;
    const bool model_ok =
        common_model_ok &&
        (expect_dedup
             ? (bootstrap_target == add_int_target && bootstrap_target->IsShared() &&
                bootstrap_target->AliasCount() == 2 && bootstrap_target->KnownAliasCount() == 2 &&
                ambiguous_seen && add_int_listener_enter == enter && add_int_listener_identity_ok)
             : (bootstrap_target != add_int_target && !bootstrap_target->IsShared() &&
                !add_int_target->IsShared() && bootstrap_target->AliasCount() == 1 &&
                add_int_target->AliasCount() == 1 && bootstrap_target->KnownAliasCount() == 1 &&
                add_int_target->KnownAliasCount() == 1 && !ambiguous_seen &&
                add_int_listener_enter == 0 && !add_int_listener_identity_ok));
    if (lookup_ok) {
        __android_log_print(
            ANDROID_LOG_INFO, kTag,
            "runtime live-vm lookup addInt ok mode=%s entry=0x%llx model_ok=%u function=0x%llx bootstrap_function=0x%llx code=0x%llx bootstrap_code=0x%llx target=%p bootstrap_target=%p aliases=%u/%u known=%u/%u shared=%u/%u hook_target_same=%u",
            expect_dedup ? "dedup-shared" : "no-dedup-unique",
            static_cast<unsigned long long>(add_int_entry), static_cast<unsigned>(model_ok),
            static_cast<unsigned long long>(add_int_function->function_object),
            static_cast<unsigned long long>(bootstrap_function->function_object),
            static_cast<unsigned long long>(add_int_function->code_object),
            static_cast<unsigned long long>(bootstrap_function->code_object),
            static_cast<void*>(add_int_target.get()), static_cast<void*>(bootstrap_target.get()),
            add_int_target->AliasCount(), bootstrap_target->AliasCount(),
            add_int_target->KnownAliasCount(), bootstrap_target->KnownAliasCount(),
            static_cast<unsigned>(add_int_target->IsShared()),
            static_cast<unsigned>(bootstrap_target->IsShared()),
            static_cast<unsigned>(g_instrumented_add_hook != nullptr &&
                                  g_instrumented_add_hook->code_target == add_int_target &&
                                  add_int_target->HookRecord() == g_instrumented_add_hook));
    } else {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "runtime live-vm lookup addInt failed status=%d error=%s",
                            lookup_status, dartplant_last_error());
    }
    if (add_int != nullptr) dartplant_release_method(add_int);

    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "instrumentedAdd probe mode=%s enter=%llu leave=%llu second_listener_enter=%llu live_ok=%llu live_failed=%llu lookup_ok=%u model_ok=%u policy_ok=%u ambiguous_identity=%u second_listener_identity=%u result=%llu expected=115",
        expect_dedup ? "dedup-shared" : "no-dedup-unique", static_cast<unsigned long long>(enter),
        static_cast<unsigned long long>(leave),
        static_cast<unsigned long long>(add_int_listener_enter),
        static_cast<unsigned long long>(live_ok), static_cast<unsigned long long>(live_failed),
        static_cast<unsigned>(lookup_ok), static_cast<unsigned>(model_ok),
        static_cast<unsigned>(shared_policy_ok), static_cast<unsigned>(ambiguous_seen),
        static_cast<unsigned>(add_int_listener_identity_ok),
        static_cast<unsigned long long>(result));
    return enter != 0 && enter == leave && live_ok == enter && live_failed == 0 && lookup_ok &&
                   model_ok
               ? result
               : 0;
}

extern "C" __attribute__((visibility("default"))) int32_t
dartplant_fixture_cold_bootstrap_status() {
    return g_cold_bootstrap_status.load(std::memory_order_acquire);
}

extern "C" __attribute__((visibility("default"))) int32_t
dartplant_fixture_simple_facade_install() {
    return dartplant_simple_consumer_install();
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_simple_facade_stage1() {
    return dartplant_simple_consumer_stage1();
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_simple_facade_stage2() {
    return dartplant_simple_consumer_stage2();
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_hook_plan_probe(uint32_t operation, uint64_t expected, int64_t value) {
    return RunHookPlanProbe(g_runtime, operation, expected, value);
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_semantic_probe(uint32_t operation, uint32_t target) {
    return RunSemanticProbe(g_runtime, operation, target);
}

extern "C" __attribute__((visibility("default"))) int32_t
dartplant_fixture_enable_forced_stack_closure_hook() {
    const DartPlantStatus host_status = dartplant_fixture::InstallLocalGateHost();
    if (host_status != DARTPLANT_OK) return host_status;
    return InstallForcedStackClosureHook();
}

extern "C" __attribute__((visibility("default"))) int32_t
dartplant_fixture_type_arguments_proof_prepare_mode(Dart_Handle retained_closure,
                                                    Dart_Handle pressure_send_port,
                                                    uint8_t require_relocation) {
    ResetTypeArgumentsProofState();
    g_type_arguments_require_relocation.store(require_relocation != 0, std::memory_order_release);
    if (pressure_send_port == nullptr || Dart_SendPortGetId_DL == nullptr ||
        Dart_IsError_DL == nullptr) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    Dart_Port pressure_port = ILLEGAL_PORT;
    const Dart_Handle port_status = Dart_SendPortGetId_DL(pressure_send_port, &pressure_port);
    if (port_status == nullptr || Dart_IsError_DL(port_status) || pressure_port == ILLEGAL_PORT) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    g_type_arguments_pressure_port.store(pressure_port, std::memory_order_release);
    const DartPlantStatus host_status = dartplant_fixture::InstallLocalGateHost();
    if (host_status != DARTPLANT_OK) return host_status;
    return InstallTypeArgumentsProofHook(retained_closure);
}

extern "C" __attribute__((visibility("default"))) int32_t
dartplant_fixture_type_arguments_proof_prepare(Dart_Handle retained_closure,
                                               Dart_Handle pressure_send_port) {
    return dartplant_fixture_type_arguments_proof_prepare_mode(retained_closure, pressure_send_port,
                                                               1);
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_type_arguments_proof() {
    const uint64_t enter = g_type_arguments_enter.load(std::memory_order_relaxed);
    const uint64_t failures = g_type_arguments_failures.load(std::memory_order_relaxed);
    const uint64_t calls = g_type_arguments_gc_api_calls.load(std::memory_order_relaxed);
    const uint64_t vector_before = g_type_arguments_vector_before.load(std::memory_order_relaxed);
    const uint64_t vector_after = g_type_arguments_vector_after.load(std::memory_order_relaxed);
    const uint64_t element_before = g_type_arguments_element_before.load(std::memory_order_relaxed);
    const uint64_t element_after = g_type_arguments_element_after.load(std::memory_order_relaxed);
    const uint64_t parameter_before =
        g_type_arguments_parameter_before.load(std::memory_order_relaxed);
    const uint64_t parameter_after =
        g_type_arguments_parameter_after.load(std::memory_order_relaxed);
    const bool vector_relocated = g_type_arguments_vector_relocated.load(std::memory_order_acquire);
    const bool element_relocated =
        g_type_arguments_element_relocated.load(std::memory_order_acquire);
    const bool parameter_relocated =
        g_type_arguments_parameter_relocated.load(std::memory_order_acquire);
    const bool callback_passed = g_type_arguments_callback_passed.load(std::memory_order_acquire);
    const bool require_relocation =
        g_type_arguments_require_relocation.load(std::memory_order_acquire);
    const DartPlantFlutterVmProofState type_arguments_state =
        dartplant_flutter_vm_adapter_capability_state(
            g_flutter_vm_adapter, DARTPLANT_FLUTTER_VM_CAP_TYPE_ARGUMENTS_SOURCE_VERIFIED);
    const uint64_t capability_failed =
        dartplant_flutter_vm_adapter_failed_capabilities(g_flutter_vm_adapter);
    const uint64_t capability_verified =
        dartplant_flutter_vm_adapter_verified_capabilities(g_flutter_vm_adapter);
    // Either supported lookup source must retain its current exact entry
    // identity and compiler ABI. The live path also carries an observation
    // receipt; neither path may replay movable Function*/Code* addresses.
    constexpr uint64_t kExpectedVmInvocationCapabilities =
        DARTPLANT_FLUTTER_VM_CAP_ARGUMENTS_DESCRIPTOR_LAYOUT_VERIFIED |
        DARTPLANT_FLUTTER_VM_CAP_INVOCATION_CALL_ABI_VERIFIED |
        DARTPLANT_FLUTTER_VM_CAP_FUNCTION_TYPE_LAYOUT_VERIFIED |
        DARTPLANT_FLUTTER_VM_CAP_CLOSURE_CALL_LAYOUT_VERIFIED;
    const bool identity_receipt =
        HasCurrentMethodIdentityReceipt(g_type_arguments_closure) &&
        g_type_arguments_closure->function->function_kind == 2 &&
        g_type_arguments_closure->function->closure_call_entry_only &&
        g_type_arguments_closure->record.entry_kind == DARTPLANT_ENTRY_DEFAULT;
    const auto* function =
        g_type_arguments_closure == nullptr ? nullptr : g_type_arguments_closure->function.get();
    const bool source_live =
        function != nullptr && function->source == dartplant::DartFunctionSource::kLiveVm;
    const bool source_offline =
        function != nullptr &&
        function->source == dartplant::DartFunctionSource::kOfflineSnapshotIndex;
    DartPlantMethodAbiInfo abi_info{};
    abi_info.struct_size = sizeof(abi_info);
    const bool abi_receipt = identity_receipt &&
                             dartplant_runtime_get_method_abi_info(
                                 g_runtime, g_type_arguments_closure, &abi_info) == DARTPLANT_OK &&
                             abi_info.state == DARTPLANT_METHOD_ABI_VERIFIED &&
                             abi_info.has_verified_call_layout != 0 &&
                             abi_info.parameter_count == 3 && abi_info.stack_words == 3;
    const bool generation_receipt = HasTypeArgumentsClosureGenerationReceipt(
        g_type_arguments_closure, g_type_arguments_closure_hook);
    const bool active =
        g_type_arguments_closure_hook != nullptr && g_type_arguments_closure_hook->active;
    const bool passed =
        enter == 1 && failures == 0 && (!require_relocation || calls >= 1) && vector_before != 0 &&
        vector_after != 0 && element_before != 0 && element_after != 0 && callback_passed &&
        active && identity_receipt && abi_receipt && generation_receipt &&
        type_arguments_state == DARTPLANT_FLUTTER_VM_PROOF_VERIFIED &&
        (capability_verified & kExpectedVmInvocationCapabilities) ==
            kExpectedVmInvocationCapabilities &&
        (capability_failed & (DARTPLANT_FLUTTER_VM_CAP_TYPE_ARGUMENTS_SOURCE_VERIFIED |
                              kExpectedVmInvocationCapabilities)) == 0;
    __android_log_print(
        passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "TypeArguments proof native summary enter=%llu failures=%llu dart_api_calls=%llu require_relocation=%u vector_before=0x%llx vector_after=0x%llx element_before=0x%llx element_after=0x%llx vector_relocated=%u element_relocated=%u parameter_before=0x%llx parameter_after=0x%llx parameter_relocated=%u active=%u source_live=%u source_offline=%u identity_receipt=%u abi_receipt=%u generation_receipt=%u capability_state=%u capability_verified=0x%llx capability_required=0x%llx capability_failed=0x%llx passed=%u",
        static_cast<unsigned long long>(enter), static_cast<unsigned long long>(failures),
        static_cast<unsigned long long>(calls), static_cast<unsigned>(require_relocation),
        static_cast<unsigned long long>(vector_before),
        static_cast<unsigned long long>(vector_after),
        static_cast<unsigned long long>(element_before),
        static_cast<unsigned long long>(element_after), static_cast<unsigned>(vector_relocated),
        static_cast<unsigned>(element_relocated), static_cast<unsigned long long>(parameter_before),
        static_cast<unsigned long long>(parameter_after),
        static_cast<unsigned>(parameter_relocated), static_cast<unsigned>(active),
        static_cast<unsigned>(source_live), static_cast<unsigned>(source_offline),
        static_cast<unsigned>(identity_receipt), static_cast<unsigned>(abi_receipt),
        static_cast<unsigned>(generation_receipt), static_cast<unsigned>(type_arguments_state),
        static_cast<unsigned long long>(capability_verified),
        static_cast<unsigned long long>(kExpectedVmInvocationCapabilities),
        static_cast<unsigned long long>(capability_failed), static_cast<unsigned>(passed));
    __android_log_print(
        passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "DARTPLANT_CI {\"event\":\"type_arguments\",\"state\":\"%s\","
        "\"require_relocation\":%s,\"dart_api_calls\":%llu,"
        "\"parameter_before\":\"0x%llx\",\"parameter_after\":\"0x%llx\","
        "\"parameter_relocated\":%s,\"vector_before\":\"0x%llx\","
        "\"vector_after\":\"0x%llx\",\"element_before\":\"0x%llx\","
        "\"element_after\":\"0x%llx\"}",
        passed ? "pass" : "fail", require_relocation ? "true" : "false",
        static_cast<unsigned long long>(calls), static_cast<unsigned long long>(parameter_before),
        static_cast<unsigned long long>(parameter_after), parameter_relocated ? "true" : "false",
        static_cast<unsigned long long>(vector_before),
        static_cast<unsigned long long>(vector_after),
        static_cast<unsigned long long>(element_before),
        static_cast<unsigned long long>(element_after));
    return passed ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) uint64_t dartplant_fixture_transition_proof() {
    if (g_flutter_vm_adapter == nullptr) return 0;
    const DartPlantFlutterVmProofState state = dartplant_flutter_vm_adapter_capability_state(
        g_flutter_vm_adapter, DARTPLANT_FLUTTER_VM_CAP_GENERATED_TRANSITION_SOURCE_VERIFIED);
    const uint64_t failed = dartplant_flutter_vm_adapter_failed_capabilities(g_flutter_vm_adapter);
    return state == DARTPLANT_FLUTTER_VM_PROOF_VERIFIED &&
                   (failed & DARTPLANT_FLUTTER_VM_CAP_GENERATED_TRANSITION_SOURCE_VERIFIED) == 0
               ? 1
               : 0;
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_artifact_lifecycle_proof() {
    return g_artifact_lifecycle_passed.load(std::memory_order_acquire) ? 1 : 0;
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_snapshot_offset_proof() {
    return g_snapshot_offset_proof.load(std::memory_order_acquire);
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_deferred_before_load() {
    if (g_runtime == nullptr) return 0;
    if (dartplant::RuntimeIsolateGroup(g_runtime).live_vm_context.has_value()) {
        const auto* profile = dartplant::FindRuntimeProfileByVersion(
            dartplant::RuntimeIsolateGroup(g_runtime).live_vm_context->profile_version);
        uint32_t root_program_hash = 0;
        const DartPlantStatus hash_status =
            profile == nullptr ? DARTPLANT_PROFILE_MISMATCH
                               : dartplant::ReadLiveVmRootProgramHashForCurrentProfile(
                                     *dartplant::RuntimeIsolateGroup(g_runtime).live_vm_context,
                                     *profile, &root_program_hash);
        __android_log_print(
            hash_status == DARTPLANT_OK ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
            "deferred program-hash lifecycle phase=before_load status=%d group=0x%llx "
            "object_store=0x%llx value=0x%08x error=%s",
            hash_status,
            static_cast<unsigned long long>(
                dartplant::RuntimeIsolateGroup(g_runtime).live_vm_context->isolate_group),
            static_cast<unsigned long long>(
                dartplant::RuntimeIsolateGroup(g_runtime).live_vm_context->object_store),
            root_program_hash, hash_status == DARTPLANT_OK ? "none" : dartplant_last_error());
    }
    uint32_t image_count = 0;
    DartPlantRuntimeImageInfo root{};
    root.struct_size = sizeof(root);
    const DartPlantStatus count_status = dartplant_runtime_get_image_count(g_runtime, &image_count);
    DartPlantStatus image_status = DARTPLANT_RUNTIME_NOT_READY;
    for (uint32_t index = 0; count_status == DARTPLANT_OK && index < image_count; ++index) {
        DartPlantRuntimeImageInfo info{};
        info.struct_size = sizeof(info);
        const auto status = dartplant_runtime_get_image_info(g_runtime, index, &info);
        if (status != DARTPLANT_OK) {
            image_status = status;
            break;
        }
        if (info.kind == DARTPLANT_RUNTIME_IMAGE_ROOT) {
            root = info;
            image_status = DARTPLANT_OK;
        }
    }

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(DartPlantMethodQuery),
        .library_uri = "package:dartplant_fixture/deferred_probe.dart",
        .class_name = "Global",
        .function_name = "deferredAdd",
        .signature = nullptr,
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* unexpected_method = nullptr;
    const DartPlantStatus lookup_status =
        dartplant_runtime_find_method(g_runtime, &query, &unexpected_method);
    if (unexpected_method != nullptr) dartplant_release_method(unexpected_method);

    {
        std::lock_guard lock(g_runtime->mutex);
        g_deferred_preload = dartplant_fixture::CaptureDeferredPreload(
            dartplant::RuntimeIsolateGroup(g_runtime).image_set, lookup_status);
    }
    const bool passed =
        count_status == DARTPLANT_OK && image_status == DARTPLANT_OK &&
        root.kind == DARTPLANT_RUNTIME_IMAGE_ROOT && root.loading_unit_id == 1 &&
        root.live_semantic_bound != 0 &&
        g_deferred_preload.mapping != dartplant_fixture::DeferredPreloadMapping::kInvalid;
    if (!passed) g_deferred_preload = {};
    __android_log_print(passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
                        "DARTPLANT_CI {\"event\":\"deferred_before_load\",\"state\":\"%s\","
                        "\"count_status\":%d,\"image_status\":%d,\"lookup_status\":%d,"
                        "\"image_count\":%u,\"generation\":%llu,\"live_entries\":%u,"
                        "\"preload_mapping\":%u}",
                        passed ? "pass" : "fail", count_status, image_status, lookup_status,
                        image_count, static_cast<unsigned long long>(root.runtime_generation),
                        root.live_entry_count, static_cast<unsigned>(g_deferred_preload.mapping));
    return passed ? 1 : 0;
}

void LogDeferredProgramHashMemory(const DartPlantLiveVmArm64Registers& registers,
                                  const char* phase) {
    DartPlantLiveVmContext context{};
    context.struct_size = sizeof(context);
    const DartPlantStatus context_status =
        dartplant_live_vm_context_from_arm64_registers(&g_snapshot_info, &registers, &context);
    if (context_status != DARTPLANT_OK) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "deferred program-hash raw phase=%s context_status=%d error=%s", phase,
                            context_status, dartplant_last_error());
        return;
    }
    const auto* profile = dartplant::FindRuntimeProfileByVersion(context.profile_version);
    if (profile == nullptr || profile->live_vm.object_store_loading_units_offset == 0) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "deferred program-hash raw phase=%s profile unavailable version=%u",
                            phase, context.profile_version);
        return;
    }

    uint64_t loading_units = 0;
    std::memcpy(&loading_units,
                reinterpret_cast<const void*>(static_cast<uintptr_t>(context.object_store) +
                                              profile->live_vm.object_store_loading_units_offset),
                sizeof(loading_units));
    const uintptr_t array =
        static_cast<uintptr_t>(loading_units - profile->raw_object.heap_object_tag);
    uint64_t tags = 0;
    uint32_t length_raw = 0;
    uint32_t element0_raw = 0;
    uint32_t element1_raw = 0;
    uint32_t element2_raw = 0;
    std::memcpy(&tags, reinterpret_cast<const void*>(array), sizeof(tags));
    std::memcpy(&length_raw,
                reinterpret_cast<const void*>(array + profile->live_vm.array_length_offset),
                sizeof(length_raw));
    std::memcpy(&element0_raw,
                reinterpret_cast<const void*>(array + profile->live_vm.array_elements_offset),
                sizeof(element0_raw));
    std::memcpy(&element1_raw,
                reinterpret_cast<const void*>(array + profile->live_vm.array_elements_offset + 4),
                sizeof(element1_raw));
    std::memcpy(&element2_raw,
                reinterpret_cast<const void*>(array + profile->live_vm.array_elements_offset + 8),
                sizeof(element2_raw));

    uint32_t parsed_hash = 0;
    const DartPlantStatus hash_status =
        dartplant::ReadLiveVmRootProgramHashForCurrentProfile(context, *profile, &parsed_hash);
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "deferred program-hash raw phase=%s context_status=%d hash_status=%d profile=%u "
        "group=0x%llx object_store=0x%llx loading_units=0x%llx array=0x%llx "
        "offset=0x%x array_len_off=0x%x array_data_off=0x%x tags=0x%llx length_raw=0x%08x "
        "element0_raw=0x%08x element0_value=0x%08x element1_raw=0x%08x element2_raw=0x%08x "
        "parsed=0x%08x",
        phase, context_status, hash_status, context.profile_version,
        static_cast<unsigned long long>(context.isolate_group),
        static_cast<unsigned long long>(context.object_store),
        static_cast<unsigned long long>(loading_units), static_cast<unsigned long long>(array),
        profile->live_vm.object_store_loading_units_offset, profile->live_vm.array_length_offset,
        profile->live_vm.array_elements_offset, static_cast<unsigned long long>(tags), length_raw,
        element0_raw, element0_raw >> profile->raw_object.smi_tag_shift, element1_raw, element2_raw,
        parsed_hash);

    if (element2_raw != 0 && (element2_raw & profile->raw_object.smi_tag_mask) != 0) {
        constexpr uint32_t kLoadingUnitCid = 39;
        constexpr uint32_t kLoadingUnitBaseObjectsOffset = 0x0c;
        constexpr uint32_t kLoadingUnitInstructionsImageOffset = 0x10;
        constexpr uint32_t kLoadingUnitPackedFieldsOffset = 0x18;
        const uint64_t unit = context.heap_base + element2_raw;
        const uintptr_t unit_address =
            static_cast<uintptr_t>(unit - profile->raw_object.heap_object_tag);
        uint64_t unit_tags = 0;
        uint32_t base_objects_raw = 0;
        uint64_t instructions_image = 0;
        uint64_t packed_fields = 0;
        std::memcpy(&unit_tags, reinterpret_cast<const void*>(unit_address), sizeof(unit_tags));
        std::memcpy(&base_objects_raw,
                    reinterpret_cast<const void*>(unit_address + kLoadingUnitBaseObjectsOffset),
                    sizeof(base_objects_raw));
        std::memcpy(
            &instructions_image,
            reinterpret_cast<const void*>(unit_address + kLoadingUnitInstructionsImageOffset),
            sizeof(instructions_image));
        std::memcpy(&packed_fields,
                    reinterpret_cast<const void*>(unit_address + kLoadingUnitPackedFieldsOffset),
                    sizeof(packed_fields));
        const uint64_t cid_mask = (uint64_t{1} << profile->raw_object.class_id_tag_bits) - 1;
        const uint32_t unit_cid =
            static_cast<uint32_t>((unit_tags >> profile->raw_object.class_id_tag_shift) & cid_mask);

        uint64_t base_objects = 0;
        uint32_t base_cid = 0;
        uint32_t base_length_raw = 0;
        uint64_t base_length = 0;
        uint32_t code_objects = 0;
        uint32_t deferred_code_objects = 0;
        uint64_t first_deferred_code = 0;
        uint64_t first_deferred_entry = 0;
        uint64_t first_deferred_owner = 0;
        uint32_t first_deferred_owner_cid = 0;
        char first_deferred_name[96] = {};
        char first_deferred_uri[192] = {};
        uint64_t deferred_start = 0;
        uint64_t deferred_end = 0;
        for (const auto& module : dartplant::EnumerateModules()) {
            const auto unit_id = dartplant::ParseDeferredLoadingUnitId("libapp.so", module.name);
            if (!unit_id.has_value() || *unit_id != 2) continue;
            std::string error;
            const auto source = dartplant::DiscoverDeferredFlutterSnapshot(module, &error);
            if (!source.has_value()) continue;
            deferred_start = source->isolate_instructions_runtime;
            deferred_end = deferred_start + source->isolate_instructions_size;
            break;
        }
        if (base_objects_raw != 0 && (base_objects_raw & profile->raw_object.smi_tag_mask) != 0) {
            base_objects = context.heap_base + base_objects_raw;
            const uintptr_t base_address =
                static_cast<uintptr_t>(base_objects - profile->raw_object.heap_object_tag);
            uint64_t base_tags = 0;
            std::memcpy(&base_tags, reinterpret_cast<const void*>(base_address), sizeof(base_tags));
            base_cid = static_cast<uint32_t>((base_tags >> profile->raw_object.class_id_tag_shift) &
                                             cid_mask);
            std::memcpy(
                &base_length_raw,
                reinterpret_cast<const void*>(base_address + profile->live_vm.array_length_offset),
                sizeof(base_length_raw));
            base_length = base_length_raw >> profile->raw_object.smi_tag_shift;
            if ((base_cid == profile->live_vm.cid_array ||
                 base_cid == profile->live_vm.cid_immutable_array) &&
                base_length <= 200000) {
                for (uint64_t index = 0; index < base_length; ++index) {
                    uint32_t raw = 0;
                    std::memcpy(
                        &raw,
                        reinterpret_cast<const void*>(
                            base_address + profile->live_vm.array_elements_offset + index * 4),
                        sizeof(raw));
                    if (raw == 0 || (raw & profile->raw_object.smi_tag_mask) == 0) continue;
                    const uint64_t tagged = context.heap_base + raw;
                    const uintptr_t object_address =
                        static_cast<uintptr_t>(tagged - profile->raw_object.heap_object_tag);
                    uint64_t object_tags = 0;
                    std::memcpy(&object_tags, reinterpret_cast<const void*>(object_address),
                                sizeof(object_tags));
                    const uint32_t cid = static_cast<uint32_t>(
                        (object_tags >> profile->raw_object.class_id_tag_shift) & cid_mask);
                    if (cid != profile->live_vm.cid_code) continue;
                    ++code_objects;
                    uint64_t entry = 0;
                    std::memcpy(&entry,
                                reinterpret_cast<const void*>(
                                    object_address + profile->live_vm.code_entry_point_offset),
                                sizeof(entry));
                    if (deferred_start != 0 && entry >= deferred_start && entry < deferred_end) {
                        ++deferred_code_objects;
                        if (first_deferred_code == 0) {
                            first_deferred_code = tagged;
                            first_deferred_entry = entry;
                            std::memcpy(&first_deferred_owner,
                                        reinterpret_cast<const void*>(
                                            object_address + profile->live_vm.code_owner_offset),
                                        sizeof(first_deferred_owner));
                            if (first_deferred_owner != 0 &&
                                (first_deferred_owner & profile->raw_object.smi_tag_mask) != 0) {
                                const uintptr_t owner_address = static_cast<uintptr_t>(
                                    first_deferred_owner - profile->raw_object.heap_object_tag);
                                uint64_t owner_tags = 0;
                                std::memcpy(&owner_tags,
                                            reinterpret_cast<const void*>(owner_address),
                                            sizeof(owner_tags));
                                first_deferred_owner_cid = static_cast<uint32_t>(
                                    (owner_tags >> profile->raw_object.class_id_tag_shift) &
                                    cid_mask);
                                if (first_deferred_owner_cid == profile->live_vm.cid_function) {
                                    const auto read_compressed = [&](uintptr_t address,
                                                                     uint32_t offset) {
                                        uint32_t compressed = 0;
                                        std::memcpy(&compressed,
                                                    reinterpret_cast<const void*>(address + offset),
                                                    sizeof(compressed));
                                        return context.heap_base + compressed;
                                    };
                                    const auto read_string = [&](uint64_t tagged_string,
                                                                 char* output, size_t output_size) {
                                        if (tagged_string == 0 || output == nullptr ||
                                            output_size == 0)
                                            return;
                                        const uintptr_t string_address = static_cast<uintptr_t>(
                                            tagged_string - profile->raw_object.heap_object_tag);
                                        uint64_t string_tags = 0;
                                        uint32_t string_length_raw = 0;
                                        std::memcpy(&string_tags,
                                                    reinterpret_cast<const void*>(string_address),
                                                    sizeof(string_tags));
                                        const uint32_t string_cid = static_cast<uint32_t>(
                                            (string_tags >>
                                             profile->raw_object.class_id_tag_shift) &
                                            cid_mask);
                                        if (string_cid != profile->live_vm.cid_one_byte_string)
                                            return;
                                        std::memcpy(&string_length_raw,
                                                    reinterpret_cast<const void*>(
                                                        string_address +
                                                        profile->live_vm.string_length_offset),
                                                    sizeof(string_length_raw));
                                        const size_t string_length = std::min<size_t>(
                                            string_length_raw >> profile->raw_object.smi_tag_shift,
                                            output_size - 1);
                                        std::memcpy(output,
                                                    reinterpret_cast<const void*>(
                                                        string_address +
                                                        profile->live_vm.string_data_offset),
                                                    string_length);
                                        output[string_length] = '\0';
                                    };
                                    const uint64_t function_name = read_compressed(
                                        owner_address, profile->live_vm.function_name_offset);
                                    const uint64_t owner_class = read_compressed(
                                        owner_address, profile->live_vm.function_owner_offset);
                                    read_string(function_name, first_deferred_name,
                                                sizeof(first_deferred_name));
                                    if (owner_class != 0 &&
                                        (owner_class & profile->raw_object.smi_tag_mask) != 0) {
                                        const uintptr_t class_address = static_cast<uintptr_t>(
                                            owner_class - profile->raw_object.heap_object_tag);
                                        const uint64_t library = read_compressed(
                                            class_address, profile->live_vm.class_library_offset);
                                        if (library != 0 &&
                                            (library & profile->raw_object.smi_tag_mask) != 0) {
                                            const uintptr_t library_address =
                                                static_cast<uintptr_t>(
                                                    library - profile->raw_object.heap_object_tag);
                                            const uint64_t uri = read_compressed(
                                                library_address,
                                                profile->live_vm.library_url_offset);
                                            read_string(uri, first_deferred_uri,
                                                        sizeof(first_deferred_uri));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        __android_log_print(
            ANDROID_LOG_INFO, kTag,
            "deferred loading-unit raw phase=%s unit=0x%llx cid=%u expected_cid=%u "
            "base_raw=0x%08x base=0x%llx base_cid=%u base_len=%llu instructions=0x%llx "
            "packed=0x%llx deferred_range=[0x%llx,0x%llx) code_objects=%u "
            "deferred_code_objects=%u first_code=0x%llx first_entry=0x%llx owner=0x%llx "
            "owner_cid=%u name=%s uri=%s",
            phase, static_cast<unsigned long long>(unit), unit_cid, kLoadingUnitCid,
            base_objects_raw, static_cast<unsigned long long>(base_objects), base_cid,
            static_cast<unsigned long long>(base_length),
            static_cast<unsigned long long>(instructions_image),
            static_cast<unsigned long long>(packed_fields),
            static_cast<unsigned long long>(deferred_start),
            static_cast<unsigned long long>(deferred_end), code_objects, deferred_code_objects,
            static_cast<unsigned long long>(first_deferred_code),
            static_cast<unsigned long long>(first_deferred_entry),
            static_cast<unsigned long long>(first_deferred_owner), first_deferred_owner_cid,
            first_deferred_name, first_deferred_uri);
    }
}

extern "C" __attribute__((visibility("hidden"))) uint64_t
dartplant_fixture_deferred_after_load_with_registers(uint64_t null_value, uint64_t thr, uint64_t pp,
                                                     uint64_t heap_bits) {
    if (g_runtime == nullptr) return 0;
    const uint64_t generation_before = g_deferred_preload.root_owner.runtime_generation;
    DartPlantLiveVmArm64Registers registers{};
    registers.struct_size = sizeof(registers);
    registers.thr = thr;
    registers.pp = pp;
    registers.heap_bits = heap_bits;
    registers.null_value = null_value;
    LogDeferredProgramHashMemory(registers, "before_runtime_invalidation");
    // Flutter keeps a loaded loading unit mapped for the VM lifetime and does
    // not expose a physical dlclose operation. Exercise the host lifecycle
    // boundary nevertheless: invalidate the old generation at the unload
    // notification, then re-enumerate and rebind the still-mapped unit.
    const DartPlantStatus unload_status =
        dartplant_runtime_on_module_unloading(g_runtime, "libapp.so-2.part.so", nullptr);
    const DartPlantStatus refresh_status = dartplant_runtime_refresh_modules(g_runtime);

    DartPlantDartFunctionSignatureInfo stale_signature{};
    stale_signature.struct_size = sizeof(stale_signature);
    const DartPlantStatus stale_before_bootstrap =
        g_signature_probe == nullptr ? DARTPLANT_INVALID_ARGUMENT
                                     : dartplant_runtime_get_method_signature(
                                           g_runtime, g_signature_probe, &stale_signature);

    DartPlantLiveVmBootstrapInfo bootstrap{};
    bootstrap.struct_size = sizeof(bootstrap);
    const DartPlantStatus bootstrap_status =
        refresh_status == DARTPLANT_OK
            ? dartplant_runtime_bootstrap_live_vm_from_arm64_registers_with_adapter(
                  g_runtime, &registers, dartplant_flutter_vm_adapter_get(g_flutter_vm_adapter),
                  &bootstrap)
            : refresh_status;
    const std::string bootstrap_error =
        bootstrap_status == DARTPLANT_OK ? std::string() : std::string(dartplant_last_error());

    stale_signature = {};
    stale_signature.struct_size = sizeof(stale_signature);
    const DartPlantStatus root_handle_after_bootstrap =
        g_signature_probe == nullptr ? DARTPLANT_INVALID_ARGUMENT
                                     : dartplant_runtime_get_method_signature(
                                           g_runtime, g_signature_probe, &stale_signature);

    uint32_t image_count = 0;
    const DartPlantStatus count_status = dartplant_runtime_get_image_count(g_runtime, &image_count);
    DartPlantRuntimeImageInfo root{};
    DartPlantRuntimeImageInfo deferred{};
    bool found_root = false;
    bool found_deferred = false;
    for (uint32_t index = 0; count_status == DARTPLANT_OK && index < image_count; ++index) {
        DartPlantRuntimeImageInfo info{};
        info.struct_size = sizeof(info);
        if (dartplant_runtime_get_image_info(g_runtime, index, &info) != DARTPLANT_OK) continue;
        if (info.kind == DARTPLANT_RUNTIME_IMAGE_ROOT) {
            root = info;
            found_root = true;
        } else if (info.kind == DARTPLANT_RUNTIME_IMAGE_DEFERRED && info.loading_unit_id == 2) {
            deferred = info;
            found_deferred = true;
        }
    }

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(DartPlantMethodQuery),
        .library_uri = "package:dartplant_fixture/deferred_probe.dart",
        .class_name = "Global",
        .function_name = "deferredAdd",
        .signature = nullptr,
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    const DartPlantStatus lookup_status =
        bootstrap_status == DARTPLANT_OK ? dartplant_runtime_find_method(g_runtime, &query, &method)
                                         : bootstrap_status;
    const uintptr_t method_address =
        method == nullptr ? 0 : dartplant_method_runtime_address(method);
    const uint64_t deferred_end =
        found_deferred ? deferred.isolate_instructions_runtime + deferred.isolate_instructions_size
                       : 0;
    const bool method_in_deferred = found_deferred &&
                                    method_address >= deferred.isolate_instructions_runtime &&
                                    method_address < deferred_end;
    if (method != nullptr) dartplant_release_method(method);

    bool owner_and_load_state = false;
    {
        std::lock_guard lock(g_runtime->mutex);
        owner_and_load_state = dartplant_fixture::VerifyDeferredLoaded(
            dartplant::RuntimeIsolateGroup(g_runtime).image_set, g_deferred_preload);
    }
    const bool passed =
        owner_and_load_state && generation_before != 0 && unload_status == DARTPLANT_OK &&
        refresh_status == DARTPLANT_OK && stale_before_bootstrap == DARTPLANT_RUNTIME_NOT_READY &&
        bootstrap_status == DARTPLANT_OK && root_handle_after_bootstrap == DARTPLANT_OK &&
        count_status == DARTPLANT_OK && image_count == 2 && found_root && found_deferred &&
        root.runtime_generation == generation_before &&
        deferred.runtime_generation == root.runtime_generation &&
        deferred.has_deferred_program_hash != 0 && deferred.deferred_program_hash_vm_bound != 0 &&
        deferred.live_semantic_bound != 0 && deferred.live_entry_count != 0 &&
        g_instrumented_add_hook != nullptr &&
        g_instrumented_add_hook->active.load(std::memory_order_acquire) &&
        lookup_status == DARTPLANT_OK && method_in_deferred;
    __android_log_print(passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
                        "DARTPLANT_CI {\"event\":\"deferred_after_load\",\"state\":\"%s\","
                        "\"unload_status\":%d,\"refresh_status\":%d,"
                        "\"bootstrap_status\":%d,\"count_status\":%d,"
                        "\"lookup_status\":%d,\"root_before_bootstrap\":%d,"
                        "\"root_after_bootstrap\":%d,"
                        "\"image_count\":%u,\"generation_before\":%llu,\"generation_after\":%llu,"
                        "\"loading_unit_id\":%u,\"program_hash_bound\":%u,\"live_entries\":%u,"
                        "\"owner_and_load_state\":%u,"
                        "\"method_address\":\"0x%llx\",\"instructions_start\":\"0x%llx\","
                        "\"bootstrap_error\":\"%s\"}",
                        passed ? "pass" : "fail", unload_status, refresh_status, bootstrap_status,
                        count_status, lookup_status, stale_before_bootstrap,
                        root_handle_after_bootstrap, image_count,
                        static_cast<unsigned long long>(generation_before),
                        static_cast<unsigned long long>(root.runtime_generation),
                        deferred.loading_unit_id, deferred.deferred_program_hash_vm_bound,
                        deferred.live_entry_count, static_cast<unsigned>(owner_and_load_state),
                        static_cast<unsigned long long>(method_address),
                        static_cast<unsigned long long>(deferred.isolate_instructions_runtime),
                        bootstrap_error.c_str());
    return passed ? 1 : 0;
}

extern "C" __attribute__((visibility("hidden"))) uint64_t
dartplant_fixture_multi_owner_activate_with_registers(uint32_t label, uint64_t null_value,
                                                      uint64_t thr, uint64_t pp,
                                                      uint64_t heap_bits) {
    return ActivateMultiOwnerForRegisters(label, null_value, thr, pp, heap_bits,
                                          /*refresh_modules=*/false,
                                          /*require_deferred=*/false);
}

extern "C" __attribute__((visibility("hidden"))) uint64_t
dartplant_fixture_multi_owner_deferred_with_registers(uint32_t label, uint64_t null_value,
                                                      uint64_t thr, uint64_t pp,
                                                      uint64_t heap_bits) {
    return ActivateMultiOwnerForRegisters(label, null_value, thr, pp, heap_bits,
                                          /*refresh_modules=*/true,
                                          /*require_deferred=*/true);
}

extern "C" __attribute__((visibility("default"))) int32_t
dartplant_fixture_enable_advanced_ordinary_hook() {
    // The independent simple-facade consumer intentionally owns and clears its
    // default HostApi during dartplant_shutdown(). This advanced runtime is a
    // separate consumer; reinstall the legacy/local-gate host before creating any new
    // physical hooks. Existing advanced hooks keep their original immutable
    // binding and do not depend on this process-default pointer.
    const DartPlantStatus host_status = dartplant_fixture::InstallLocalGateHost();
    if (host_status != DARTPLANT_OK) return host_status;
    return InstallAdvancedOrdinaryAotHooks();
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_allocate_root_session() {
    uint64_t next = g_next_root_session.load(std::memory_order_relaxed);
    while (next != UINT64_MAX) {
        if (g_next_root_session.compare_exchange_weak(next, next + 1, std::memory_order_relaxed)) {
            return next;
        }
    }
    return 0;
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_multi_owner_retire(uint32_t label) {
    if (g_runtime == nullptr || label >= g_multi_owner_observations.size()) return 0;
    MultiOwnerObservation owner;
    {
        std::lock_guard lock(g_multi_owner_mutex);
        owner = g_multi_owner_observations[label];
    }
    const DartPlantStatus status =
        dartplant_runtime_retire_isolate_group(g_runtime, owner.engine_epoch, owner.group_epoch);
    __android_log_print(
        status == DARTPLANT_OK ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "event=fixture_group_retire label=%u engine_epoch=%llu group_epoch=%llu status=%d", label,
        static_cast<unsigned long long>(owner.engine_epoch),
        static_cast<unsigned long long>(owner.group_epoch), status);
    return status == DARTPLANT_OK ? 1 : 0;
}

// Inspect the production owner tree; an incompatible active projection alone
// does not prove that an inactive owner was actually retired.
extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_multi_group_receipt(uint32_t label) {
    if (g_runtime == nullptr) return 0;
    std::lock_guard runtime_lock(g_runtime->mutex);
    std::lock_guard owner_lock(g_multi_owner_mutex);
    uint64_t live_groups = 0;
    for (const auto& engine : dartplant::RuntimeProcess(g_runtime).engines) {
        for (const auto& group : engine->isolate_groups) {
            if (!engine->retired && !group->retired && group->isolate_group_identity != 0) {
                ++live_groups;
            }
        }
    }
    if (label == 0) return live_groups;
    if (label >= g_multi_group_methods.size() || g_multi_group_methods[label] == nullptr) return 0;
    const auto* method = g_multi_group_methods[label];
    const auto& expected = g_multi_owner_observations[label];
    for (const auto& engine : dartplant::RuntimeProcess(g_runtime).engines) {
        if (engine->incarnation_epoch != expected.engine_epoch) continue;
        for (const auto& group : engine->isolate_groups) {
            if (group->incarnation_epoch != expected.group_epoch) continue;
            const bool current = dartplant::IsCurrentRuntimeMethod(g_runtime, method);
            const bool retired = engine->retired || group->retired;
            const bool owner =
                method->function != nullptr &&
                method->function->owner.engine_incarnation_epoch == expected.engine_epoch &&
                method->function->owner.isolate_group_incarnation_epoch == expected.group_epoch;
            return (current ? 1U : 0U) | (retired ? 2U : 0U) | (owner ? 4U : 0U);
        }
    }
    return 0;
}

extern "C" __attribute__((visibility("hidden"))) int dartplant_fixture_initialize_with_registers(
    void* api_dl_data, uint64_t root_session, uint64_t null_value, uint64_t thr, uint64_t pp,
    uint64_t heap_bits) {
    std::lock_guard lifecycle_lock(g_root_lifecycle_mutex);
    if (api_dl_data == nullptr || root_session == 0) return DARTPLANT_INVALID_ARGUMENT;
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "event=root_initialize_enter session=%llu previous_session=%llu "
                        "thread=0x%llx runtime=%p adapter=%p",
                        static_cast<unsigned long long>(root_session),
                        static_cast<unsigned long long>(g_root_session),
                        static_cast<unsigned long long>(thr), g_runtime, g_flutter_vm_adapter);
    if (g_runtime != nullptr) {
        // A native address (even the entire root tuple) can be recycled. The
        // fixture's root isolate must release its resources while it is alive;
        // a later isolate cannot destroy its persistent handles for it. Each
        // Dart isolate holds its own non-reused native session receipt.
        if (root_session != g_root_session) {
            __android_log_print(ANDROID_LOG_ERROR, kTag,
                                "event=root_cleanup_missing old_session=%llu current_session=%llu",
                                static_cast<unsigned long long>(g_root_session),
                                static_cast<unsigned long long>(root_session));
            return DARTPLANT_VM_ISOLATE_MISMATCH;
        }
        return DARTPLANT_OK;
    }
    if (g_flutter_vm_adapter != nullptr) return DARTPLANT_VM_ADAPTER_BUSY;
    g_root_session = root_session;
    g_deferred_preload = {};
    g_api_dl_data = api_dl_data;
    // Exercise the exact LSPosed/Vector compatibility architecture before any
    // strict consumer can install the process-global JumpToFrame bridge. The
    // physical backend exposes only DobbyHook/DobbyDestroy, matching the
    // unchanged synchronous Native API v2 shape used by LSPosed/Vector.
    const DartPlantStatus host_status = dartplant_fixture::InstallLocalGateHost();
    if (host_status != DARTPLANT_OK) return host_status;
    dartplant::RefreshModules();

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    if (dartplant_runtime_create(&profile, &g_runtime) != DARTPLANT_OK ||
        dartplant_runtime_on_module_loaded(g_runtime, "libapp.so", nullptr) != DARTPLANT_OK) {
        LogFailure("runtime initialization");
        const int32_t status = DARTPLANT_RUNTIME_NOT_READY;
        g_cold_bootstrap_status.store(status, std::memory_order_release);
        return status;
    }

    DartPlantFlutterSnapshotInfo snapshot_info{};
    snapshot_info.struct_size = sizeof(snapshot_info);
    const DartPlantStatus snapshot_status =
        dartplant_runtime_get_flutter_snapshot(g_runtime, &snapshot_info);
    if (snapshot_status != DARTPLANT_OK) {
        LogFailure("snapshot discovery");
        g_cold_bootstrap_status.store(snapshot_status, std::memory_order_release);
        return snapshot_status;
    }
    StoreSnapshotInfo(snapshot_info);
    __android_log_print(ANDROID_LOG_INFO, kTag, "snapshot for VM adapter hash=%s features=%s",
                        snapshot_info.snapshot_hash, snapshot_info.snapshot_features);
    constexpr uint64_t kSnapshotOffsetProofAll = (1U << 5) - 1;
    const uint64_t snapshot_offset_proof = VerifySnapshotOffsetPublicAndLegacy();
    g_snapshot_offset_proof.store(snapshot_offset_proof, std::memory_order_release);
    if (snapshot_offset_proof != kSnapshotOffsetProofAll) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "snapshot offset public/legacy proof failed: 0x%llx",
                            static_cast<unsigned long long>(snapshot_offset_proof));
        g_cold_bootstrap_status.store(DARTPLANT_PROFILE_MISMATCH, std::memory_order_release);
        return DARTPLANT_PROFILE_MISMATCH;
    }
    const uint32_t descriptor_count = dartplant_flutter_vm_descriptor_count();
    const DartPlantFlutterVmDescriptor* matched_descriptor = nullptr;
    for (uint32_t index = 0; index < descriptor_count; ++index) {
        const auto* descriptor = dartplant_flutter_vm_descriptor_at(index);
        if (descriptor != nullptr && descriptor->snapshot_hash != nullptr &&
            std::strcmp(descriptor->snapshot_hash, snapshot_info.snapshot_hash) == 0) {
            matched_descriptor = descriptor;
            break;
        }
    }
    const bool profile_gate = descriptor_count == 3 && matched_descriptor != nullptr &&
                              dartplant_flutter_vm_descriptor_at(descriptor_count) == nullptr;
    __android_log_print(
        profile_gate ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
        "DartPlant Flutter VM adapter profile gate: %u count=%u dart=%s flutter=%s",
        static_cast<unsigned>(profile_gate), static_cast<unsigned>(descriptor_count),
        matched_descriptor == nullptr || matched_descriptor->dart_version == nullptr
            ? "none"
            : matched_descriptor->dart_version,
        matched_descriptor == nullptr || matched_descriptor->flutter_version == nullptr
            ? "none"
            : matched_descriptor->flutter_version);
    if (!profile_gate) {
        g_cold_bootstrap_status.store(DARTPLANT_PROFILE_MISMATCH, std::memory_order_release);
        return DARTPLANT_PROFILE_MISMATCH;
    }
    constexpr uint64_t kFixtureIsolateGeneration = 1;
    const DartPlantFlutterVmAdapterOptions adapter_options = {
        .struct_size = sizeof(DartPlantFlutterVmAdapterOptions),
        .api_version = DARTPLANT_FLUTTER_VM_ADAPTER_API_VERSION,
        .api_dl_data = api_dl_data,
        .thread = thr,
        .isolate_generation = kFixtureIsolateGeneration,
        .snapshot_hash = snapshot_info.snapshot_hash,
        .snapshot_features = snapshot_info.snapshot_features,
    };
    const DartPlantStatus adapter_status =
        dartplant_flutter_vm_adapter_create(&adapter_options, &g_flutter_vm_adapter);
    DartPlantVmAdapter* vm_adapter = dartplant_flutter_vm_adapter_get(g_flutter_vm_adapter);
    if (adapter_status != DARTPLANT_OK || vm_adapter == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "exact V5 VM adapter initialization failed status=%d error=%s",
                            adapter_status, dartplant_last_error());
        g_cold_bootstrap_status.store(adapter_status, std::memory_order_release);
        return adapter_status;
    }
    const uint64_t kExpectedCreateCapabilities = dartplant::vm_abi::ColdRequiredCapabilityMask();
    const uint64_t adapter_capabilities =
        dartplant_flutter_vm_adapter_capabilities(g_flutter_vm_adapter);
    const uint64_t verified_before =
        dartplant_flutter_vm_adapter_verified_capabilities(g_flutter_vm_adapter);
    const uint64_t failed_before =
        dartplant_flutter_vm_adapter_failed_capabilities(g_flutter_vm_adapter);
    const uint64_t artifact_generation_before =
        dartplant_flutter_vm_adapter_artifact_generation(g_flutter_vm_adapter);
    const uint64_t kExpectedVerifiedCreate = dartplant::vm_abi::VerifiedAfterCreateCapabilityMask();
    const bool capability_gate =
        (adapter_capabilities & kExpectedCreateCapabilities) == kExpectedCreateCapabilities &&
        (adapter_capabilities & DARTPLANT_FLUTTER_VM_CAP_REGISTER_SEMANTICS_PROVEN) == 0 &&
        verified_before == kExpectedVerifiedCreate && failed_before == 0;
    const DartPlantStatus artifact_quiesce =
        dartplant_flutter_vm_adapter_quiesce_artifacts(g_flutter_vm_adapter);
    const uint64_t verified_quiesced =
        dartplant_flutter_vm_adapter_verified_capabilities(g_flutter_vm_adapter);
    const uint64_t artifact_generation_quiesced =
        dartplant_flutter_vm_adapter_artifact_generation(g_flutter_vm_adapter);
    const DartPlantStatus premature_revalidation =
        dartplant_flutter_vm_adapter_revalidate_artifacts(g_flutter_vm_adapter);
    const DartPlantStatus artifact_retirement =
        dartplant_flutter_vm_adapter_retire_artifacts(g_flutter_vm_adapter);
    const uint64_t verified_invalidated =
        dartplant_flutter_vm_adapter_verified_capabilities(g_flutter_vm_adapter);
    const uint64_t artifact_generation_invalidated =
        dartplant_flutter_vm_adapter_artifact_generation(g_flutter_vm_adapter);
    const DartPlantStatus artifact_revalidation =
        dartplant_flutter_vm_adapter_revalidate_artifacts(g_flutter_vm_adapter);
    const uint64_t verified_revalidated =
        dartplant_flutter_vm_adapter_verified_capabilities(g_flutter_vm_adapter);
    const uint64_t failed_revalidated =
        dartplant_flutter_vm_adapter_failed_capabilities(g_flutter_vm_adapter);
    const uint64_t artifact_generation_revalidated =
        dartplant_flutter_vm_adapter_artifact_generation(g_flutter_vm_adapter);
    const bool generation_gate =
        artifact_quiesce == DARTPLANT_OK && artifact_retirement == DARTPLANT_OK &&
        premature_revalidation == DARTPLANT_VM_ADAPTER_BUSY && artifact_generation_before != 0 &&
        artifact_generation_quiesced == artifact_generation_before &&
        artifact_generation_invalidated == artifact_generation_before + 1 &&
        artifact_generation_revalidated == artifact_generation_invalidated &&
        verified_quiesced == kExpectedVerifiedCreate && verified_invalidated == 0 &&
        verified_revalidated == kExpectedVerifiedCreate && failed_revalidated == 0;
    g_artifact_lifecycle_passed.store(
        capability_gate && generation_gate && artifact_revalidation == DARTPLANT_OK,
        std::memory_order_release);
    __android_log_print(
        capability_gate && generation_gate && artifact_revalidation == DARTPLANT_OK
            ? ANDROID_LOG_INFO
            : ANDROID_LOG_ERROR,
        kTag,
        "DartPlant VM dynamic ABI gate: capabilities=0x%llx required=0x%llx "
        "verified=0x%llx/0x%llx/0x%llx failed=0x%llx/0x%llx register_proven=%u "
        "artifact_revalidation=%d artifact_generation=%llu/%llu/%llu "
        "artifact_lifecycle=%d/%d/%d quiesced_verified=0x%llx quiesced_generation=%llu",
        static_cast<unsigned long long>(adapter_capabilities),
        static_cast<unsigned long long>(kExpectedCreateCapabilities),
        static_cast<unsigned long long>(verified_before),
        static_cast<unsigned long long>(verified_invalidated),
        static_cast<unsigned long long>(verified_revalidated),
        static_cast<unsigned long long>(failed_before),
        static_cast<unsigned long long>(failed_revalidated),
        static_cast<unsigned>(
            (adapter_capabilities & DARTPLANT_FLUTTER_VM_CAP_REGISTER_SEMANTICS_PROVEN) != 0),
        artifact_revalidation, static_cast<unsigned long long>(artifact_generation_before),
        static_cast<unsigned long long>(artifact_generation_invalidated),
        static_cast<unsigned long long>(artifact_generation_revalidated), artifact_quiesce,
        premature_revalidation, artifact_retirement,
        static_cast<unsigned long long>(verified_quiesced),
        static_cast<unsigned long long>(artifact_generation_quiesced));
    __android_log_print(
        capability_gate && generation_gate && artifact_revalidation == DARTPLANT_OK
            ? ANDROID_LOG_INFO
            : ANDROID_LOG_ERROR,
        kTag,
        "DARTPLANT_CI {\"event\":\"artifact_lifecycle\",\"state\":\"%s\","
        "\"capabilities\":\"0x%llx\",\"required\":\"0x%llx\","
        "\"verified_before\":\"0x%llx\",\"verified_invalidated\":\"0x%llx\","
        "\"verified_revalidated\":\"0x%llx\",\"failed_before\":\"0x%llx\","
        "\"failed_revalidated\":\"0x%llx\",\"generation_before\":%llu,"
        "\"generation_quiesced\":%llu,\"generation_invalidated\":%llu,"
        "\"generation_revalidated\":%llu,\"isolate_generation\":%llu,\"quiesce_status\":%d,"
        "\"premature_revalidation_status\":%d,\"retire_status\":%d,"
        "\"revalidation_status\":%d}",
        capability_gate && generation_gate && artifact_revalidation == DARTPLANT_OK ? "pass"
                                                                                    : "fail",
        static_cast<unsigned long long>(adapter_capabilities),
        static_cast<unsigned long long>(kExpectedCreateCapabilities),
        static_cast<unsigned long long>(verified_before),
        static_cast<unsigned long long>(verified_invalidated),
        static_cast<unsigned long long>(verified_revalidated),
        static_cast<unsigned long long>(failed_before),
        static_cast<unsigned long long>(failed_revalidated),
        static_cast<unsigned long long>(artifact_generation_before),
        static_cast<unsigned long long>(artifact_generation_quiesced),
        static_cast<unsigned long long>(artifact_generation_invalidated),
        static_cast<unsigned long long>(artifact_generation_revalidated),
        static_cast<unsigned long long>(kFixtureIsolateGeneration), artifact_quiesce,
        premature_revalidation, artifact_retirement, artifact_revalidation);
    if (!capability_gate || !generation_gate || artifact_revalidation != DARTPLANT_OK) {
        g_cold_bootstrap_status.store(DARTPLANT_PROFILE_MISMATCH, std::memory_order_release);
        return DARTPLANT_PROFILE_MISMATCH;
    }

    DartPlantRuntimeInfo runtime_info{};
    runtime_info.struct_size = sizeof(runtime_info);
    const DartPlantStatus info_status = dartplant_runtime_get_info(g_runtime, &runtime_info);
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "runtime init snapshot=%s profile=%s state=%u live_index_ready=%u profile_matched=%u",
        snapshot_info.snapshot_hash, snapshot_info.profile_name,
        static_cast<unsigned>(runtime_info.state),
        static_cast<unsigned>(runtime_info.live_function_index_ready),
        static_cast<unsigned>(runtime_info.profile_matched));
    if (info_status != DARTPLANT_OK || runtime_info.live_function_index_ready != 0 ||
        runtime_info.state != DARTPLANT_RUNTIME_IMAGES_READY) {
        g_cold_bootstrap_status.store(DARTPLANT_RUNTIME_NOT_READY, std::memory_order_release);
        return DARTPLANT_RUNTIME_NOT_READY;
    }

    g_cold_bootstrap_status.store(-1, std::memory_order_release);
    g_runtime_live_vm_ready.store(false, std::memory_order_release);
    g_shared_policy_ok.store(false, std::memory_order_release);
    g_shared_identity_ambiguous_seen.store(false, std::memory_order_release);
    g_expect_deduplicated_shared_code.store(false, std::memory_order_release);
    g_add_int_listener_enter.store(0, std::memory_order_relaxed);
    g_add_int_listener_identity_ok.store(false, std::memory_order_release);
    g_forced_stack_closure_enter.store(0, std::memory_order_relaxed);
    g_forced_stack_closure_failures.store(0, std::memory_order_relaxed);
    ReleaseMultiOwnerListener();
    ReleaseMultiOwnerExceptionHook();
    g_multi_owner_listener_label.store(0, std::memory_order_release);
    g_multi_owner_listener_enter.store(0, std::memory_order_relaxed);
    g_multi_owner_listener_leave.store(0, std::memory_order_relaxed);
    g_multi_owner_listener_logical_target_ok.store(false, std::memory_order_release);
    {
        std::lock_guard lock(g_multi_owner_mutex);
        g_multi_owner_observations = {};
        for (auto*& method : g_multi_group_methods) {
            if (method != nullptr) dartplant_release_method(method);
            method = nullptr;
        }
        if (g_multi_owner_retained_b_method != nullptr) {
            dartplant_release_method(g_multi_owner_retained_b_method);
            g_multi_owner_retained_b_method = nullptr;
        }
    }
    dartplant_fixture_reset_null_semantic_probe();
    dartplant_fixture_reset_bool_semantic_probe();

    DartPlantLiveVmArm64Registers entry_registers{};
    entry_registers.struct_size = sizeof(entry_registers);
    entry_registers.thr = thr;
    entry_registers.pp = pp;
    entry_registers.heap_bits = heap_bits;
    entry_registers.null_value = null_value;
    DartPlantLiveVmBootstrapInfo entry_bootstrap{};
    entry_bootstrap.struct_size = sizeof(entry_bootstrap);
    const DartPlantStatus entry_status =
        dartplant_runtime_bootstrap_live_vm_from_arm64_registers_with_adapter(
            g_runtime, &entry_registers, dartplant_flutter_vm_adapter_get(g_flutter_vm_adapter),
            &entry_bootstrap);
    g_cold_bootstrap_thread =
        std::thread(CompleteBootstrap, entry_status, entry_bootstrap, "ffi-entry");
    return DARTPLANT_OK;
}

DartPlantVmAdapter* dartplant_fixture_dart_api_adapter() {
    return dartplant_flutter_vm_adapter_get(g_flutter_vm_adapter);
}

#if defined(__aarch64__)
extern "C"
    __attribute__((naked, visibility("default"))) uint64_t dartplant_fixture_deferred_after_load() {
    __asm__ volatile(
        "mov x0, x22\n"
        "mov x1, x26\n"
        "mov x2, x27\n"
        "mov x3, x28\n"
        "b dartplant_fixture_deferred_after_load_with_registers\n");
}

extern "C" __attribute__((naked, visibility("default"))) uint64_t
dartplant_fixture_multi_owner_activate(uint32_t) {
    __asm__ volatile(
        "mov x1, x22\n"
        "mov x2, x26\n"
        "mov x3, x27\n"
        "mov x4, x28\n"
        "b dartplant_fixture_multi_owner_activate_with_registers\n");
}

extern "C" __attribute__((naked, visibility("default"))) uint64_t
dartplant_fixture_multi_owner_deferred(uint32_t) {
    __asm__ volatile(
        "mov x1, x22\n"
        "mov x2, x26\n"
        "mov x3, x27\n"
        "mov x4, x28\n"
        "b dartplant_fixture_multi_owner_deferred_with_registers\n");
}

extern "C" __attribute__((naked, visibility("default"))) int dartplant_fixture_initialize(
    void*, uint64_t) {
    __asm__ volatile(
        "mov x2, x22\n"
        "mov x3, x26\n"
        "mov x4, x27\n"
        "mov x5, x28\n"
        "b dartplant_fixture_initialize_with_registers\n");
}
#else
extern "C" __attribute__((visibility("default"))) uint64_t dartplant_fixture_deferred_after_load() {
    return 0;
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_multi_owner_activate(uint32_t) {
    return 0;
}

extern "C" __attribute__((visibility("default"))) uint64_t
dartplant_fixture_multi_owner_deferred(uint32_t) {
    return 0;
}

extern "C" __attribute__((visibility("default"))) int dartplant_fixture_initialize(
    void* api_dl_data, uint64_t root_session) {
    return dartplant_fixture_initialize_with_registers(api_dl_data, root_session, 0, 0, 0, 0);
}
#endif

extern "C"
    __attribute__((visibility("default"))) int dartplant_fixture_shutdown(uint64_t root_session) {
    std::lock_guard lifecycle_lock(g_root_lifecycle_mutex);
    if (root_session == 0 || (g_root_session != 0 && root_session != g_root_session)) {
        return DARTPLANT_VM_ISOLATE_MISMATCH;
    }
    g_shutdown_groups_drained.store(0, std::memory_order_release);
    std::vector<std::pair<std::shared_ptr<std::atomic_uint64_t>, uint64_t>> generations;
    std::vector<std::shared_ptr<dartplant::DartEntryTarget>> targets;
    if (g_runtime != nullptr) {
        std::lock_guard lock(g_runtime->mutex);
        for (const auto& engine : dartplant::RuntimeProcess(g_runtime).engines) {
            for (const auto& group : engine->isolate_groups) {
                if (!engine->retired && !group->retired && group->isolate_group_identity != 0) {
                    generations.emplace_back(group->generation, group->generation->load());
                }
            }
        }
        for (const auto* method :
             {g_instrumented_add, g_add_int, g_echo_object, g_negate_bool, g_signature_probe,
              g_verified_abi_double, g_forced_stack_closure, g_type_arguments_closure}) {
            if (method != nullptr && method->function != nullptr) {
                targets.push_back(method->function->code_target);
            }
        }
        for (const auto* method : g_multi_group_methods) {
            if (method != nullptr && method->function != nullptr) {
                targets.push_back(method->function->code_target);
            }
        }
    }
    if (g_cold_bootstrap_thread.joinable()) g_cold_bootstrap_thread.join();
    ReleaseMultiOwnerListener();
    ReleaseMultiOwnerExceptionHook();
    if (g_weak_object_handle != nullptr) {
        dartplant_object_release(g_weak_object_handle);
        g_weak_object_handle = nullptr;
    }
    if (g_replacement_object_handle != nullptr) {
        dartplant_object_release(g_replacement_object_handle);
        g_replacement_object_handle = nullptr;
    }
    if (g_add_int_listener != nullptr) {
        dartplant_remove_listener(g_add_int_listener);
        dartplant_release_listener(g_add_int_listener);
    }
    if (g_instrumented_add_hook != nullptr) {
        dartplant_unhook(g_instrumented_add_hook);
        dartplant_release_hook(g_instrumented_add_hook);
    }
    if (g_forced_stack_closure_hook != nullptr) {
        dartplant_unhook(g_forced_stack_closure_hook);
        dartplant_release_hook(g_forced_stack_closure_hook);
    }
    if (g_type_arguments_closure_hook != nullptr) {
        dartplant_unhook(g_type_arguments_closure_hook);
        dartplant_release_hook(g_type_arguments_closure_hook);
    }
    if (g_echo_object_hook != nullptr) {
        dartplant_unhook(g_echo_object_hook);
        dartplant_release_hook(g_echo_object_hook);
    }
    if (g_negate_bool_hook != nullptr) {
        dartplant_unhook(g_negate_bool_hook);
        dartplant_release_hook(g_negate_bool_hook);
    }
    if (g_verified_abi_double_hook != nullptr) {
        dartplant_unhook_handle(g_verified_abi_double_hook);
        dartplant_release_hook_handle(g_verified_abi_double_hook);
    }
    if (g_verified_abi_double_observer_hook != nullptr) {
        dartplant_unhook_handle(g_verified_abi_double_observer_hook);
        dartplant_release_hook_handle(g_verified_abi_double_observer_hook);
    }
    dartplant_simple_consumer_cleanup();
    if (g_add_int != nullptr) dartplant_release_method(g_add_int);
    if (g_instrumented_add != nullptr) dartplant_release_method(g_instrumented_add);
    if (g_echo_object != nullptr) dartplant_release_method(g_echo_object);
    if (g_negate_bool != nullptr) dartplant_release_method(g_negate_bool);
    if (g_signature_probe != nullptr) dartplant_release_method(g_signature_probe);
    if (g_verified_abi_double != nullptr) dartplant_release_method(g_verified_abi_double);
    if (g_forced_stack_closure != nullptr) dartplant_release_method(g_forced_stack_closure);
    if (g_type_arguments_closure != nullptr) dartplant_release_method(g_type_arguments_closure);
    {
        std::lock_guard lock(g_multi_owner_mutex);
        if (g_multi_owner_retained_b_method != nullptr) {
            dartplant_release_method(g_multi_owner_retained_b_method);
            g_multi_owner_retained_b_method = nullptr;
        }
        g_multi_owner_observations = {};
    }
    if (g_runtime != nullptr) dartplant_runtime_destroy(g_runtime);
    DartPlantStatus adapter_status = DARTPLANT_OK;
    if (g_flutter_vm_adapter != nullptr) {
        adapter_status = dartplant_flutter_vm_adapter_destroy(g_flutter_vm_adapter);
        if (adapter_status == DARTPLANT_OK) g_flutter_vm_adapter = nullptr;
    }
    const bool owners_drained =
        std::all_of(generations.begin(), generations.end(),
                    [](const auto& receipt) { return receipt.first->load() > receipt.second; });
    const bool hooks_detached = std::all_of(targets.begin(), targets.end(), [](const auto& target) {
        return target == nullptr || target->HookRecord() == nullptr;
    });
    if (owners_drained && hooks_detached && adapter_status == DARTPLANT_OK) {
        g_shutdown_groups_drained.store(generations.size(), std::memory_order_release);
    }
    g_instrumented_add = nullptr;
    g_add_int = nullptr;
    g_echo_object = nullptr;
    g_negate_bool = nullptr;
    g_signature_probe = nullptr;
    g_verified_abi_double = nullptr;
    g_forced_stack_closure = nullptr;
    g_type_arguments_closure = nullptr;
    g_instrumented_add_hook = nullptr;
    g_forced_stack_closure_hook = nullptr;
    g_type_arguments_closure_hook = nullptr;
    g_echo_object_hook = nullptr;
    g_negate_bool_hook = nullptr;
    g_verified_abi_double_hook = nullptr;
    g_verified_abi_double_observer_hook = nullptr;
    g_add_int_listener = nullptr;
    g_runtime = nullptr;
    if (adapter_status == DARTPLANT_OK) g_root_session = 0;
    g_deferred_preload = {};
    g_artifact_lifecycle_passed.store(false, std::memory_order_release);
    g_snapshot_offset_proof.store(0, std::memory_order_release);
    ClearStoredSnapshotInfo();
    g_cold_bootstrap_status.store(-1, std::memory_order_release);
    g_runtime_live_vm_ready.store(false, std::memory_order_release);
    g_shared_policy_ok.store(false, std::memory_order_release);
    g_shared_identity_ambiguous_seen.store(false, std::memory_order_release);
    g_expect_deduplicated_shared_code.store(false, std::memory_order_release);
    g_add_int_listener_enter.store(0, std::memory_order_relaxed);
    g_add_int_listener_identity_ok.store(false, std::memory_order_release);
    g_forced_stack_closure_enter.store(0, std::memory_order_relaxed);
    g_forced_stack_closure_failures.store(0, std::memory_order_relaxed);
    ResetTypeArgumentsProofState();
    dartplant_fixture_reset_null_semantic_probe();
    dartplant_fixture_reset_bool_semantic_probe();
    dartplant_fixture_reset_verified_abi_double_probe();
    __android_log_print(adapter_status == DARTPLANT_OK ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
                        "event=fixture_shutdown status=%d", adapter_status);
    return adapter_status;
}

extern "C" __attribute__((visibility("default"))) uint64_t dartplant_fixture_shutdown_receipt() {
    return g_shutdown_groups_drained.load(std::memory_order_acquire);
}
