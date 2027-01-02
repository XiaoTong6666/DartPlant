from __future__ import annotations

import hashlib
import json
import re
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path


PACKAGE = "dev.dartplant.dartplant_fixture"
ACTIVITY = f"{PACKAGE}/.MainActivity"
ARM64_ABI = "arm64-v8a"
ELF_MACHINE_AARCH64 = 183


@dataclass(frozen=True)
class FixtureRunWindow:
    expected_run_id: str
    status: str
    trace_token: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    end_observed: bool = False
    native_event_ownership: str = "not_established"


def select_fixture_run_window(log_text: str, expected_run_id: str) -> FixtureRunWindow:
    """Select one closed fixture log window, not native event ownership."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", expected_run_id):
        return FixtureRunWindow(expected_run_id, "invalid_expected_run_id")
    lines = log_text.splitlines()
    markers: list[tuple[int, dict[str, object]]] = []
    malformed: list[int] = []
    for index, line in enumerate(lines):
        if "DPFixtureRun " not in line:
            continue
        try:
            data = json.loads(line.split("DPFixtureRun ", 1)[1])
        except ValueError:
            malformed.append(index)
            continue
        if isinstance(data, dict):
            markers.append((index, data))
        else:
            malformed.append(index)
    bindings = [
        (index, item)
        for index, item in markers
        if item.get("event") == "bind" and item.get("run_id") == expected_run_id
    ]
    if len(bindings) != 1:
        status = "binding_missing" if not bindings else "binding_ambiguous"
        return FixtureRunWindow(expected_run_id, status)
    bind_index, binding = bindings[0]
    token = binding.get("trace_token")
    if not isinstance(token, str) or not token:
        return FixtureRunWindow(expected_run_id, "trace_token_missing")
    begins = [
        index
        for index, item in markers
        if item.get("trace_token") == token and item.get("event") == "begin"
    ]
    ends = [
        index
        for index, item in markers
        if item.get("trace_token") == token and item.get("event") == "end"
    ]
    if len(begins) == 1 and not ends and begins[0] < bind_index:
        # Retain a bounded partial window for diagnosis after process exit or
        # timeout. It is explicitly incomplete and is never a valid receipt.
        return FixtureRunWindow(
            expected_run_id, "end_missing", token, begins[0], len(lines) - 1
        )
    if len(begins) != 1 or len(ends) != 1:
        return FixtureRunWindow(expected_run_id, "boundary_incomplete_or_duplicate", token)
    begin, end = begins[0], ends[0]
    def closed_window(status: str) -> FixtureRunWindow:
        return FixtureRunWindow(expected_run_id, status, token, begin, end, end_observed=True)

    if not begin < bind_index < end:
        return closed_window("boundary_order_invalid")
    if any(begin <= index <= end for index in malformed):
        return closed_window("malformed_run_marker")
    if any(
        begin <= index <= end and item.get("trace_token") != token
        for index, item in markers
    ):
        return closed_window("overlapping_run_markers")
    for index, item in markers:
        other = item.get("trace_token")
        if index >= begin or item.get("event") != "begin" or other == token:
            continue
        if not any(
            index < other_index < begin
            and other_item.get("trace_token") == other
            and other_item.get("event") == "end"
            for other_index, other_item in markers
        ):
            return closed_window("earlier_run_not_closed")
    for line in lines[begin : end + 1]:
        if "DPFixtureLifecycle" in line and "run_id=" in line:
            activity_run = re.search(r"\brun_id=([^\s]+)", line)
            if activity_run is not None and activity_run.group(1) != expected_run_id:
                return closed_window("foreign_activity_overlap")
        if "DPFixturePhase " in line:
            try:
                phase = json.loads(line.split("DPFixturePhase ", 1)[1])
            except ValueError:
                return closed_window("malformed_phase_marker")
            if not isinstance(phase, dict) or phase.get("trace_token") != token:
                return closed_window("foreign_phase_marker")
    return closed_window("window_scoped")

# Language oracles for future method/Agent/JIT work, with no native Hook claim.
METHOD_SCENARIOS = {
    "method_identity": ("same_result_distinct_targets", "different_input_distinguishes",
                        "library_private_names", "top_static_instance", "top_level_library",
                        "receiver_call_counts"),
    "method_dispatch": ("virtual_interface_dynamic", "super_mixin_chain", "extension_static_receiver",
                        "extension_dynamic_rejected", "missing_method_shape", "missing_getter_shape"),
    "method_members": ("constructors_factory_redirect", "factory_rejection", "accessor_side_effects",
                       "operators", "callable_object", "const_identity"),
    "method_arguments": ("omitted_vs_null", "named_evaluation_order", "named_order_normalized",
                         "missing_required_rejected", "unknown_name_rejected", "arity_type_rejected",
                         "rejected_body_not_entered", "no_args_void"),
    "method_generics": ("class_method_type_parameters", "covariant_write_rejected",
                        "generic_bound_rejected", "instantiated_tearoff", "collection_covariance",
                        "nullable_instantiation"),
    "method_closures": ("captured_state_shared", "same_body_distinct_context", "tearoff_receiver_identity",
                       "tearoff_observes_mutation", "top_static_tearoffs", "closure_argument_rejected"),
    "method_values": ("null_bool_distinct", "large_signed_integer", "nan_and_signed_zero",
                      "object_identity", "record_shape", "record_reference"),
    "method_exceptions": ("rethrow_identity", "recursive_finally_order", "stacktrace_present",
                          "independent_next_call", "normal_call_after_unwind"),
    "method_callbacks": ("nested_callback_context", "sync_before_async_event", "captured_callback_lifetime",
                         "callback_error_identity", "callback_next_call"),
    "method_async": ("suspension_before_completion", "interleaved_continuations", "error_before_await",
                     "error_after_await", "zone_context_preserved"),
    "method_generators": ("sync_lazy", "sync_repeatable", "async_cancel_finally", "async_error_after_values",
                          "async_error_finally"),
    "method_isolates": ("static_state_isolated", "message_copy", "unsendable_rejected", "fresh_isolate_state"),
    "method_unchecked": ("bad_argument_rejected_before_body", "wide_receiver",
                         "this_receiver", "body_count"),
    "method_warmup": ("cold_hot_results", "receiver_switch_counts", "retained_closure_after_allocations",
                      "saved_tearoff_identity"),
    "method_late": ("uninitialized_reads_rejected", "mutable_reassignment",
                    "final_reassignment_rejected", "initializer_deferred",
                    "failed_initializer_retried", "failed_final_initializer_retried",
                    "initialized_final_preserved"),
    "method_null_safety": ("null_call_skips_arguments", "fallback_evaluation_order",
                            "null_cascade_skips_all", "cascade_receiver_once",
                            "null_assignment_getter_setter_order", "null_index_skips_argument",
                            "null_assertion_precedes_argument"),
    "method_patterns": ("enhanced_enum_members", "unknown_enum_name_rejected",
                         "extension_type_representation", "extension_type_dynamic_rejected",
                         "record_parallel_assignment", "record_destructure_type_check",
                         "list_rest_pattern", "map_shape_before_guard", "object_pattern_getters"),
    "method_function_types": ("parameter_contravariance", "return_covariance",
                               "incompatible_function_types_rejected",
                               "required_named_function_subtyping",
                               "future_or_value_and_future", "future_or_wrong_type_rejected",
                               "never_return_preserves_exception", "never_rejects_values"),
    "method_streams": ("pause_buffers_until_resume", "cancel_waits_for_cleanup",
                       "cancel_discards_pending_events", "broadcast_subscription_pause_isolated",
                       "broadcast_no_replay_and_cancel_isolated", "zone_uncaught_error_identity",
                       "zone_error_stack_and_context"),
    "method_typed_data": ("sublist_view_aliases_original", "byte_data_endianness",
                          "sublist_copy_independent", "view_bounds_and_alignment_rejected",
                          "integer_wrap_and_clamp", "transfer_copies_source_then_moves",
                          "sender_materialization_rejected", "receiver_materializes_once"),
    "method_ffi": ("static_callback_round_trip", "static_callback_exceptional_return",
                   "closure_callback_captures_state", "closure_callback_exceptional_return",
                   "callback_recovers_after_exception", "listener_is_asynchronous",
                   "listener_payload_delivered"),
    "method_weak": ("weak_live_target_identity", "unsupported_weak_targets_rejected",
                    "unsupported_finalizer_target_rejected", "unsupported_detach_key_rejected",
                    "reachable_owner_not_finalized", "explicit_close_releases_once"),
    "method_core_corners": ("big_int_radix_and_bit_operations",
                             "symbol_canonical_and_private_identity",
                             "expando_identity_and_removal",
                             "expando_special_keys_rejected",
                             "utf16_code_units_and_runes",
                             "regexp_named_groups_and_parse_errors",
                             "reified_type_objects_are_distinct"),
    "method_collections": ("fixed_and_growable_list_contracts",
                            "unmodifiable_list_view_tracks_source",
                            "iterable_is_lazy_and_repeatable",
                            "linked_map_duplicate_preserves_position",
                            "hash_set_deduplicates_equal_values",
                            "splay_tree_map_orders_by_comparator",
                            "iterator_detects_structural_mutation",
                            "mutable_hash_key_breaks_lookup_contract",
                            "unmodifiable_map_and_set_reject_writes"),
    "method_async_corners": ("sync_completer_tail_order",
                             "async_completer_defers_callbacks",
                             "future_sync_flattens_and_captures",
                             "future_wait_eager_error_and_cleanup",
                             "stream_multi_sync_and_cancel",
                             "stream_transformer_filters_and_closes"),
    "method_isolate_control": ("pause_capability_controls_delivery",
                                "on_exit_listener_receives_response",
                                "error_listener_receives_pair",
                                "kill_is_idempotent"),
    "method_ffi_memory": ("struct_create_uses_dart_memory",
                           "pointer_cast_and_element_arithmetic",
                           "typed_data_struct_byte_view",
                           "native_finalizer_attach_detach"),
    "method_conversion": ("json_round_trip_preserves_shapes",
                           "utf8_malformed_policy_is_explicit",
                           "base64_urlsafe_encoding",
                           "uri_decodes_query_and_path"),
}

# These selectors exercise real HookPlan subscriptions in the embedded fixture.
# Keep their contracts separate from the pure Dart method_* oracles.
@dataclass(frozen=True)
class AotExpectation:
    target: str
    mode: str = "live"
    observed: int = 2
    exceptions: int = 0
    controls: tuple[str, ...] = ()


# The order mirrors _Target in semantic_probe.dart and its native target_id.
AOT_SCENARIOS = {
    "aot_full": AotExpectation("Global.verifiedAbiInt64", "full", controls=("conflict_rejected",)),
    "aot_live": AotExpectation("StaticSubject.evaluate", controls=("abi_write_rejected", "artifact_miss")),
    "aot_artifact": AotExpectation("Global.verifiedAbiInt64", "artifact", controls=("stale_build_rejected",)),
    "aot_consumer": AotExpectation("Global.verifiedAbiInt64", "consumer"),
    "aot_constructor": AotExpectation("MethodMembers.MethodMembers.named"),
    "aot_factory": AotExpectation("MethodMembers.MethodMembers.checked", observed=3, exceptions=1),
    "aot_getter": AotExpectation("MethodMembers.get:value"),
    "aot_setter": AotExpectation("MethodMembers.set:value"),
    "aot_operator": AotExpectation("MethodMembers.+"),
    "aot_callable": AotExpectation("MethodMembers.call"),
    "aot_generic": AotExpectation("MethodGeneric.pair", observed=3),
    "aot_closure": AotExpectation("MethodSubject.evaluate", observed=3),
    "aot_returns": AotExpectation("Global.semanticCalculate", observed=4),
    "aot_exception": AotExpectation("Global.semanticThrow", "handlers", observed=8, exceptions=3, controls=("handlers_bound",)),
    "aot_recursive": AotExpectation("Global.semanticRecursive", observed=11, exceptions=6),
    "aot_nullable": AotExpectation("Global.semanticNullable"),
    "aot_record": AotExpectation("Global.semanticRecord"),
    "aot_late": AotExpectation("SemanticLate.initialize", exceptions=1),
}
# Framework hooks have a separate versioned contract. Older families prove
# channel behavior only; their Dart checks do not establish native hook coverage.
FRAMEWORK_BACK_LEGACY_CHECKS = (
    "start", "observer_policy", "update", "cancel", "commit", "rejected", "fallback", "cleanup",
)
FRAMEWORK_BACK_HOOK_CHECKS = (
    "baseline", "seed_type", "observe", "observed_calls", "relation_proofs",
    "rollback_passthrough", "install", "active_behavior", "per_call_counts", "unhook",
    "restored", "no_callbacks_after_unhook", "cleanup",
)


def framework_back_checks(flutter: str) -> tuple[str, ...] | None:
    if flutter in ("3.22.3", "3.24.0"):
        return FRAMEWORK_BACK_LEGACY_CHECKS
    if flutter == "3.44.1":
        return FRAMEWORK_BACK_HOOK_CHECKS
    return None


BEHAVIOR_SCENARIOS = {
    "receiver_dispatch": ("hook_plan", (
        "baseline", "seed_types", "observe", "observed_calls", "relation_proofs",
        "rollback_passthrough", "install", "receiver_types", "dynamic", "table", "override",
        "same_result", "negative_controls", "same_cid_generic_filter", "member_originals",
        "edges", "unhook", "type_error", "restored",
    )),
    "future_boundary": ("dart_semantics", (
        "plain_identity", "async_identity", "shared_result", "sync_throw", "async_error",
        "delayed_error", "vm_kind",
    )),
    "framework_back": ("flutter_framework", FRAMEWORK_BACK_LEGACY_CHECKS),
}
HOOK_PLAN_SCENARIOS = ("hook_plan", "hook_plan_async", "receiver_dispatch", *AOT_SCENARIOS)
NATIVE_RECEIVER_TYPE_CHECKS = (
    "baseline", "install", "original_results", "exact_callback_counts",
    "allocated_in_callback", "unhook", "restored", "no_callbacks_after_unhook",
)
NATIVE_RECEIVER_SUBTYPE_CHECKS = (
    "baseline", "install", "original_results", "exact_callback_counts",
    "allocated_in_callback", "unhook", "restored", "no_callbacks_after_unhook",
)
CALLER_DIRECT_RELATION_CHECKS = (
    "baseline", "discover", "install", "direct_results", "optimized_results",
    "unselected_results", "same_name_other_library", "per_call_counts", "original_count",
    "unhook", "restored", "no_callbacks_after_unhook",
)


RUNTIME_SCENARIOS = (
    "normal",
    *HOOK_PLAN_SCENARIOS,
    "receiver_native_type",
    "receiver_native_subtype",
    "caller_direct_relations",
    "future_boundary",
    "framework_back",
    "arguments_descriptor",
    "closure",
    "generic_closure",
    "generic_gc",
    "exception",
    "transition",
    "artifact_revalidate",
    "deferred_lifecycle",
    "multi_engine",
    "multi_isolate_group",
    "loader_lifecycle",
    "host_teardown",
    "changed_slotless_reject",
    *METHOD_SCENARIOS,
)
COMMON_RUNTIME_SCENARIOS = (
    "initialization",
    "layout_binding",
    "local_gate",
    "simple_facade",
    "p6_abi",
    "exception_bridge",
    "closure_receiver",
    "advanced_ordinary",
    "null_semantics",
    "bool_semantics",
    "live_vm_startup",
    "ordinary_aot",
    "late_shared",
)


def is_method_test(test: str) -> bool:
    return test == "method_all" or test in METHOD_SCENARIOS


def required_runtime_scenarios(test: str) -> tuple[str, ...]:
    if test == "all":
        return RUNTIME_SCENARIOS
    if test == "hook_plan":
        return ("hook_plan", "receiver_native_type", "receiver_native_subtype", "caller_direct_relations")
    return (test,)


def required_scenarios(test: str) -> tuple[str, ...]:
    if is_method_test(test):
        return tuple(METHOD_SCENARIOS) if test == "method_all" else (test,)
    requested = required_runtime_scenarios(test)
    return COMMON_RUNTIME_SCENARIOS + tuple(
        name for name in requested if name not in COMMON_RUNTIME_SCENARIOS
    )


APK_NATIVE_ENTRIES = (
    "lib/arm64-v8a/libapp.so",
    "lib/arm64-v8a/libapp.so-2.part.so",
    "lib/arm64-v8a/libflutter.so",
    "lib/arm64-v8a/libdartplant_fixture_bridge.so",
    "lib/arm64-v8a/libdartplant_lifecycle_fixture.so",
)
APK_BASE_NATIVE_ENTRIES = tuple(
    entry for entry in APK_NATIVE_ENTRIES if entry != "lib/arm64-v8a/libapp.so-2.part.so"
)
APK_DEFERRED_NATIVE_ENTRIES = ("lib/arm64-v8a/libapp.so-2.part.so",)


def _elf_machine(data: bytes, *, entry: str) -> int:
    if len(data) < 20 or data[:4] != b"\x7fELF":
        raise ValueError(f"{entry} is not an ELF file")
    if data[4] != 2:
        raise ValueError(f"{entry} is not ELF64")
    byte_order = "<" if data[5] == 1 else ">" if data[5] == 2 else None
    if byte_order is None:
        raise ValueError(f"{entry} has an unsupported ELF byte order")
    return struct.unpack_from(f"{byte_order}H", data, 18)[0]


def inspect_arm64_apk(
    apk: Path, deferred_apk: Path | None = None
) -> dict[str, object]:
    apk = apk.resolve()
    if not apk.is_file():
        raise FileNotFoundError(apk)
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    apk_entries = (
        APK_BASE_NATIVE_ENTRIES if deferred_apk is not None else APK_NATIVE_ENTRIES
    )
    archives = [(apk, apk_entries)]
    if deferred_apk is not None:
        deferred_apk = deferred_apk.resolve()
        if not deferred_apk.is_file():
            raise FileNotFoundError(deferred_apk)
        archives.append((deferred_apk, APK_DEFERRED_NATIVE_ENTRIES))

    machines: dict[str, int] = {}
    for archive_path, required_entries in archives:
        with zipfile.ZipFile(archive_path) as archive:
            names = set(archive.namelist())
            missing = [entry for entry in required_entries if entry not in names]
            if missing:
                raise ValueError(
                    f"APK is missing ARM64 native entries: {', '.join(missing)}"
                )
            machines.update(
                {
                    entry: _elf_machine(archive.read(entry), entry=entry)
                    for entry in required_entries
                }
            )
            forbidden_metadata = [
                name
                for name in names
                if "dartplant" in name.lower() and "metadata" in name.lower()
            ]
            if forbidden_metadata:
                raise ValueError(
                    "APK unexpectedly packages DartPlant runtime metadata: "
                    + ", ".join(sorted(forbidden_metadata))
                )

    non_arm64 = {
        entry: machine
        for entry, machine in machines.items()
        if machine != ELF_MACHINE_AARCH64
    }
    if non_arm64:
        raise ValueError(f"APK contains non-AArch64 native entries: {non_arm64}")

    result: dict[str, object] = {
        "apk": str(apk),
        "sha256": digest,
        "abi": ARM64_ABI,
        "elf_machine": "AArch64",
        "native_entries": list(APK_NATIVE_ENTRIES),
    }
    if deferred_apk is not None:
        result["deferred_apk"] = str(deferred_apk)
        result["deferred_sha256"] = hashlib.sha256(deferred_apk.read_bytes()).hexdigest()
    return result
