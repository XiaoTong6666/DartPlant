#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

try:
    from .capability_registry import mask as capability_mask
    from .capability_registry import required_event_capabilities
    from . import hook_plan_evidence as hook_plan
    from .common import (
        AOT_SCENARIOS,
        BEHAVIOR_SCENARIOS,
        HOOK_PLAN_SCENARIOS,
        METHOD_SCENARIOS,
        RUNTIME_SCENARIOS,
        FixtureRunWindow,
        framework_back_checks,
        select_fixture_run_window,
        is_method_test,
        required_scenarios,
    )
except ImportError:
    from capability_registry import mask as capability_mask
    from capability_registry import required_event_capabilities
    import hook_plan_evidence as hook_plan
    from common import (
        AOT_SCENARIOS,
        BEHAVIOR_SCENARIOS,
        HOOK_PLAN_SCENARIOS,
        METHOD_SCENARIOS,
        RUNTIME_SCENARIOS,
        FixtureRunWindow,
        framework_back_checks,
        select_fixture_run_window,
        is_method_test,
        required_scenarios,
    )


CI_PREFIX = "DARTPLANT_CI "
LEGACY_PROOFS = {
    "Source structural proof": (
        "result=pass stage=complete",
        "dart_core=1",
    ),
    "Flutter profile gate": ("DartPlant Flutter VM adapter profile gate: 1 count=3",),
    "FunctionType proofs": (
        "DartPlant FunctionType semantic probe: 1",
        "DartPlant FunctionType named semantic probe: 1",
    ),
    "Code entry family": ("entry-family instrumentedAdd mask=0xf",),
    "TypeArguments moving GC": (
        "parameter_relocated=1",
        "TypeArguments proof native summary enter=1 failures=0",
        "DartPlant app TypeArguments proof: 1 source=adb native=1",
        "require_relocation=1",
        "result_ok=1",
    ),
    "Exception unwind lifetime": (
        "exception callback phase-safe access exception=1 stacktrace=1 argument_rejected=1 "
        "raw_gp_rejected=1",
        "exception bridge lifetime probe enter=1 leave=0 unhook=1 idle=1 inactive=1 "
        "failures=0 shutdown=1 passed=1",
    ),
    "Live VM model": ("runtime live-vm lookup addInt ok", "model_ok=1"),
}


@dataclass(frozen=True)
class Check:
    name: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class FixtureCoverageReceipt:
    """Evidence about the selected fixture run, not about a function's coverage."""

    requested_scope: str
    runtime_tier: str
    required_scenarios: int
    verified_scenarios: int
    requested_scope_verified: bool
    full_scenario_set_verified: bool
    semantic_function_coverage: str = "not_established"
    required_dart_oracles: int = 0
    verified_dart_oracles: int = 0
    required_hook_plan_scenarios: int = 0
    verified_hook_plan_scenarios: int = 0
    unsupported_scenarios: int = 0
    requested_scope_accepted: bool = False


@dataclass(frozen=True)
class FixturePhaseReceipt:
    """Reports observable test-phase signals; never substitutes for a CI gate."""

    artifact_check_returned: bool | None
    artifact_event_observed: bool
    artifact_pass_event_observed: bool
    status: str


@dataclass(frozen=True)
class Analysis:
    flutter: str
    dart: str
    test: str
    runtime_tier: str
    checks: tuple[Check, ...]
    malformed_events: tuple[str, ...]
    crash_hits: tuple[str, ...]
    fixture_phase: FixturePhaseReceipt | None = None
    fixture_run: FixtureRunWindow | None = None
    mode: str = "unknown"
    android_api: str = "unknown"
    emulator: bool | None = None
    native_receipts: hook_plan.NativeReceipts | None = None
    scenario_receipts: dict[str, dict | None] | None = None
    aot_native: dict[str, list[str]] | None = None

    @property
    def hook_plan_coverage(self) -> dict:
        # Keep raw receipts even on failure. Only a complete, attributed run
        # can verify behavior, and only within the requested fixture scope.
        verified = self.fixture_coverage.requested_scope_accepted
        passed = {check.name for check in self.checks if check.passed}
        result = {}
        if self.native_receipts is not None:
            native = self.native_receipts
            result.update(asdict(native))
            result["hook_plan_scenario_passed"] = "Scenario hook_plan" in passed
            result["entry_pair"] = {
                name: ("unknown" if native.installed_targets is None else
                       "not_exercised" if native.installed_targets != targets else
                       "verified" if verified else "not_verified")
                for name, targets in (("same_address", 1), ("distinct_targets", 2))
            }
            for site in result["sites"].values():
                site["behavior_verified"] = verified
            result["eliminated_inline_boundary"] = "unsupported"
        if self.scenario_receipts:
            result["scenarios"] = {
                name: {
                    "receipt": receipt,
                    "native": (self.aot_native or {}).get(name),
                    "scenario_passed": f"Scenario {name}" in passed,
                    "behavior_verified": verified,
                }
                for name, receipt in self.scenario_receipts.items()
            }
            for name, case in result["scenarios"].items():
                if name in AOT_SCENARIOS:
                    case["target"] = hook_plan.target_receipt(name, case["native"] or [])
                    unsupported = hook_plan.aot_unsupported_receipt(
                        name, case["receipt"] or {}, case["native"] or [], self.flutter)
                    if unsupported:
                        case["verification_state"] = "unsupported"
                        case["unsupported"] = unsupported
                        case["behavior_verified"] = False

                elif name == "hook_plan_async":
                    case["tickets"] = hook_plan.ticket_receipts(case["native"] or [])
                elif name == "framework_back":
                    case["framework_hook"] = (hook_plan.framework_back_receipt(case["native"] or [])
                                              if self.flutter == "3.44.1" else None)
                    case["hook_scope"] = ((case["receipt"] or {}).get("hook_scope", "not_established")
                                          if self.flutter == "3.44.1" else "channel_behavior")
            result.update(hook_plan.path_coverage(result["scenarios"]))
        functions = hook_plan.function_coverage(result, verified)
        if functions:
            result["functions"] = functions
        return result

    @property
    def passed(self) -> bool:
        return all(check.passed for check in self.checks)

    @property
    def fixture_coverage(self) -> FixtureCoverageReceipt:
        required = required_scenarios(self.test)
        scenario_names = {f"Scenario {name}" for name in required}
        unsupported_names = {
            f"Scenario {name}" for name in required
            if hook_plan.aot_unsupported_receipt(
                name, (self.scenario_receipts or {}).get(name) or {},
                (self.aot_native or {}).get(name, []), self.flutter)
        }
        dart_names = {f"Scenario {name}" for name in METHOD_SCENARIOS}
        plan_names = {f"Scenario {name}" for name in HOOK_PLAN_SCENARIOS}
        if self.flutter == "3.44.1":
            plan_names.add("Scenario framework_back")
        passed_names = {
            check.name
            for check in self.checks
            if check.name in scenario_names and check.passed
        }
        suite_verified = any(
            check.name == "Suite completion" and check.passed for check in self.checks
        )
        scope_verified = (
            self.test in ("all", "method_all", *RUNTIME_SCENARIOS)
            and self.runtime_tier in ("native", "translated-smoke")
            and self.passed
            and suite_verified
            and passed_names == scenario_names
        )
        return FixtureCoverageReceipt(
            requested_scope=self.test,
            runtime_tier=self.runtime_tier,
            required_scenarios=len(scenario_names),
            verified_scenarios=len(passed_names - unsupported_names),
            requested_scope_verified=scope_verified and not unsupported_names,
            requested_scope_accepted=scope_verified,
            full_scenario_set_verified=scope_verified and self.test == "all" and not unsupported_names,
            required_dart_oracles=len(scenario_names & dart_names),
            verified_dart_oracles=len(passed_names & dart_names),
            required_hook_plan_scenarios=len(scenario_names & plan_names),
            verified_hook_plan_scenarios=len((passed_names - unsupported_names) & plan_names),
            unsupported_scenarios=len(passed_names & unsupported_names),
        )


def _hex(value: object) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value, 0)
    raise ValueError(f"not an integer/hex value: {value!r}")


def _int(value: object) -> int:
    if isinstance(value, bool):
        raise ValueError("boolean is not an integer here")
    return int(value)


def parse_events(log_text: str) -> tuple[list[dict[str, object]], list[str]]:
    def unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate event field")
        return result

    events: list[dict[str, object]] = []
    malformed: list[str] = []
    for line in log_text.splitlines():
        position = line.find(CI_PREFIX)
        if position < 0:
            continue
        payload = line[position + len(CI_PREFIX) :].strip()
        try:
            event = json.loads(payload, object_pairs_hook=unique_fields)
            if not isinstance(event, dict) or not isinstance(event.get("event"), str):
                raise ValueError("event payload must be a JSON object with an event name")
        except (json.JSONDecodeError, ValueError) as error:
            malformed.append(f"{error}: {payload}")
            continue
        events.append(event)
    return events, malformed


def _event_group(
    events: Iterable[dict[str, object]], event_name: str
) -> list[dict[str, object]]:
    return [event for event in events if event.get("event") == event_name]


def _capability_event_detail(event: dict[str, object]) -> str:
    return (
        f"capability={event.get('capability')} state={event.get('state')} "
        f"source_rows={event.get('source_rows')} "
        f"root_compatible={event.get('root_compatible')} "
        f"relational_passed={event.get('relational_passed')} "
        f"distinct_keys={event.get('distinct_keys')} "
        f"selected_rows={event.get('selected_rows')} "
        f"artifact_generation={event.get('artifact_generation')} "
        f"isolate_generation={event.get('isolate_generation')}"
    )


def _check_runtime(
    events: list[dict[str, object]], expected_flutter: str, expected_dart: str,
    expected_mode: str | None,
) -> Check:
    runtime = _event_group(events, "runtime")
    matching = [
        event
        for event in runtime
        if event.get("flutter") == expected_flutter
        and event.get("dart") == expected_dart
        and event.get("dart_runtime") == expected_dart
        and event.get("mode") in ("release", "profile", None)
        and (expected_mode is None or event.get("mode") == expected_mode)
        and event.get("abi") == "arm64-v8a"
        and event.get("dart_ffi_abi") == "android_arm64"
    ]
    mismatching = [event for event in runtime if event not in matching]
    consistent_mode = all(event.get("mode") == runtime[0].get("mode") for event in runtime)
    return Check(
        "Runtime provenance",
        bool(runtime) and len(matching) == len(runtime) and consistent_mode,
        f"events={len(runtime)} matching={len(matching)} mismatching={len(mismatching)} "
        f"expected={expected_flutter}/{expected_dart}/arm64-v8a/android_arm64 mode={expected_mode or 'any'}",
    )


def _check_device(metadata: dict[str, object], runtime_tier: str) -> Check:
    apk = metadata.get("apk")
    apk_ok = isinstance(apk, dict) and apk.get("abi") == "arm64-v8a" and apk.get(
        "elf_machine"
    ) == "AArch64"
    if runtime_tier == "native":
        guest_ok = metadata.get("guest_abi") == "arm64-v8a" and metadata.get(
            "guest_uname_m"
        ) == "aarch64"
        label = "Native ARM64 provenance"
    else:
        guest_ok = metadata.get("guest_abi") in {"x86_64", "arm64-v8a"} and metadata.get(
            "guest_uname_m"
        ) in {"x86_64", "aarch64"}
        label = "Translated smoke provenance"
    tier_matches = metadata.get("runtime_tier", runtime_tier) == runtime_tier
    passed = metadata.get("runner_state") == "suite_seen" and guest_ok and apk_ok and tier_matches
    runner_error = str(metadata.get("runner_error", "")).replace("\n", " ").strip()
    if len(runner_error) > 300:
        runner_error = runner_error[:297] + "..."
    error_detail = f" runner_error={runner_error}" if runner_error else ""
    return Check(
        label,
        passed,
        "runner_state={} guest={}/{} apk={} tier={}{}".format(
            metadata.get("runner_state"),
            metadata.get("guest_abi"),
            metadata.get("guest_uname_m"),
            "AArch64" if apk_ok else "invalid",
            metadata.get("runtime_tier", runtime_tier),
            error_detail,
        ),
    )


def _check_core_binding(events: list[dict[str, object]]) -> Check:
    bindings = _event_group(events, "core_binding")
    valid = []
    for event in bindings:
        try:
            valid.append(
                event.get("state") == "verified"
                and _int(event.get("candidate_count", 0)) >= 1
                and _int(event.get("passing_count", 0)) >= 1
                and _int(event.get("distinct_abis", 0)) == 1
            )
        except (TypeError, ValueError):
            valid.append(False)
    passed = bool(bindings) and all(valid)
    return Check(
        "Unique core ABI binding",
        passed,
        f"bindings={len(bindings)} verified={sum(valid)} distinct ABI must equal 1",
    )


def _select_lifecycle(
    events: list[dict[str, object]],
) -> tuple[Check, int | None, int | None]:
    lifecycle = _event_group(events, "artifact_lifecycle")
    valid_generations: list[int] = []
    valid_isolate_generations: list[int] = []
    invalid_details: list[str] = []
    for event in lifecycle:
        try:
            capabilities = _hex(event["capabilities"])
            required = _hex(event["required"])
            verified_before = _hex(event["verified_before"])
            verified_invalidated = _hex(event["verified_invalidated"])
            verified_revalidated = _hex(event["verified_revalidated"])
            failed_before = _hex(event["failed_before"])
            failed_revalidated = _hex(event["failed_revalidated"])
            expected_verified = capability_mask(verified_after_create=True)
            generation_before = _int(event["generation_before"])
            generation_quiesced = _int(event["generation_quiesced"])
            generation_invalidated = _int(event["generation_invalidated"])
            generation_revalidated = _int(event["generation_revalidated"])
            isolate_generation = _int(event["isolate_generation"])
            relational = (
                event.get("state") == "pass"
                and required == capability_mask(cold_required=True)
                and (capabilities & required) == required
                and verified_before == expected_verified
                and verified_revalidated == expected_verified
                and verified_invalidated == 0
                and failed_before == 0
                and failed_revalidated == 0
                and generation_before > 0
                and generation_quiesced == generation_before
                and generation_invalidated == generation_before + 1
                and generation_revalidated == generation_invalidated
                and isolate_generation > 0
                and _int(event["quiesce_status"]) == 0
                and _int(event["retire_status"]) == 0
                and _int(event["revalidation_status"]) == 0
            )
            if relational:
                valid_generations.append(generation_revalidated)
                valid_isolate_generations.append(isolate_generation)
            else:
                invalid_details.append(json.dumps(event, sort_keys=True))
        except (KeyError, TypeError, ValueError) as error:
            invalid_details.append(f"{error}: {event}")
    passed = bool(lifecycle) and len(valid_generations) == len(lifecycle)
    detail = (
        f"events={len(lifecycle)} valid={len(valid_generations)} "
        f"revalidated_generation={valid_generations[-1] if valid_generations else 'none'}"
    )
    if invalid_details:
        detail += f" invalid={invalid_details[0]}"
    return (
        Check("Artifact lifecycle", passed, detail),
        valid_generations[-1] if valid_generations else None,
        valid_isolate_generations[-1] if valid_isolate_generations else None,
    )


def _check_capabilities(
    events: list[dict[str, object]],
    generation: int | None,
    isolate_generation: int | None,
    expected_test: str,
) -> list[Check]:
    capability_events = _event_group(events, "capability")
    failure_states = {
        "predicate_failed",
        "ambiguous",
        "generation_stale",
        "dependency_mismatch",
    }
    failed_events = [event for event in capability_events if event.get("state") in failure_states]
    checks = [
        Check(
            "Capability failures",
            not failed_events,
            f"failed_events={len(failed_events)}"
            + (f" first={_capability_event_detail(failed_events[0])}" if failed_events else ""),
        )
    ]
    for capability in required_event_capabilities():
        if capability.diagnostic_name == "ActiveException" and expected_test not in {
            "all",
            "exception",
        }:
            continue
        if capability.diagnostic_name == "TypeArguments" and expected_test not in {
            "all",
            "generic_closure",
            "generic_gc",
        }:
            continue
        named = [
            event
            for event in capability_events
            if event.get("capability") == capability.diagnostic_name
        ]
        generation_matches = []
        for event in named:
            try:
                selected_rows = event.get("selected_rows")
                relational_passed = _int(event.get("relational_passed", -1))
                generation_matches.append(
                    _int(event.get("schema_version", 0)) >= 2
                    and event.get("state") == "verified"
                    and _hex(event.get("capability_bit", "0x0")) == capability.bit
                    and _hex(event.get("failed", "0x1")) == 0
                    and _int(event.get("source_rows", 0)) >= 1
                    and _int(event.get("root_compatible", 0)) >= relational_passed >= 1
                    and _int(event.get("distinct_keys", 0)) == 1
                    and isinstance(selected_rows, list)
                    and len(selected_rows) == relational_passed
                    and generation is not None
                    and _int(event.get("artifact_generation", -1)) == generation
                    and isolate_generation is not None
                    and _int(event.get("isolate_generation", -1)) == isolate_generation
                )
            except (TypeError, ValueError):
                generation_matches.append(False)
        checks.append(
            Check(
                f"Capability {capability.diagnostic_name}",
                any(generation_matches),
                f"events={len(named)} artifact_generation={generation} "
                f"isolate_generation={isolate_generation} matching={sum(generation_matches)}"
                + (f" last={_capability_event_detail(named[-1])}" if named else ""),
            )
        )
    return checks


def _behavior_passed(name: str, event: dict, native: list[str], flutter: str) -> bool:
    scope, checks = BEHAVIOR_SCENARIOS[name]
    fields = {"event", "name", "state", "scope", "checks"}
    expected = []
    if name == "framework_back":
        checks = framework_back_checks(flutter)
        if checks is None:
            return False
        if flutter == "3.44.1":
            return hook_plan.framework_back_passed(event, native)
        if event.get("observer_policy") != "first":
            return False
        fields.add("observer_policy")
    elif name == "future_boundary":
        expected = ["op=63 step=0 pass=1"]
    elif name == "receiver_dispatch":
        fields.update(("relation_scope", "abi_source", "complete_target_set"))
        if (event.get("relation_scope") != "observed_exact_receiver"
                or event.get("abi_source") != "artifact_assisted"
                or event.get("complete_target_set") is not False
                or not hook_plan.dispatch_target_set_passed(native)):
            return False
        expected = native
    proof = event.get("checks")
    return (set(event) == fields and event.get("scope") == scope and native == expected
            and isinstance(proof, dict) and set(proof) == set(checks)
            and all(value is True for value in proof.values()))


def _check_scenarios(
    events: list[dict[str, object]], expected_test: str, plan_receipts: hook_plan.NativeReceipts | None,
    aot_native: dict[str, list[str]], expected_flutter: str,
) -> list[Check]:
    scenarios = _event_group(events, "scenario")
    checks: list[Check] = []
    required = required_scenarios(expected_test)
    for name in required:
        named = [event for event in scenarios if event.get("name") == name]
        def scenario_receipt(event: dict[str, object]) -> bool:
            if name in METHOD_SCENARIOS:
                proof = event.get("checks")
                return (len(named) == 1 and event.get("scope") == "dart_semantics"
                        and "error" not in event and isinstance(proof, dict)
                        and set(proof) == set(METHOD_SCENARIOS[name])
                        and all(value is True for value in proof.values()))
            if name in BEHAVIOR_SCENARIOS:
                return len(named) == 1 and _behavior_passed(name, event, aot_native.get(name, []), expected_flutter)
            if name == "receiver_native_type":
                return (len(named) == 1
                        and hook_plan.receiver_native_type_passed(event, aot_native.get(name, [])))
            if name == "receiver_native_subtype":
                return (len(named) == 1
                        and hook_plan.receiver_native_subtype_passed(event, aot_native.get(name, [])))
            if name == "caller_direct_relations":
                return (len(named) == 1
                        and hook_plan.caller_direct_relations_passed(event, aot_native.get(name, [])))
            if name in HOOK_PLAN_SCENARIOS and (len(named) != 1 or "error" in event):
                return False
            if name in AOT_SCENARIOS:
                return hook_plan.aot_passed(name, event, aot_native.get(name, []), expected_flutter)
            if name == "hook_plan_async":
                return hook_plan.async_passed(event, aot_native.get(name, []))
            if name == "hook_plan":
                if plan_receipts is None or not plan_receipts.matches(event):
                    return False
                results = ("baseline", "library_identity", "after_rollback",
                           "rollback_passthrough", "entry_only_coverage", "original_results",
                           "observer_results", "restored")
                probes = ("prepare", "rollback", "inactive_recovery_handle", "rollback_retry",
                          "install", "exact_callback_counts",
                          "remove_primary", "remove_observer", "no_callbacks_after_unhook",
                          "positive_prepare", "positive_callbacks", "positive_unhook")
                positive_results = ("positive_results", "positive_no_callbacks_after_unhook",
                                    "member_baseline", "member_install", "member_calls",
                                    "member_unhook", "member_restored", "suspendable_rewritten", "cooperative_lifecycle",
                                    "entry_pair_calls", "entry_pair_restored")
                counts = {"leaf_calls": 32, "inline_entry_calls": 0}
                return all(event.get(key) is True for key in results) and all(
                    event.get(key) is True for key in positive_results
                ) and all(
                    type(event.get(key)) is int and event[key] == 1 for key in probes
                ) and all(
                    type(event.get(key)) is int and event[key] == value
                    for key, value in counts.items()
                )
            if name == "loader_lifecycle":
                native = _event_group(events, "loader_lifecycle")
                return event.get("receipt") == 255 and bool(native) and all(
                    item.get("state") == "pass" and item.get("receipt") == 255
                    and item.get("binding_a_unhooks") == 2
                    and item.get("binding_b_unhooks") == 0
                    and item.get("safe_to_close") == 1
                    and item.get("dart_owner_bound") is False for item in native
                )
            if name == "host_teardown":
                return (event.get("prepared") is True and event.get("groups_drained") == 3
                        and event.get("engines_remaining") == 0 and event.get("cleanup_status") == 0)
            if name == "multi_isolate_group":
                proof = event.get("checks")
                required_proofs = {
                    *(f"owner_{label}" for label in range(4, 8)),
                    *(f"retired_{label}" for label in range(4, 8)),
                    "three_live_groups", "distinct_epochs", "incompatible_handle",
                    "invalid_retire_rejected", "duplicate_start_rejected", "survivor_c",
                    "fresh_b", "c_reactivation", "fresh_c", "a_survives", "root_only",
                    "engines_destroyed",
                }
                return isinstance(proof, dict) and all(proof.get(key) is True for key in required_proofs)
            return True
        passed = bool(named) and all(
            (event.get("state") == "pass" or
             (name in AOT_SCENARIOS and event.get("state") == "unsupported"))
            and scenario_receipt(event) for event in named
        )
        detail = f"events={len(named)} states={[event.get('state') for event in named]}"
        if name in AOT_SCENARIOS and len(named) == 1:
            case = named[0]
            detail += (f" mode={case.get('mode')} observed={case.get('observed')} "
                       f"leaves={case.get('leaves')} exceptions={case.get('exceptions')}")
            if name == "aot_returns":
                detail += f" source_branch_identity={case.get('source_branch_identity')}"
        if not passed and (name in HOOK_PLAN_SCENARIOS or name in BEHAVIOR_SCENARIOS
                           or name in ("receiver_native_type", "receiver_native_subtype", "caller_direct_relations")):
            if named:
                detail += f" receipt={json.dumps(named[0], sort_keys=True)}"
            if name == "hook_plan" and plan_receipts:
                detail += f" relations={plan_receipts.relation_rows}"
            else:
                detail += f" native={aot_native.get(name, [])}"
        checks.append(Check(f"Scenario {name}", passed, detail))
    suites = _event_group(events, "suite")
    checks.append(
        Check(
            "Suite completion",
            len(suites) == 1
            and suites[0].get("state") == "pass"
            and suites[0].get("test") == expected_test
            and (not is_method_test(expected_test) or suites[0].get("scope") == "dart_semantics"),
            f"events={len(suites)}",
        )
    )
    return checks


def _check_generic_gc(events: list[dict[str, object]]) -> Check:
    gc_events = [
        event
        for event in _event_group(events, "type_arguments")
        if event.get("require_relocation") is True
    ]
    valid: list[tuple[str, str, int]] = []
    for event in gc_events:
        try:
            before = str(event["parameter_before"])
            after = str(event["parameter_after"])
            calls = _int(event["dart_api_calls"])
            if (
                event.get("state") == "pass"
                and event.get("parameter_relocated") is True
                and before != after
                and calls > 0
            ):
                valid.append((before, after, calls))
        except (KeyError, TypeError, ValueError):
            continue
    detail = "missing structured moving-GC proof"
    if valid:
        before, after, calls = valid[-1]
        detail = f"parameter {before} -> {after}; dart_api_calls={calls}; value preserved by scenario"
    return Check("Generic closure GC relocation", bool(valid), detail)


def _check_legacy_proofs(log_text: str, expected_test: str) -> list[Check]:
    checks: list[Check] = []
    for name, markers in LEGACY_PROOFS.items():
        if name == "TypeArguments moving GC" and expected_test not in {"all", "generic_gc"}:
            continue
        if name == "Exception unwind lifetime" and expected_test not in {"all", "exception"}:
            continue
        missing = [marker for marker in markers if marker not in log_text]
        checks.append(
            Check(
                name,
                not missing,
                "all required markers present" if not missing else f"missing={missing}",
            )
        )
    return checks


def _check_code_identity_semantics(log_text: str) -> Check:
    # The public resolver intentionally projects the currently active runtime
    # owner. Once the multi-engine proof activates a foreign Engine, a later
    # instrumentedAdd probe may resolve that foreign owner's Method/Code while
    # the original A physical hook and listener remain valid. Code-identity
    # semantics for the root producer must therefore be gated on evidence from
    # before the first multi-owner activation, not on the last probe globally.
    def fields(line: str) -> set[str]:
        # Match whole key=value tokens and reject duplicate keys.
        tokens = {}
        for token in line.split():
            key, sep, _ = token.partition("=")
            if sep:
                tokens[key] = token if key not in tokens else ""
        return set(tokens.values())

    scope = log_text.partition('"event":"multi_owner_activate"')[0]
    scope = scope.partition('"event":"fixture_cleanup"')[0]
    _, found, section = scope.rpartition("producer code-identity policy verified ")
    if not found:
        return Check("Code identity semantics", False, "missing producer code-identity policy")
    producer_line, _, following = section.partition("\n")
    producer = fields(producer_line)
    common_probe = (
        "enter=5",
        "leave=5",
        "live_ok=5",
        "live_failed=0",
        "lookup_ok=1",
        "model_ok=1",
        "policy_ok=1",
        "result=115",
        "expected=115",
    )
    if "mode=no-dedup-unique" in producer:
        producer_markers = (
            "instrumented_aliases=1",
            "add_int_aliases=1",
        )
        probe_markers = common_probe + (
            "mode=no-dedup-unique",
            "second_listener_enter=0",
            "ambiguous_identity=0",
            "second_listener_identity=0",
        )
        mode = "no-dedup-unique"
    elif "mode=dedup-shared" in producer:
        producer_markers = (
            "instrumented_aliases=2",
            "add_int_aliases=2",
        )
        probe_markers = common_probe + (
            "mode=dedup-shared",
            "second_listener_enter=5",
            "ambiguous_identity=1",
            "second_listener_identity=1",
        )
        mode = "dedup-shared"
    else:
        return Check(
            "Code identity semantics",
            False,
            f"unknown producer mode: {producer_line.strip()}",
        )

    for line in reversed(following.splitlines()):
        if "instrumentedAdd probe " in line and f"mode={mode}" in line.split():
            probe = fields(line)
            break
    else:
        return Check(
            "Code identity semantics",
            False,
            f"mode={mode} missing matching instrumentedAdd probe",
        )

    missing_producer = [marker for marker in producer_markers if marker not in producer]
    missing_probe = [marker for marker in probe_markers if marker not in probe]
    passed = not missing_producer and not missing_probe
    detail = f"mode={mode} producer/probe evidence verified"
    if not passed:
        detail = f"mode={mode} producer_missing={missing_producer} probe_missing={missing_probe}"
    return Check("Code identity semantics", passed, detail)


_THREADTIME_PID_RE = re.compile(
    r"^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\s+(\d+)\s+(\d+)\s+[VDIWEFAS]\s+"
)


def _crash_hits(log_text: str, metadata: dict[str, object]) -> list[str]:
    lines = log_text.splitlines()
    package = str(metadata.get("package", ""))
    pid_tokens = str(metadata.get("pid", "")).split()
    pid = pid_tokens[0] if pid_tokens else ""
    markers = (
        "Fatal signal",
        "FATAL EXCEPTION",
        "Abort message:",
        "SIGSEGV",
        "SIGABRT",
        "SIGBUS",
        "SIGILL",
        "Check failed:",
        "Assertion failed",
        "stack corruption",
        "double free",
        "use-after-free",
    )
    hits: list[str] = []
    pid_re = re.compile(rf"\b{re.escape(pid)}\b") if pid else None
    for line in lines:
        if not any(marker in line for marker in markers):
            continue

        # Logcat is a system-wide stream. Do not associate an unrelated fatal
        # record with the fixture merely because fixture output happened to be
        # interleaved a few lines away. Prefer the emitting PID from threadtime
        # format; for crash/tombstone records without that provenance, require
        # the fixture package or PID on the fatal line itself.
        source_match = _THREADTIME_PID_RE.match(line)
        source_pid = source_match.group(1) if source_match else ""
        if source_pid:
            if pid and source_pid == pid:
                hits.append(line.strip())
            elif package and package in line:
                hits.append(line.strip())
            continue

        if (package and package in line) or (pid_re is not None and pid_re.search(line)):
            hits.append(line.strip())
    return hits


def _fixture_phase_receipt(
    log_text: str, events: list[dict[str, object]]
) -> FixturePhaseReceipt | None:
    observed = []
    for line in log_text.splitlines():
        if "DPFixturePhase " not in line:
            continue
        try:
            phase = json.loads(line.split("DPFixturePhase ", 1)[1])
        except ValueError:
            continue
        if isinstance(phase, dict):
            observed.append(phase)
    if not observed:
        return None
    returns = [phase.get("ok") for phase in observed if phase.get("phase") == "artifact_check_return"]
    returned = returns[0] if len(returns) == 1 and isinstance(returns[0], bool) else None
    lifecycle_events = [event for event in events if event.get("event") == "artifact_lifecycle"]
    pass_observed = any(event.get("state") == "pass" for event in lifecycle_events)
    if returned is None:
        status = "return_not_unambiguously_observed"
    elif returned:
        status = "success_with_pass_event" if pass_observed else "success_without_pass_event"
    else:
        status = "failure_with_pass_event" if pass_observed else "failure_without_pass_event"
    return FixturePhaseReceipt(returned, bool(lifecycle_events), pass_observed, status)


def analyze(
    log_text: str,
    metadata: dict[str, object],
    *,
    expected_flutter: str,
    expected_dart: str,
    expected_test: str = "all",
    expected_mode: str | None = None,
    runtime_tier: str = "native",
) -> Analysis:
    fixture_run = None
    if "fixture_run_id" in metadata:
        requested = metadata["fixture_run_id"]
        fixture_run = select_fixture_run_window(
            log_text, requested if isinstance(requested, str) else ""
        )
        # Even an ambiguous window is useful for diagnostics, but must never
        # borrow evidence from another run to make its checks look successful.
        if (
            fixture_run.start_line is not None
            and fixture_run.end_line is not None
            and fixture_run.start_line < fixture_run.end_line
        ):
            log_text = (
                "\n".join(
                    log_text.splitlines()[fixture_run.start_line : fixture_run.end_line + 1]
                )
                + "\n"
            )
    # With a system-wide capture another process cannot provide missing evidence.
    pid = str(metadata.get("pid") or "").split()
    evidence_log = "\n".join(
        line for line in log_text.splitlines()
        if not pid or not (source := _THREADTIME_PID_RE.match(line)) or source[1] == pid[0]
    )
    events, malformed = parse_events(evidence_log)
    runtime = _event_group(events, "runtime")
    mode = runtime[0].get("mode") if runtime else None
    if mode not in ("release", "profile") or any(event.get("mode") != mode for event in runtime):
        mode = "unknown"
    required = required_scenarios(expected_test)
    native = hook_plan.native_receipts(evidence_log) if "hook_plan" in required else None
    aot_native = hook_plan.aot_native_receipts(evidence_log)
    receipts = {}
    for name in required:
        if (name in BEHAVIOR_SCENARIOS or name in AOT_SCENARIOS
                or name in ("hook_plan_async", "receiver_native_type", "receiver_native_subtype", "caller_direct_relations")):
            matches = [event for event in events if event["event"] == "scenario" and event.get("name") == name]
            receipts[name] = matches[0] if len(matches) == 1 else None
    fixture_phase = _fixture_phase_receipt(evidence_log, events)
    checks: list[Check] = [
        Check(
            "Structured event syntax",
            not malformed,
            f"events={len(events)} malformed={len(malformed)}",
        ),
        _check_device(metadata, runtime_tier),
        _check_runtime(events, expected_flutter, expected_dart, expected_mode),
    ]
    if not is_method_test(expected_test):
        checks.append(_check_core_binding(events))
    if fixture_run is not None:
        checks.append(
            Check(
                "Fixture run attribution",
                fixture_run.status == "window_scoped",
                fixture_run.status,
            )
        )
    if metadata.get("host_exit_required") is True:
        checks.append(Check("Fixture host exit", metadata.get("host_exit_observed") is True,
                            "normal Activity/Engine exit observed for the requested run"))
    if runtime_tier == "native" and not is_method_test(expected_test):
        lifecycle_check, generation, isolate_generation = _select_lifecycle(events)
        checks.append(lifecycle_check)
        checks.extend(_check_capabilities(events, generation, isolate_generation, expected_test))
        if expected_test in {"all", "generic_gc"}:
            checks.append(_check_generic_gc(events))
        checks.extend(_check_legacy_proofs(evidence_log, expected_test))
        checks.append(_check_code_identity_semantics(evidence_log))
    checks.extend(_check_scenarios(events, expected_test, native, aot_native, expected_flutter))
    crash_hits = _crash_hits(log_text, metadata)
    checks.append(
        Check(
            "Crash/anomaly scan",
            not crash_hits,
            "no process-scoped fatal markers" if not crash_hits else crash_hits[0],
        )
    )
    return Analysis(
        flutter=expected_flutter,
        dart=expected_dart,
        test=expected_test,
        runtime_tier=runtime_tier,
        checks=tuple(checks),
        malformed_events=tuple(malformed),
        crash_hits=tuple(crash_hits),
        fixture_phase=fixture_phase,
        fixture_run=fixture_run,
        mode=mode,
        android_api=str(metadata.get("android_api", "unknown")),
        emulator={"0": False, "1": True}.get(str(metadata.get("guest_qemu"))),
        native_receipts=native,
        scenario_receipts=receipts,
        aot_native=aot_native,
    )


def _write_json(path: Path, analysis: Analysis) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "flutter": analysis.flutter,
        "dart": analysis.dart,
        "test": analysis.test,
        "runtime_tier": analysis.runtime_tier,
        "mode": analysis.mode,
        "android_api": analysis.android_api,
        "emulator": analysis.emulator,
        "hook_plan_coverage": analysis.hook_plan_coverage,
        "result": "PASS" if analysis.passed else "FAIL",
        "fixture_coverage": asdict(analysis.fixture_coverage),
        "checks": [asdict(check) for check in analysis.checks],
        "malformed_events": list(analysis.malformed_events),
        "crash_hits": list(analysis.crash_hits),
    }
    if analysis.fixture_phase is not None:
        payload["fixture_phase"] = asdict(analysis.fixture_phase)
    if analysis.fixture_run is not None:
        payload["fixture_run"] = asdict(analysis.fixture_run)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _markdown(analysis: Analysis) -> str:
    receipt = analysis.fixture_coverage
    tier_label = (
        "native ARM64" if analysis.runtime_tier == "native" else "translated ARM smoke"
    )
    lines = [
        f"## DartPlant {tier_label} — Flutter {analysis.flutter} / Dart {analysis.dart} "
        f"({analysis.mode}, API {analysis.android_api})",
        "",
        "| Check | Result | Detail |",
        "| --- | --- | --- |",
    ]
    for check in analysis.checks:
        detail = check.detail.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {check.name} | {'PASS' if check.passed else 'FAIL'} | {detail} |")
    lines.extend(
        [
            "",
            f"**RESULT: {'PASS' if analysis.passed else 'FAIL'}**",
            "",
            (
                f"Fixture scope: {receipt.requested_scope}; "
                f"verified scenarios: {receipt.verified_scenarios}/"
                f"{receipt.required_scenarios}; unsupported scenarios: {receipt.unsupported_scenarios}; "
                f"requested scope accepted by policy: "
                f"{'yes' if receipt.requested_scope_accepted else 'no'}; "
                f"full scenario set for this run verified: "
                f"{'yes' if receipt.full_scenario_set_verified else 'no'}."
            ),
            f"Pure Dart oracles passed {receipt.verified_dart_oracles}/{receipt.required_dart_oracles}. "
            f"Embedded HookPlan scenarios passed {receipt.verified_hook_plan_scenarios}/"
            f"{receipt.required_hook_plan_scenarios}.",
            "Semantic function coverage: not established by this fixture report.",
            "",
        ]
    )
    coverage = analysis.hook_plan_coverage
    if coverage.get("functions"):
        lines.extend(["### Function evidence by subscription", "",
                      "Partial means the named checks passed within this run. "
                      "Unlisted dimensions remain unknown. The caller graph, override set, "
                      "source branches and eliminated boundaries remain open.", "",
                      "| Function | Scenario | Verdict | Verified scope |",
                      "| --- | --- | --- | --- |"])
        for function, subscriptions in coverage["functions"].items():
            for name, item in subscriptions.items():
                claims = ", ".join(item["evidence"][dim] for dim in item["verified"])
                lines.append(f"| {function} | {name} | {item['verdict']} | {claims or '—'} |")
        lines.append("")
    behaviors = {name: case for name, case in coverage.get("scenarios", {}).items()
                 if name in BEHAVIOR_SCENARIOS}
    if behaviors:
        lines.extend(["### Receiver, Future and framework behavior", "",
                      "| Scenario | Scope | Observer policy | Hook scope | Async scope | Behavior verified |",
                      "| --- | --- | --- | --- | --- | --- |"])
        for name, case in behaviors.items():
            scope, _ = BEHAVIOR_SCENARIOS[name]
            policy = (case["receipt"] or {}).get("observer_policy", "–")
            hook_scope = case.get("hook_scope", "–")
            async_scope = (case["receipt"] or {}).get("async_scope", "–")
            lines.append(f"| {name} | {scope} | {policy} | {hook_scope} | {async_scope} | {case['behavior_verified']} |")
        lines.append("")
    unsupported_cases = {name: case["unsupported"]
                         for name, case in coverage.get("scenarios", {}).items()
                         if case.get("verification_state") == "unsupported"}
    if unsupported_cases:
        lines.extend(["### Unsupported native capabilities", "",
                      "Accepted capability absence is not behavior verification. No hook or compiler fallback ran.", "",
                      "| Scenario | State | Reason | Dart | Native profile |",
                      "| --- | --- | --- | --- | --- |"])
        for name, unsupported in unsupported_cases.items():
            lines.append(f"| {name} | unsupported | {unsupported['reason']} | "
                         f"{unsupported['dart_version']} | {unsupported['native_profile_version']} |")
        lines.append("")
    targets = {name: case["target"] for name, case in coverage.get("scenarios", {}).items()
               if "target" in case}
    if targets:
        lines.extend([
            "### Physical observations retained after unhook", "",
            "| Scenario | Entries | Leaves | Unwinds | Physical returns | RET sites hit/known | Caller PCs |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ])
        for name, target in targets.items():
            if not target:
                lines.append(f"| {name} | unknown | unknown | unknown | unknown | unknown | unknown |")
                continue
            lines.append(f"| {name} | {target['entries']} | {target['leaves']} | {target['unwinds']} "
                         f"| {target['physical_returns']} | {target['observed_returns']}/{target['return_sites']} "
                         f"| {target['observed_callers']} |")
        lines.append("")
    if "p1_a" in coverage:
        lines.extend([
            "### P1-A · Return and exception behavior", "",
            "| Scenario | Behavior | Result |", "| --- | --- | --- |",
        ])
        for scenario, paths in coverage["p1_a"].items():
            for behavior, status in paths.items():
                lines.append(f"| {scenario} | {behavior} | {status} |")
        lines.append("")
    if "p1_b" in coverage:
        levels = coverage["p1_b"]
        tickets = coverage["scenarios"]["hook_plan_async"]["tickets"]
        if tickets:
            lines.extend(["### Cooperative ticket observations retained after unhook", "",
                          "| Ticket | Member | Suspend/resume/complete/error/cancel | Transforms | State |",
                          "| --- | --- | --- | --- | --- |"])
            for ticket in tickets:
                events = "/".join(map(str, ticket["events"]))
                state = "terminal" if ticket["terminal"] else "suspended at unhook"
                lines.append(f"| {ticket['ticket']} | {ticket['member']} | {events} "
                             f"| {ticket['transformed']} | {state} |")
            lines.append("")
        lines.extend([
            "### P1-B · Async behavior", "",
            "| Level | Behavior | Result |", "| --- | --- | --- |",
        ])
        for level, description in hook_plan.ASYNC_LEVELS.items():
            lines.append(f"| {level} | {description} | {levels[level]} |")
        lines.extend(["", "| Dart control | Result |", "| --- | --- |"])
        for control, status in levels["dart_controls"].items():
            lines.append(f"| {control} | {status} |")
        lines.append("")
    if analysis.native_receipts is not None:
        pair = coverage["entry_pair"]
        lines.extend([
            "### EntryPair.take",
            "",
            "| Same address | Two targets | Default callbacks | Unchecked callbacks | Leaves |",
            "| --- | --- | --- | --- | --- |",
            f"| {pair['same_address']} | {pair['distinct_targets']} | {coverage['normal']} "
            f"| {coverage['unchecked']} | {coverage['leaves']} |",
            "",
            "### Caller and dispatch observations",
            "",
            "| Site | Entry source | Relation | Installed | Observed | Installed after unhook | Behavior verified |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ])
        for name, _ in hook_plan.SITES:
            site = coverage["sites"].get(name)
            mask = coverage["relation_evidence"].get(name, 0)
            source = {2: "live", 4: "artifact", 6: "live + artifact"}.get(mask & 6, "unknown")
            relation = {0x80: "direct", 0x180: "inline leaf", 0x200: "dispatch filter"}.get(
                mask & 0x380, "unknown"
            )
            if site is None:
                lines.append(f"| {name} | {source} | {relation} | unknown | unknown | unknown | False |")
            else:
                lines.append(
                    f"| {name} | {source} | {relation} | {site['installed']} | {site['observed']} | "
                    f"{site['installed_after_unhook']} | {site['behavior_verified']} |"
                )
        lines.extend([
            "",
            "| Site | Caller and inline frames | Depth | Hits |",
            "| --- | --- | --- | --- |",
        ])
        for name, row in coverage["caller_frames"].items():
            lines.append(f"| {name} | {' → '.join(row['frames'])} | {row['depth']} | {row['hits']} |")
        lines.extend([
            "",
            "The inline leaf witnesses a surviving call. "
            "The compiler-eliminated wrapper boundary remains unsupported.",
            "",
        ])
    if analysis.fixture_phase is not None:
        lines.extend(
            [
                f"Fixture artifact phase observation: {analysis.fixture_phase.status}.",
                "This diagnostic does not replace the artifact lifecycle gate.",
                "",
            ]
        )
    if analysis.fixture_run is not None:
        lines.extend(
            [
                f"Fixture run window: {analysis.fixture_run.status}.",
                "A scoped log window does not establish native event ownership.",
                "",
            ]
        )
    return "\n".join(lines)


def _write_junit(path: Path, analysis: Analysis) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    failures = sum(not check.passed for check in analysis.checks)
    suite = ET.Element(
        "testsuite",
        {
            "name": f"DartPlant Flutter {analysis.flutter} / Dart {analysis.dart}",
            "tests": str(len(analysis.checks)),
            "failures": str(failures),
        },
    )
    for check in analysis.checks:
        case = ET.SubElement(suite, "testcase", {"name": check.name})
        if not check.passed:
            failure = ET.SubElement(case, "failure", {"message": check.detail[:500]})
            failure.text = check.detail
    tree = ET.ElementTree(suite)
    ET.indent(tree, space="  ")
    tree.write(path, encoding="utf-8", xml_declaration=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Gate a DartPlant Flutter runtime from structured and raw logcat evidence"
    )
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--flutter", required=True)
    parser.add_argument("--dart", required=True)
    parser.add_argument("--mode", choices=("release", "profile"))
    parser.add_argument("--test", default="all", choices=("all", "method_all", *RUNTIME_SCENARIOS))
    parser.add_argument(
        "--runtime-tier", default="native", choices=("native", "translated-smoke")
    )
    parser.add_argument("--report-json", type=Path, required=True)
    parser.add_argument("--summary-md", type=Path, required=True)
    parser.add_argument("--junit", type=Path, required=True)
    args = parser.parse_args()

    log_text = args.log.read_text(errors="replace")
    metadata = json.loads(args.metadata.read_text())
    if not isinstance(metadata, dict):
        raise ValueError("runner metadata must be a JSON object")
    analysis = analyze(
        log_text,
        metadata,
        expected_flutter=args.flutter,
        expected_dart=args.dart,
        expected_mode=args.mode,
        expected_test=args.test,
        runtime_tier=args.runtime_tier,
    )
    _write_json(args.report_json, analysis)
    summary = _markdown(analysis)
    args.summary_md.parent.mkdir(parents=True, exist_ok=True)
    args.summary_md.write_text(summary)
    _write_junit(args.junit, analysis)
    sys.stdout.write(summary)
    return 0 if analysis.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
