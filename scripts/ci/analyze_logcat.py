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
    from .common import (
        METHOD_SCENARIOS,
        RUNTIME_SCENARIOS,
        FixtureRunWindow,
        select_fixture_run_window,
        is_method_test,
        required_scenarios,
    )
except ImportError:
    from capability_registry import mask as capability_mask
    from capability_registry import required_event_capabilities
    from common import (
        METHOD_SCENARIOS,
        RUNTIME_SCENARIOS,
        FixtureRunWindow,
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

    @property
    def passed(self) -> bool:
        return all(check.passed for check in self.checks)

    @property
    def fixture_coverage(self) -> FixtureCoverageReceipt:
        required = required_scenarios(self.test)
        scenario_names = {f"Scenario {name}" for name in required}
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
            verified_scenarios=len(passed_names),
            requested_scope_verified=scope_verified,
            full_scenario_set_verified=scope_verified and self.test == "all",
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
    events: list[dict[str, object]] = []
    malformed: list[str] = []
    for line in log_text.splitlines():
        position = line.find(CI_PREFIX)
        if position < 0:
            continue
        payload = line[position + len(CI_PREFIX) :].strip()
        try:
            event = json.loads(payload)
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
    events: list[dict[str, object]], expected_flutter: str, expected_dart: str
) -> Check:
    runtime = _event_group(events, "runtime")
    matching = [
        event
        for event in runtime
        if event.get("flutter") == expected_flutter
        and event.get("dart") == expected_dart
        and event.get("dart_runtime") == expected_dart
        and event.get("abi") == "arm64-v8a"
        and event.get("dart_ffi_abi") == "android_arm64"
    ]
    mismatching = [event for event in runtime if event not in matching]
    return Check(
        "Runtime provenance",
        bool(runtime) and len(matching) == len(runtime),
        f"events={len(runtime)} matching={len(matching)} mismatching={len(mismatching)} "
        f"expected={expected_flutter}/{expected_dart}/arm64-v8a/android_arm64",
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
    passed = metadata.get("runner_state") == "suite_seen" and guest_ok and apk_ok
    runner_error = str(metadata.get("runner_error", "")).replace("\n", " ").strip()
    if len(runner_error) > 300:
        runner_error = runner_error[:297] + "..."
    error_detail = f" runner_error={runner_error}" if runner_error else ""
    return Check(
        label,
        passed,
        "runner_state={} guest={}/{} apk={}{}".format(
            metadata.get("runner_state"),
            metadata.get("guest_abi"),
            metadata.get("guest_uname_m"),
            "AArch64" if apk_ok else "invalid",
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


def _check_scenarios(
    events: list[dict[str, object]], expected_test: str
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
            if name == "hook_plan":
                if len(named) != 1 or "error" in event:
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
                                    "member_unhook", "member_restored", "suspendable_observed", "cooperative_lifecycle",
                                    "entry_pair_calls", "entry_pair_restored")
                targets = event.get("entry_pair_targets")
                if type(targets) is not int or targets not in (1, 2):
                    return False
                counts = {"leaf_calls": 32, "inline_entry_calls": 0, "direct_calls": 16,
                          "inline_leaf_calls": 16, "table_dispatch": 32, "dynamic_dispatch": 32}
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
        checks.append(
            Check(
                f"Scenario {name}",
                bool(named) and all(event.get("state") == "pass" and scenario_receipt(event)
                                    for event in named),
                f"events={len(named)} states={[event.get('state') for event in named]}",
            )
        )
    suites = _event_group(events, "suite")
    checks.append(
        Check(
            "Suite completion",
            any(
                event.get("state") == "pass" and event.get("test") == expected_test
                and (not is_method_test(expected_test) or event.get("scope") == "dart_semantics")
                for event in suites
            ),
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
    events, malformed = parse_events(log_text)
    fixture_phase = _fixture_phase_receipt(log_text, events)
    checks: list[Check] = [
        Check(
            "Structured event syntax",
            not malformed,
            f"events={len(events)} malformed={len(malformed)}",
        ),
        _check_device(metadata, runtime_tier),
        _check_runtime(events, expected_flutter, expected_dart),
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
    if runtime_tier == "translated-smoke" or is_method_test(expected_test):
        checks.extend(_check_scenarios(events, expected_test))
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
        )
    lifecycle_check, generation, isolate_generation = _select_lifecycle(events)
    checks.append(lifecycle_check)
    checks.extend(
        _check_capabilities(events, generation, isolate_generation, expected_test)
    )
    checks.extend(_check_scenarios(events, expected_test))
    if expected_test in {"all", "generic_gc"}:
        checks.append(_check_generic_gc(events))
    checks.extend(_check_legacy_proofs(log_text, expected_test))
    checks.append(_check_code_identity_semantics(log_text))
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
    )


def _write_json(path: Path, analysis: Analysis) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "flutter": analysis.flutter,
        "dart": analysis.dart,
        "test": analysis.test,
        "runtime_tier": analysis.runtime_tier,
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
        f"## DartPlant {tier_label} — Flutter {analysis.flutter} / Dart {analysis.dart}",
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
                f"{receipt.required_scenarios}; "
                f"full scenario set for this run verified: "
                f"{'yes' if receipt.full_scenario_set_verified else 'no'}."
            ),
            "Semantic function coverage: not established by this fixture report.",
            "",
        ]
    )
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
        expected_test=args.test,
        runtime_tier=args.runtime_tier,
    )
    _write_json(args.report_json, analysis)
    summary = _markdown(analysis)
    args.summary_md.parent.mkdir(parents=True, exist_ok=True)
    args.summary_md.write_text(summary)
    sys.stdout.write(summary)
    return 0 if analysis.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
