from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

import analyze_logcat
from capability_registry import mask as capability_mask
from capability_registry import required_event_capabilities
from common import COMMON_RUNTIME_SCENARIOS, METHOD_SCENARIOS, RUNTIME_SCENARIOS


def _event(**fields: object) -> str:
    return "I/DartPlant: DARTPLANT_CI " + json.dumps(fields, separators=(",", ":"))


def _run_segment(run_id: str, token: str, lines: list[str]) -> list[str]:
    def marker(event: str, **extra: str) -> str:
        return "I/flutter: DPFixtureRun " + json.dumps(
            {"event": event, "trace_token": token, **extra}
        )

    return [marker("begin"), marker("bind", run_id=run_id), *lines, marker("end")]


def _metadata() -> dict[str, object]:
    return {
        "package": "dev.dartplant.dartplant_fixture",
        "pid": "4242",
        "runner_state": "suite_seen",
        "guest_abi": "arm64-v8a",
        "guest_uname_m": "aarch64",
        "apk": {"abi": "arm64-v8a", "elf_machine": "AArch64"},
    }


def _shared_identity_lines() -> tuple[str, str]:
    return (
        "producer code-identity policy verified mode=dedup-shared "
        "instrumented_aliases=2 add_int_aliases=2",
        "instrumentedAdd probe mode=dedup-shared enter=5 leave=5 "
        "second_listener_enter=5 live_ok=5 live_failed=0 lookup_ok=1 model_ok=1 "
        "policy_ok=1 ambiguous_identity=1 second_listener_identity=1 "
        "result=115 expected=115",
    )


def _passing_lines() -> list[str]:
    required_mask = capability_mask(cold_required=True)
    available_mask = required_mask | 0x10000
    verified_after_create = capability_mask(verified_after_create=True)
    lines = [
        _event(
            event="runtime",
            flutter="3.22.3",
            dart="3.4.4",
            dart_runtime="3.4.4",
            abi="arm64-v8a",
            dart_ffi_abi="android_arm64",
        ),
        _event(
            event="core_binding",
            state="verified",
            candidate_count=3,
            passing_count=1,
            distinct_abis=1,
        ),
        _event(
            event="artifact_lifecycle",
            state="pass",
            capabilities=hex(available_mask),
            required=hex(required_mask),
            verified_before=hex(verified_after_create),
            verified_invalidated="0x0",
            verified_revalidated=hex(verified_after_create),
            failed_before="0x0",
            failed_revalidated="0x0",
            generation_before=1,
            generation_quiesced=1,
            generation_invalidated=2,
            generation_revalidated=2,
            isolate_generation=1,
            quiesce_status=0,
            premature_revalidation_status=-17,
            retire_status=0,
            revalidation_status=0,
        ),
    ]
    for capability in required_event_capabilities():
        lines.append(
            _event(
                event="capability",
                schema_version=2,
                capability=capability.diagnostic_name,
                capability_bit=hex(capability.bit),
                state="verified",
                source_rows=3,
                root_compatible=2,
                relational_passed=2,
                distinct_keys=1,
                selected_rows=["A", "B"],
                verified=hex(available_mask),
                failed="0x0",
                artifact_generation=2,
                isolate_generation=1,
            )
        )
    for name in COMMON_RUNTIME_SCENARIOS + RUNTIME_SCENARIOS:
        fields: dict[str, object] = {}
        if name in METHOD_SCENARIOS:
            fields = {"scope": "dart_semantics", "checks": dict.fromkeys(METHOD_SCENARIOS[name], True)}
        elif name == "hook_plan":
            fields = dict(baseline=True, prepare=1, rollback=1, after_rollback=True,
                          library_identity=True, inactive_recovery_handle=1,
                          rollback_passthrough=True, rollback_retry=1,
                          entry_only_coverage=True, leaf_calls=32, inline_entry_calls=0,
                          direct_calls=16, inline_leaf_calls=16, table_dispatch=32, dynamic_dispatch=32,
                          cooperative_lifecycle=True,
                          install=1, original_results=True, exact_callback_counts=1,
                          remove_primary=1, observer_results=True, remove_observer=1,
                          restored=True, no_callbacks_after_unhook=1,
                          positive_prepare=1, positive_results=True,
                          positive_callbacks=1, positive_unhook=1,
                          positive_no_callbacks_after_unhook=True, member_baseline=True,
                          member_install=True, member_calls=True, member_unhook=True,
                          member_restored=True, suspendable_observed=True,
                          entry_pair_targets=1, entry_pair_calls=True, entry_pair_restored=True)
        elif name == "loader_lifecycle":
            fields = {"receipt": 255}
            lines.append(_event(event="loader_lifecycle", state="pass", receipt=255,
                                binding_a_unhooks=2, binding_b_unhooks=0,
                                safe_to_close=1, dart_owner_bound=False))
        elif name == "host_teardown":
            fields = dict(prepared=True, groups_drained=3, engines_remaining=0, cleanup_status=0)
        elif name == "multi_isolate_group":
            keys = [*(f"owner_{label}" for label in range(4, 8)),
                    *(f"retired_{label}" for label in range(4, 8)),
                    "three_live_groups", "distinct_epochs", "incompatible_handle",
                    "invalid_retire_rejected", "duplicate_start_rejected", "survivor_c",
                    "fresh_b", "c_reactivation", "fresh_c", "a_survives", "root_only",
                    "engines_destroyed"]
            fields = {"checks": dict.fromkeys(keys, True)}
        lines.append(_event(event="scenario", name=name, state="pass", **fields))
    lines.append(
        _event(
            event="type_arguments",
            state="pass",
            require_relocation=True,
            dart_api_calls=16384,
            parameter_before="0x7300000011",
            parameter_after="0x7400000011",
            parameter_relocated=True,
            vector_before="0x7300000101",
            vector_after="0x7300000101",
            element_before="0x7300000201",
            element_after="0x7300000201",
        )
    )
    lines.extend(
        [
            _event(event="suite", state="pass", test="all"),
        ]
    )
    for markers in analyze_logcat.LEGACY_PROOFS.values():
        lines.extend(markers)
    lines.extend(_shared_identity_lines())
    return lines


class AnalyzeLogcatTest(unittest.TestCase):
    def _analyze(
        self,
        lines: list[str],
        metadata: dict[str, object] | None = None,
        *,
        expected_test: str = "all",
    ) -> analyze_logcat.Analysis:
        return analyze_logcat.analyze(
            "\n".join(lines) + "\n",
            metadata or _metadata(),
            expected_flutter="3.22.3",
            expected_dart="3.4.4",
            expected_test=expected_test,
        )

    def test_passing_log(self) -> None:
        analysis = self._analyze(_passing_lines())
        self.assertTrue(analysis.passed, [check for check in analysis.checks if not check.passed])
        receipt = analysis.fixture_coverage
        self.assertTrue(receipt.requested_scope_verified)
        self.assertTrue(receipt.full_scenario_set_verified)
        self.assertEqual(receipt.runtime_tier, "native")
        self.assertEqual(receipt.required_scenarios, len(COMMON_RUNTIME_SCENARIOS + RUNTIME_SCENARIOS))
        self.assertEqual(receipt.verified_scenarios, receipt.required_scenarios)
        self.assertEqual(receipt.semantic_function_coverage, "not_established")

    def test_method_suite_has_its_own_evidence_scope(self) -> None:
        lines = [_passing_lines()[0]] + [
            _event(event="scenario", name=name, state="pass", scope="dart_semantics",
                   checks=dict.fromkeys(keys, True)) for name, keys in METHOD_SCENARIOS.items()
        ] + [_event(event="suite", test="method_all", state="pass", scope="dart_semantics")]
        report = self._analyze(lines, expected_test="method_all")
        self.assertTrue(report.passed)
        self.assertEqual(report.fixture_coverage.verified_scenarios, len(METHOD_SCENARIOS))
        self.assertFalse(report.fixture_coverage.full_scenario_set_verified)
        self.assertEqual(report.fixture_coverage.semantic_function_coverage, "not_established")
        self.assertFalse(self._analyze(lines).passed)
        self.assertFalse(self._analyze(lines[:-1], expected_test="method_all").passed)
        for index in range(1, len(lines) - 1):
            self.assertFalse(self._analyze(lines[:index] + lines[index + 1:], expected_test="method_all").passed)

    def test_method_case_rejects_incomplete_or_mislabeled_evidence(self) -> None:
        for name, keys in METHOD_SCENARIOS.items():
            event = dict(event="scenario", name=name, state="pass", scope="dart_semantics",
                         checks=dict.fromkeys(keys, True))
            before = [_passing_lines()[0]]
            after = [_event(event="suite", test=name, state="pass", scope="dart_semantics")]
            self.assertTrue(self._analyze(before + [_event(**event)] + after, expected_test=name).passed)
            invalid = []
            for key in keys:
                for replacement in (False, 1, None):
                    bad = copy.deepcopy(event)
                    if replacement is None:
                        del bad["checks"][key]
                    else:
                        bad["checks"][key] = replacement
                    invalid.append(bad)
            invalid += [{**event, "scope": "native_hook"}, {**event, "error": "timeout"},
                        {**event, "checks": {}}, {**event, "checks": {**event["checks"], "extra": True}}]
            for bad in invalid:
                with self.subTest(name=name, evidence=bad):
                    self.assertFalse(self._analyze(before + [_event(**bad)] + after, expected_test=name).passed)
            self.assertFalse(self._analyze(before + [_event(**event)] * 2 + after, expected_test=name).passed)
    def test_scenario_pass_label_requires_receipts(self) -> None:
        for name in ("hook_plan", "multi_isolate_group", "loader_lifecycle", "host_teardown"):
            with self.subTest(name=name):
                lines = [_event(event="scenario", name=name, state="pass")
                         if f'"name":"{name}"' in line else line for line in _passing_lines()]
                self.assertFalse(self._analyze(lines).passed)

    def test_hook_plan_requires_callback_and_rollback_proofs(self) -> None:
        for invalid in ('"rollback":0', '"exact_callback_counts":0',
                        '"original_results":false', '"no_callbacks_after_unhook":true'):
            with self.subTest(invalid=invalid):
                field = invalid.split(":")[0]
                valid = field + (":true" if field == '"original_results"' else ":1")
                lines = [line.replace(valid, invalid) if '"name":"hook_plan"' in line else line
                         for line in _passing_lines()]
                self.assertFalse(self._analyze(lines).passed)

    def test_hook_plan_rejects_missing_or_contradictory_counterexamples(self) -> None:
        for key, invalid in (("library_identity", False), ("inactive_recovery_handle", 0),
                             ("rollback_passthrough", False), ("rollback_retry", 0),
                             ("entry_only_coverage", False), ("leaf_calls", 31),
                             ("inline_entry_calls", 1), ("inline_entry_calls", False),
                             ("positive_results", False), ("positive_callbacks", 0),
                             ("positive_no_callbacks_after_unhook", False),
                             ("member_baseline", False), ("member_install", False),
                             ("member_calls", 1), ("member_unhook", False),
                             ("member_restored", False), ("suspendable_observed", False),
                             ("cooperative_lifecycle", 1), ("inline_leaf_calls", 0),
                             ("direct_calls", 32), ("dynamic_dispatch", 31), ("table_dispatch", 33),
                             ("entry_pair_targets", True), ("entry_pair_targets", 0),
                             ("entry_pair_targets", 3), ("entry_pair_calls", False),
                             ("entry_pair_restored", False)):
            with self.subTest(key=key, invalid=invalid):
                lines = _passing_lines()
                index = next(i for i, line in enumerate(lines) if '"name":"hook_plan"' in line)
                event = json.loads(lines[index].split("DARTPLANT_CI ", 1)[1])
                del event[key]
                lines[index] = _event(**event)
                self.assertFalse(self._analyze(lines).passed)
                lines[index] = _event(**event, **{key: invalid})
                self.assertFalse(self._analyze(lines).passed)

    def test_hook_plan_rejects_duplicate_or_error_receipts(self) -> None:
        lines = _passing_lines()
        index = next(i for i, line in enumerate(lines) if '"name":"hook_plan"' in line)
        self.assertFalse(self._analyze(lines[:index] + [lines[index]] + lines[index:]).passed)
        event = json.loads(lines[index].split("DARTPLANT_CI ", 1)[1])
        lines[index] = _event(**event, error="observer failed")
        self.assertFalse(self._analyze(lines).passed)

    def test_loader_unhook_must_use_original_binding(self) -> None:
        lines = [line.replace('"binding_b_unhooks":0', '"binding_b_unhooks":1')
                 for line in _passing_lines()]
        self.assertFalse(self._analyze(lines).passed)

    def test_suite_success_does_not_prove_host_exit(self) -> None:
        metadata = dict(_metadata(), host_exit_required=True, host_exit_observed=False)
        self.assertFalse(self._analyze(_passing_lines(), metadata=metadata).passed)
        metadata["host_exit_observed"] = True
        self.assertTrue(self._analyze(_passing_lines(), metadata=metadata).passed)

    def test_fixture_receipt_missing_suite_is_not_verified(self) -> None:
        lines = [line for line in _passing_lines() if '"event":"suite"' not in line]
        analysis = self._analyze(lines)
        receipt = analysis.fixture_coverage
        self.assertEqual(receipt.verified_scenarios, receipt.required_scenarios)
        self.assertFalse(receipt.requested_scope_verified)
        self.assertFalse(receipt.full_scenario_set_verified)

    def test_fixture_receipt_missing_scenario_is_not_verified(self) -> None:
        lines = [
            line
            for line in _passing_lines()
            if not ('"event":"scenario"' in line and '"name":"multi_engine"' in line)
        ]
        analysis = self._analyze(lines)
        receipt = analysis.fixture_coverage
        self.assertEqual(receipt.verified_scenarios, receipt.required_scenarios - 1)
        self.assertFalse(receipt.requested_scope_verified)
        self.assertFalse(receipt.full_scenario_set_verified)

    def test_fixture_receipt_is_serialized(self) -> None:
        analysis = self._analyze(_passing_lines())
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "report.json"
            analyze_logcat._write_json(output, analysis)
            receipt = json.loads(output.read_text())["fixture_coverage"]
        self.assertTrue(receipt["full_scenario_set_verified"])
        self.assertEqual(receipt["semantic_function_coverage"], "not_established")
        self.assertIn("Semantic function coverage: not established", analyze_logcat._markdown(analysis))

    def test_fixture_phase_success_does_not_replace_missing_artifact_event(self) -> None:
        lines = [
            line for line in _passing_lines() if '"event":"artifact_lifecycle"' not in line
        ]
        lines.append('I/flutter: DPFixturePhase {"phase":"artifact_check_return","ok":true}')
        analysis = self._analyze(lines)
        self.assertFalse(analysis.passed)
        self.assertIsNotNone(analysis.fixture_phase)
        assert analysis.fixture_phase is not None
        self.assertTrue(analysis.fixture_phase.artifact_check_returned)
        self.assertFalse(analysis.fixture_phase.artifact_event_observed)
        self.assertEqual(analysis.fixture_phase.status, "success_without_pass_event")

    def test_fixture_phase_success_with_observed_artifact_event(self) -> None:
        lines = _passing_lines()
        lines.append('I/flutter: DPFixturePhase {"phase":"artifact_check_return","ok":true}')
        analysis = self._analyze(lines)
        self.assertTrue(analysis.passed)
        assert analysis.fixture_phase is not None
        self.assertEqual(analysis.fixture_phase.status, "success_with_pass_event")
        self.assertTrue(analysis.fixture_phase.artifact_pass_event_observed)

    def test_fixture_phase_duplicate_return_is_ambiguous(self) -> None:
        lines = _passing_lines()
        lines.extend(
            [
                'I/flutter: DPFixturePhase {"phase":"artifact_check_return","ok":true}',
                'I/flutter: DPFixturePhase {"phase":"artifact_check_return","ok":false}',
            ]
        )
        analysis = self._analyze(lines)
        assert analysis.fixture_phase is not None
        self.assertIsNone(analysis.fixture_phase.artifact_check_returned)
        self.assertEqual(analysis.fixture_phase.status, "return_not_unambiguously_observed")

    def test_fixture_run_window_does_not_borrow_prior_artifact_event(self) -> None:
        old = _run_segment("run-old", "old", _passing_lines())
        new_lines = [
            line for line in _passing_lines() if '"event":"artifact_lifecycle"' not in line
        ]
        new_lines.append(
            'I/flutter: DPFixturePhase {"phase":"artifact_check_return","ok":true,"trace_token":"new"}'
        )
        new = _run_segment("run-new", "new", new_lines)
        metadata = {**_metadata(), "fixture_run_id": "run-new"}
        analysis = self._analyze(old + new, metadata)
        self.assertFalse(analysis.passed)
        assert analysis.fixture_run is not None
        assert analysis.fixture_phase is not None
        self.assertEqual(analysis.fixture_run.status, "window_scoped")
        self.assertEqual(analysis.fixture_phase.status, "success_without_pass_event")
        self.assertFalse(
            next(check for check in analysis.checks if check.name == "Artifact lifecycle").passed
        )

    def test_fixture_run_window_can_select_complete_second_run(self) -> None:
        old = _run_segment("run-old", "old", _passing_lines())
        new = _run_segment("run-new", "new", _passing_lines())
        metadata = {**_metadata(), "fixture_run_id": "run-new"}
        analysis = self._analyze(old + new, metadata)
        self.assertTrue(analysis.passed)
        assert analysis.fixture_run is not None
        self.assertEqual(analysis.fixture_run.status, "window_scoped")

    def test_overlapping_activity_diagnostics_do_not_borrow_prior_evidence(self) -> None:
        old = _run_segment("run-old", "old", _passing_lines())
        new_lines = [
            line for line in _passing_lines() if '"event":"artifact_lifecycle"' not in line
        ]
        new_lines.append(
            "I/DPFixtureLifecycle: activity=1 event=activity_destroy_return run_id=run-old"
        )
        new = _run_segment("run-new", "new", new_lines)
        analysis = self._analyze(
            old + new, {**_metadata(), "fixture_run_id": "run-new"}
        )
        self.assertFalse(analysis.passed)
        assert analysis.fixture_run is not None
        self.assertEqual(analysis.fixture_run.status, "foreign_activity_overlap")
        self.assertFalse(
            next(check for check in analysis.checks if check.name == "Artifact lifecycle").passed
        )

    def test_fixture_run_missing_end_fails_attribution_even_with_pass_suite(self) -> None:
        lines = _run_segment("run-a", "a", _passing_lines())[:-1]
        analysis = self._analyze(lines, {**_metadata(), "fixture_run_id": "run-a"})
        self.assertFalse(analysis.passed)
        self.assertFalse(
            next(check for check in analysis.checks if check.name == "Fixture run attribution").passed
        )

    def test_incomplete_second_run_does_not_borrow_prior_suite_completion(self) -> None:
        old = _run_segment("run-old", "old", _passing_lines())
        partial = _run_segment(
            "run-new", "new", [line for line in _passing_lines() if '"event":"suite"' not in line]
        )[:-1]
        analysis = self._analyze(
            old + partial, {**_metadata(), "fixture_run_id": "run-new"}
        )
        self.assertFalse(analysis.passed)
        assert analysis.fixture_run is not None
        self.assertEqual(analysis.fixture_run.status, "end_missing")
        self.assertFalse(
            next(check for check in analysis.checks if check.name == "Suite completion").passed
        )

    def test_mixed_runtime_provenance_fails(self) -> None:
        lines = _passing_lines()
        lines.insert(
            1,
            _event(
                event="runtime",
                flutter="3.44.1",
                dart="3.12.1",
                dart_runtime="3.12.1",
                abi="arm64-v8a",
                dart_ffi_abi="android_arm64",
            ),
        )
        analysis = self._analyze(lines)
        self.assertFalse(analysis.passed)
        runtime = next(
            check for check in analysis.checks if check.name == "Runtime provenance"
        )
        self.assertIn("events=2", runtime.detail)
        self.assertIn("matching=1", runtime.detail)
        self.assertIn("mismatching=1", runtime.detail)

    def test_stale_capability_generation_fails(self) -> None:
        lines = _passing_lines()
        capability_name = required_event_capabilities()[0].diagnostic_name
        for index, line in enumerate(lines):
            if '"event":"capability"' in line and f'"capability":"{capability_name}"' in line:
                event = json.loads(line.split(analyze_logcat.CI_PREFIX, 1)[1])
                event["artifact_generation"] = 1
                lines[index] = "I/DartPlant: DARTPLANT_CI " + json.dumps(
                    event, separators=(",", ":")
                )
                break
        analysis = self._analyze(lines)
        self.assertFalse(analysis.passed)
        failed = {check.name for check in analysis.checks if not check.passed}
        self.assertIn(f"Capability {capability_name}", failed)

    def test_stale_isolate_generation_fails(self) -> None:
        lines = _passing_lines()
        capability_name = required_event_capabilities()[1].diagnostic_name
        for index, line in enumerate(lines):
            if '"event":"capability"' in line and f'"capability":"{capability_name}"' in line:
                event = json.loads(line.split(analyze_logcat.CI_PREFIX, 1)[1])
                event["isolate_generation"] = 2
                lines[index] = "I/DartPlant: DARTPLANT_CI " + json.dumps(
                    event, separators=(",", ":")
                )
                break
        analysis = self._analyze(lines)
        self.assertFalse(analysis.passed)
        failed = {check.name for check in analysis.checks if not check.passed}
        self.assertIn(f"Capability {capability_name}", failed)

    def test_capability_superset_is_accepted(self) -> None:
        analysis = self._analyze(_passing_lines())
        lifecycle = next(check for check in analysis.checks if check.name == "Artifact lifecycle")
        self.assertTrue(lifecycle.passed, lifecycle.detail)

    def test_multi_engine_does_not_require_exception_or_type_arguments_proofs(self) -> None:
        lines = [
            line
            for line in _passing_lines()
            if "ActiveException" not in line
            and "TypeArguments" not in line
            and "exception callback phase-safe access" not in line
            and "exception bridge lifetime probe" not in line
            and "parameter_relocated=1" not in line
            and "TypeArguments proof native summary" not in line
            and "DartPlant app TypeArguments proof" not in line
            and "require_relocation=1" not in line
            and "result_ok=1" not in line
            and '"event":"type_arguments"' not in line
        ]
        lines = [
            line
            for line in lines
            if '"event":"scenario"' not in line and '"event":"suite"' not in line
        ]
        lines.extend(
            [
                *[
                    _event(event="scenario", name=name, state="pass")
                    for name in COMMON_RUNTIME_SCENARIOS
                ],
                _event(event="scenario", name="multi_engine", state="pass"),
                _event(event="suite", state="pass", test="multi_engine"),
            ]
        )
        analysis = self._analyze(lines, expected_test="multi_engine")
        self.assertTrue(analysis.passed, [check for check in analysis.checks if not check.passed])

    def test_selected_scenario_still_requires_common_runtime_corpus(self) -> None:
        lines = [
            line
            for line in _passing_lines()
            if not (
                '"event":"scenario"' in line and '"name":"p6_abi"' in line
            )
            and '"event":"suite"' not in line
        ]
        lines.extend(
            [
                _event(event="scenario", name="p6_abi", state="fail"),
                _event(event="suite", state="pass", test="multi_engine"),
            ]
        )
        analysis = self._analyze(lines, expected_test="multi_engine")
        self.assertFalse(analysis.passed)
        failed = {check.name for check in analysis.checks if not check.passed}
        self.assertIn("Scenario p6_abi", failed)

    def test_capability_ambiguity_is_distinguished(self) -> None:
        lines = _passing_lines()
        capability_name = required_event_capabilities()[0].diagnostic_name
        for index, line in enumerate(lines):
            if '"event":"capability"' in line and f'"capability":"{capability_name}"' in line:
                event = json.loads(line.split(analyze_logcat.CI_PREFIX, 1)[1])
                event.update(
                    state="ambiguous",
                    distinct_keys=2,
                    selected_rows=[],
                    failed=hex(required_event_capabilities()[0].bit),
                )
                lines[index] = "I/DartPlant: DARTPLANT_CI " + json.dumps(
                    event, separators=(",", ":")
                )
                break
        analysis = self._analyze(lines)
        failures = [check for check in analysis.checks if not check.passed]
        self.assertTrue(any("ambiguous" in check.detail for check in failures), failures)

    def test_capability_failure_states_remain_distinguishable(self) -> None:
        capability = required_event_capabilities()[0]
        for state in ("predicate_failed", "dependency_mismatch", "generation_stale"):
            with self.subTest(state=state):
                lines = _passing_lines()
                for index, line in enumerate(lines):
                    if (
                        '"event":"capability"' in line
                        and f'"capability":"{capability.diagnostic_name}"' in line
                    ):
                        event = json.loads(line.split(analyze_logcat.CI_PREFIX, 1)[1])
                        event["state"] = state
                        event["failed"] = hex(capability.bit)
                        if state == "predicate_failed":
                            event["relational_passed"] = 0
                            event["distinct_keys"] = 0
                            event["selected_rows"] = []
                        lines[index] = "I/DartPlant: DARTPLANT_CI " + json.dumps(
                            event, separators=(",", ":")
                        )
                        break
                analysis = self._analyze(lines)
                failure = next(
                    check for check in analysis.checks if check.name == "Capability failures"
                )
                self.assertFalse(failure.passed)
                self.assertIn(f"state={state}", failure.detail)

    def test_unknown_future_capability_event_is_ignored(self) -> None:
        lines = _passing_lines()
        lines.append(
            _event(
                event="capability",
                schema_version=2,
                capability="FutureCapability",
                capability_bit="0x20000",
                state="verified",
                source_rows=3,
                root_compatible=1,
                relational_passed=1,
                distinct_keys=1,
                selected_rows=["A"],
                verified="0x3ffff",
                failed="0x0",
                artifact_generation=2,
                isolate_generation=1,
            )
        )
        analysis = self._analyze(lines)
        self.assertTrue(analysis.passed, [check for check in analysis.checks if not check.passed])

    def test_process_scoped_crash_fails(self) -> None:
        lines = _passing_lines()
        lines.extend(["filler"] * 12)
        lines.append(
            "F/libc: Fatal signal 11 (SIGSEGV), code 1, pid 4242 "
            "(dev.dartplant.dartplant_fixture)"
        )
        analysis = self._analyze(lines)
        self.assertFalse(analysis.passed)
        self.assertTrue(analysis.crash_hits)

    def test_unrelated_crash_is_ignored(self) -> None:
        lines = _passing_lines()
        lines.extend(["filler"] * 12)
        lines.append("F/libc: Fatal signal 11 (SIGSEGV), code 1, pid 999 (com.example.other)")
        analysis = self._analyze(lines)
        self.assertTrue(analysis.passed, analysis.crash_hits)

    def test_interleaved_system_crash_is_not_attributed_to_fixture(self) -> None:
        lines = _passing_lines()
        lines.extend(
            [
                "09-09 08:28:20.850  4242  4242 I DartPlantFixture: fixture still alive",
                "09-09 08:28:20.862  2219  2250 F libc    : Fatal signal 6 (SIGABRT), "
                "code -1 (SI_QUEUE) in tid 2250 (alarm_default_c), pid 2219 (droid.bluetooth)",
                "09-09 08:28:20.870  4242  4242 I flutter : fixture continues",
            ]
        )
        analysis = self._analyze(lines)
        self.assertTrue(analysis.passed, analysis.crash_hits)
        self.assertEqual(analysis.crash_hits, ())

    def test_process_scoped_threadtime_crash_fails(self) -> None:
        lines = _passing_lines()
        lines.append(
            "09-09 08:28:20.862  4242  4250 F libc    : Fatal signal 11 (SIGSEGV), "
            "code 1, pid 4242 (dartplant_fixture)"
        )
        analysis = self._analyze(lines)
        self.assertFalse(analysis.passed)
        self.assertTrue(analysis.crash_hits)

    def test_profile_no_dedup_code_identity_semantics_pass(self) -> None:
        lines = _passing_lines()
        lines = [
            line
            for line in lines
            if "producer code-identity policy verified mode=" not in line
            and "instrumentedAdd probe mode=" not in line
        ]
        lines.extend(
            [
                "producer code-identity policy verified mode=no-dedup-unique "
                "instrumented_aliases=1 add_int_aliases=1",
                "instrumentedAdd probe mode=no-dedup-unique enter=5 leave=5 "
                "second_listener_enter=0 live_ok=5 live_failed=0 lookup_ok=1 model_ok=1 "
                "policy_ok=1 ambiguous_identity=0 second_listener_identity=0 "
                "result=115 expected=115",
            ]
        )
        analysis = self._analyze(lines)
        self.assertTrue(analysis.passed, [check for check in analysis.checks if not check.passed])

    def test_profile_no_dedup_wrong_alias_semantics_fail(self) -> None:
        lines = _passing_lines()
        lines = [
            line
            for line in lines
            if "producer code-identity policy verified mode=" not in line
            and "instrumentedAdd probe mode=" not in line
        ]
        lines.extend(
            [
                "producer code-identity policy verified mode=no-dedup-unique "
                "instrumented_aliases=2 add_int_aliases=2",
                "instrumentedAdd probe mode=no-dedup-unique enter=5 leave=5 "
                "second_listener_enter=0 live_ok=5 live_failed=0 lookup_ok=1 model_ok=1 "
                "policy_ok=1 ambiguous_identity=0 second_listener_identity=0 "
                "result=115 expected=115",
            ]
        )
        analysis = self._analyze(lines)
        self.assertFalse(analysis.passed)
        failure = next(
            check for check in analysis.checks if check.name == "Code identity semantics"
        )
        self.assertIn("instrumented_aliases=1", failure.detail)

    def test_code_identity_ignores_foreign_owner_probe_after_multi_owner_switch(self) -> None:
        check = analyze_logcat._check_code_identity_semantics(
            "\n".join(
                [
                    "producer code-identity policy verified mode=dedup-shared "
                    "instrumented_aliases=2 add_int_aliases=2",
                    "instrumentedAdd probe mode=dedup-shared enter=5 leave=5 "
                    "second_listener_enter=5 live_ok=5 live_failed=0 lookup_ok=1 model_ok=1 "
                    "policy_ok=1 ambiguous_identity=1 second_listener_identity=1 "
                    "result=115 expected=115",
                    'DARTPLANT_CI {"event":"multi_owner_activate","state":"pass","label":2}',
                    "instrumentedAdd probe mode=dedup-shared enter=5 leave=5 "
                    "second_listener_enter=5 live_ok=5 live_failed=0 lookup_ok=1 model_ok=0 "
                    "policy_ok=1 ambiguous_identity=1 second_listener_identity=1 "
                    "result=115 expected=115",
                ]
            )
            + "\n"
        )
        self.assertTrue(check.passed, check.detail)

    def test_code_identity_uses_probe_matching_producer_mode(self) -> None:
        producer, probe = _shared_identity_lines()
        other = (
            "instrumentedAdd probe mode=no-dedup-unique enter=0 leave=0 "
            "second_listener_enter=0 live_ok=0 live_failed=0 lookup_ok=0 model_ok=0 "
            "policy_ok=0 ambiguous_identity=0 second_listener_identity=0 result=0 expected=115"
        )
        check = analyze_logcat._check_code_identity_semantics("\n".join([producer, probe, other]))
        self.assertTrue(check.passed, check.detail)

    def test_code_identity_requires_probe_after_last_producer(self) -> None:
        producer, probe = _shared_identity_lines()
        other = probe.replace("dedup-shared", "no-dedup-unique")
        for lines in (
            [probe, producer],
            [producer, other],
            [producer, probe, producer, other],
            [producer, _event(event="multi_owner_activate"), probe],
            [producer, _event(event="fixture_cleanup", status=0), probe],
        ):
            with self.subTest(lines=lines):
                check = analyze_logcat._check_code_identity_semantics("\n".join(lines))
                self.assertFalse(check.passed, check.detail)

    def test_code_identity_checks_last_same_mode_probe(self) -> None:
        producer, probe = _shared_identity_lines()
        failed = probe.replace("model_ok=1", "model_ok=0")
        check = analyze_logcat._check_code_identity_semantics("\n".join([producer, probe, failed]))
        self.assertFalse(check.passed, check.detail)
        self.assertIn("model_ok=1", check.detail)

    def test_code_identity_matches_whole_fields(self) -> None:
        producer, probe = _shared_identity_lines()
        for original, invalid in (
            ("probe mode=dedup-shared", "probe mode=dedup-shared-v2"),
            ("instrumented_aliases=2", "instrumented_aliases=20"),
            (" enter=5", " enter=0"),  # second_listener_enter=5 still appears.
            (" enter=5", " enter=50"),
            ("result=115", "result=1150"),
            ("policy_ok=1", "policy_ok=0 policy_ok=1"),
        ):
            with self.subTest(invalid=invalid):
                log = f"{producer}\n{probe}".replace(original, invalid, 1)
                check = analyze_logcat._check_code_identity_semantics(log)
                self.assertFalse(check.passed, check.detail)

    def test_prelaunch_runner_error_without_pid_fails_without_crashing(self) -> None:
        metadata = copy.deepcopy(_metadata())
        metadata.pop("pid", None)
        metadata["runner_state"] = "error"
        metadata["runner_error"] = "adb install failed before launch"
        analysis = self._analyze(
            ["F/libc: Fatal signal 11 (SIGSEGV), code 1, pid 999 (com.example.other)"],
            metadata,
        )
        self.assertFalse(analysis.passed)
        self.assertEqual(analysis.crash_hits, ())
        failed = {check.name for check in analysis.checks if not check.passed}
        self.assertIn("Native ARM64 provenance", failed)

    def test_runner_provenance_is_a_hard_gate(self) -> None:
        metadata = copy.deepcopy(_metadata())
        metadata["guest_uname_m"] = "x86_64"
        analysis = self._analyze(_passing_lines(), metadata)
        self.assertFalse(analysis.passed)
        failed = {check.name for check in analysis.checks if not check.passed}
        self.assertIn("Native ARM64 provenance", failed)
        self.assertFalse(analysis.fixture_coverage.requested_scope_verified)
        self.assertFalse(analysis.fixture_coverage.full_scenario_set_verified)

    def test_translated_smoke_accepts_x86_guest(self) -> None:
        metadata = copy.deepcopy(_metadata())
        metadata["guest_abi"] = "x86_64"
        metadata["guest_uname_m"] = "x86_64"
        lines = _passing_lines()
        analysis = analyze_logcat.analyze(
            "\n".join(lines) + "\n",
            metadata,
            expected_flutter="3.22.3",
            expected_dart="3.4.4",
            expected_test="normal",
            runtime_tier="translated-smoke",
        )
        self.assertFalse(analysis.passed)
        lines = [line for line in lines if '"event":"suite"' not in line]
        lines.append(_event(event="suite", state="pass", test="normal"))
        analysis = analyze_logcat.analyze(
            "\n".join(lines) + "\n",
            metadata,
            expected_flutter="3.22.3",
            expected_dart="3.4.4",
            expected_test="normal",
            runtime_tier="translated-smoke",
        )
        self.assertTrue(analysis.passed, [check for check in analysis.checks if not check.passed])
        receipt = analysis.fixture_coverage
        self.assertTrue(receipt.requested_scope_verified)
        self.assertFalse(receipt.full_scenario_set_verified)
        self.assertEqual(receipt.runtime_tier, "translated-smoke")
        self.assertEqual(receipt.semantic_function_coverage, "not_established")

    def test_non_gc_selector_does_not_require_gc_legacy_markers(self) -> None:
        lines = _passing_lines()
        gc_markers = set(analyze_logcat.LEGACY_PROOFS["TypeArguments moving GC"])
        lines = [line for line in lines if line not in gc_markers]
        lines = [
            line
            for line in lines
            if not (
                '"event":"capability"' in line
                and '"capability":"TypeArguments"' in line
            )
        ]
        lines = [line for line in lines if '"event":"suite"' not in line]
        lines.append(_event(event="suite", state="pass", test="arguments_descriptor"))
        analysis = analyze_logcat.analyze(
            "\n".join(lines) + "\n",
            _metadata(),
            expected_flutter="3.22.3",
            expected_dart="3.4.4",
            expected_test="arguments_descriptor",
            runtime_tier="native",
        )
        self.assertTrue(analysis.passed, [check for check in analysis.checks if not check.passed])


if __name__ == "__main__":
    unittest.main()
