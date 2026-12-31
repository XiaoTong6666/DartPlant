from __future__ import annotations

import copy
import json
import io
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import analyze_logcat
import aggregate_runtime_reports
import hook_plan_evidence
from test_run_libxposed_fixture import async_native_lines
from capability_registry import mask as capability_mask
from capability_registry import required_event_capabilities
from common import AOT_SCENARIOS, COMMON_RUNTIME_SCENARIOS, METHOD_SCENARIOS, RUNTIME_SCENARIOS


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
            mode="release",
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
        elif name in AOT_SCENARIOS:
            aot = AOT_SCENARIOS[name]
            key = f"DartPlantSemantic: target_id={tuple(AOT_SCENARIOS).index(name)}"
            symbol = aot.target.split(".", 1)[1]
            leaves = aot.observed - aot.exceptions
            physical = leaves - int(name in ("aot_full", "aot_artifact"))
            count = min(2, physical)
            returns = f"4096=1,4100={physical - 1}" if count == 2 else "4096=1"
            detail = (f"entries={aot.observed} leaves={leaves} unwinds={aot.exceptions} "
                      f"physical={physical} ret={count}/{count} all=1 paired=1 callers=1 "
                      f"unclassified=0 returns={returns} origins=8192={aot.observed}")
            lines.extend([
                f"{key} target={aot.target} plan=0 evidence=4 entry_status=0 targets=1",
                f"{key} target={symbol} install=0 handle=1",
                f"{key} phase=active {detail}",
                f"{key} target={symbol} removed_mask=0 observed={aot.observed} "
                f"leaves={aot.observed - aot.exceptions} exceptions={aot.exceptions} valid=1",
                f"{key} phase=restored {detail}",
            ])
            fields = dict(scope="aot_hook_plan", mode=aot.mode, observed=aot.observed,
                          leaves=aot.observed - aot.exceptions, exceptions=aot.exceptions,
                          checks=dict.fromkeys(hook_plan_evidence.AOT_CHECKS, True),
                          **dict.fromkeys(aot.controls, True))
            if name == "aot_returns":
                fields["source_branch_identity"] = "unknown"
        elif name == "hook_plan_async":
            fields = dict.fromkeys(hook_plan_evidence.ASYNC_CHECKS, True)
            lines.extend(async_native_lines())
        elif name == "receiver_dispatch":
            fields = dict(scope="hook_plan", checks=dict.fromkeys((
                "baseline", "install", "receiver_types", "dynamic", "table", "override",
                "same_result", "negative_controls", "edges", "unhook", "type_error", "restored",
            ), True))
            lines.extend(f"DartPlantBehavior: op={op} step={step} pass=1"
                         for op, step in [(60, 0), *((64, n) for n in range(1, 8)), (61, 0), (62, 0)])
        elif name == "future_boundary":
            fields = dict(scope="dart_semantics", checks=dict.fromkeys((
                "plain_identity", "async_identity", "shared_result", "sync_throw",
                "async_error", "delayed_error", "vm_kind",
            ), True))
            lines.append("DartPlantBehavior: op=63 step=0 pass=1")
        elif name == "framework_back":
            fields = dict(scope="flutter_framework", observer_policy="first", checks=dict.fromkeys((
                "start", "observer_policy", "update", "cancel", "commit", "rejected", "fallback", "cleanup",
            ), True))
        elif name == "hook_plan":
            lines.extend([
                "DartPlantRelation: site=0 caller=hookPlanDirect hits=16 depth=0 frames=hookPlanDirect",
                "DartPlantRelation: site=1 caller=hookPlanOptimized hits=16 depth=2 "
                "frames=hookPlanOptimized>hookPlanInline>hookPlanInlineInner",
                "DartPlantRelation: site=2 caller=hookPlanChecked hits=32 depth=0 frames=hookPlanChecked",
                "DartPlantRelation: site=3 caller=hookPlanDynamic hits=32 depth=0 frames=hookPlanDynamic",
            ])
            lines.extend([
                f"DartPlantHookPlan: relation={index} evidence={(251, 507, 635, 635)[index]} stale_rejected=1 bound=1\n"
                f"DartPlantHookPlan: site={caller} kind={index} status=0 coverage=5"
                for index, caller in enumerate(hook_plan_evidence.CALLERS)
            ])
            lines.extend([
                f"DartPlantHookPlan: semantic site={index} installed=1 before=0 observed={count} "
                f"after=0 inline_attributed={int(index == 1)} boundary_supported=0"
                for index, count in enumerate((16, 16, 32, 32))
            ])
            lines.extend([
                "DartPlantHookPlan: EntryPair.take status=0 targets=1 indices=0/0 installed=3 error=",
                "DartPlantHookPlan: EntryPair.take targets=1 normal=32 unchecked=0 leaves=32 restored=1",
            ])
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
                          member_restored=True, suspendable_rewritten=True,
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
        self.assertEqual(receipt.verified_dart_oracles, len(METHOD_SCENARIOS))
        self.assertEqual(receipt.verified_hook_plan_scenarios, len(AOT_SCENARIOS) + 3)
        self.assertEqual(receipt.semantic_function_coverage, "not_established")

    def test_method_suite_has_its_own_evidence_scope(self) -> None:
        lines = [_passing_lines()[0]] + [
            _event(event="scenario", name=name, state="pass", scope="dart_semantics",
                   checks=dict.fromkeys(keys, True)) for name, keys in METHOD_SCENARIOS.items()
        ] + [_event(event="suite", test="method_all", state="pass", scope="dart_semantics")]
        report = self._analyze(lines, expected_test="method_all")
        self.assertTrue(report.passed)
        self.assertEqual(report.fixture_coverage.verified_scenarios, len(METHOD_SCENARIOS))
        self.assertEqual(report.fixture_coverage.required_hook_plan_scenarios, 0)
        self.assertEqual(report.hook_plan_coverage, {})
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
        for name in ("hook_plan", "hook_plan_async", *AOT_SCENARIOS,
                     "multi_isolate_group", "loader_lifecycle", "host_teardown"):
            with self.subTest(name=name):
                lines = [_event(event="scenario", name=name, state="pass")
                         if f'"name":"{name}"' in line else line for line in _passing_lines()]
                self.assertFalse(self._analyze(lines).passed)

    def test_framework_policy_requires_the_detected_flutter_family(self):
        for flutter, dart, policy in (("3.22.3", "3.4.4", "first"), ("3.24.0", "3.5.0", "first"),
                                      ("3.44.1", "3.12.1", "all"), ("3.99.0", "3.99.0", None)):
            for claimed in ("first", "all", "unknown"):
                with self.subTest(flutter=flutter, policy=claimed):
                    lines = [line.replace("3.22.3", flutter).replace("3.4.4", dart)
                             .replace('"observer_policy":"first"', f'"observer_policy":"{claimed}"')
                             for line in _passing_lines()]
                    report = analyze_logcat.analyze("\n".join(lines), _metadata(), expected_flutter=flutter,
                                                    expected_dart=dart, expected_test="all")
                    self.assertEqual(report.passed, claimed == policy)

    def test_behavior_native_edges_and_caller_frames_are_independent(self):
        lines = _passing_lines()
        coverage = self._analyze(lines).hook_plan_coverage
        self.assertEqual(coverage["caller_frames"]["inline_leaf_calls"], {
            "caller": "hookPlanOptimized", "hits": 16, "depth": 2,
            "frames": ["hookPlanOptimized", "hookPlanInline", "hookPlanInlineInner"],
        })
        self.assertEqual(len(coverage["scenarios"]["receiver_dispatch"]["native"]), 10)
        relations = [line for line in lines if "DartPlantRelation:" in line]
        self.assertTrue(self._analyze([line for line in lines if line not in relations]
                                      + list(reversed(relations))).passed)
        for index, line in enumerate(lines):
            if line.startswith(("DartPlantBehavior:", "DartPlantRelation:")):
                with self.subTest(line=line):
                    self.assertFalse(self._analyze(lines[:index] + lines[index + 1:]).passed)
                    self.assertFalse(self._analyze(lines + [line]).passed)
                    invalid = line.replace("pass=1", "pass=0").replace("hits=", "hits=0")
                    self.assertFalse(self._analyze(lines[:index] + [invalid] + lines[index+1:]).passed)
        for old, new in (("caller=hookPlanDynamic", "caller=hookPlanChecked"), ("depth=2", "depth=1"),
                         ("hookPlanInline>hookPlanInlineInner", "hookPlanInlineInner>hookPlanInline"),
                         ("frames=hookPlanDirect", "frames=hookPlanOptimized"), ("step=7", "step=6")):
            self.assertFalse(self._analyze([line.replace(old, new) for line in lines]).passed)
        first = lines.index("DartPlantBehavior: op=64 step=1 pass=1")
        lines[first], lines[first+1] = lines[first+1], lines[first]
        self.assertFalse(self._analyze(lines).passed)

    def test_relation_requires_source_correct_kind_and_stale_control(self):
        for valid, invalid in (("evidence=251", "evidence=249"), ("evidence=507", "evidence=251"),
                               ("evidence=635", "evidence=251"), ("stale_rejected=1", "stale_rejected=0"),
                               ("bound=1", "bound=0"), ("relation=1", "relation=0")):
            with self.subTest(field=valid):
                report = self._analyze([line.replace(valid, invalid) for line in _passing_lines()])
                self.assertFalse(report.passed)
                self.assertEqual(report.hook_plan_coverage["sites"]["direct_calls"]["observed"], 16)

    def test_pair_alias_and_two_targets_are_exclusive(self) -> None:
        lines = _passing_lines()
        aliased = self._analyze(lines).hook_plan_coverage
        self.assertEqual(aliased["entry_pair"],
                         {"same_address": "verified", "distinct_targets": "not_exercised"})
        self.assertEqual((aliased["normal"], aliased["unchecked"]), (32, 0))
        split = [line.replace("targets=1", "targets=2").replace("indices=0/0", "indices=0/1")
                 .replace("normal=32 unchecked=0", "normal=16 unchecked=16")
                 .replace('"entry_pair_targets":1', '"entry_pair_targets":2')
                 if "EntryPair.take" in line or '"name":"hook_plan"' in line else line
                 for line in lines]
        report = self._analyze(split)
        self.assertTrue(report.passed)
        self.assertEqual(report.hook_plan_coverage["entry_pair"],
                         {"same_address": "not_exercised", "distinct_targets": "verified"})
        for valid, invalid in (("normal=16 unchecked=16", "normal=32 unchecked=0"),
                               ("indices=0/1", "indices=0/0"), ("installed=3", "installed=1"),
                               ("leaves=32", "leaves=33"), ("restored=1", "restored=0"),
                               ('"entry_pair_targets":2', '"entry_pair_targets":1')):
            with self.subTest(field=valid):
                bad = [line.replace(valid, invalid) for line in split]
                self.assertFalse(self._analyze(bad).passed)

    def test_receipt_preserves_install_without_observation_or_verification(self) -> None:
        partial = self._analyze([line for line in _passing_lines() if "semantic site=" not in line])
        self.assertFalse(partial.passed)
        missing = partial.hook_plan_coverage["sites"]["inline_leaf_calls"]
        self.assertTrue(missing["installed"])
        self.assertIsNone(missing["observed"])
        self.assertIsNone(missing["installed_after_unhook"])
        lines = [line.replace("observed=16", "observed=0")
                 for line in _passing_lines() if "EntryPair.take targets=" not in line]
        report = self._analyze(lines)
        self.assertFalse(report.passed)
        coverage = report.hook_plan_coverage
        self.assertEqual(coverage["entry_pair"]["same_address"], "not_verified")
        self.assertEqual(coverage["installed_targets"], 1)
        self.assertIsNone(coverage["normal"])
        site = coverage["sites"]["direct_calls"]
        self.assertTrue(site["installed"])
        self.assertEqual(site["observed"], 0)
        self.assertFalse(site["behavior_verified"])

    def test_sites_cannot_prove_eliminated_boundary(self) -> None:
        lines = _passing_lines()
        report = self._analyze(lines)
        coverage = report.hook_plan_coverage
        self.assertEqual(coverage["eliminated_inline_boundary"], "unsupported")
        inline = coverage["sites"]["inline_leaf_calls"]
        self.assertTrue(inline["inline_attributed"])
        self.assertTrue(inline["behavior_verified"])
        self.assertFalse(inline["boundary_supported"])
        self.assertFalse(inline["installed_after_unhook"])
        self.assertIn("compiler-eliminated wrapper", analyze_logcat._markdown(report))
        for valid, invalid in (("installed=1", "installed=0"), ("before=0", "before=1"),
                               ("observed=16", "observed=17"), ("after=0", "after=1"),
                               ("inline_attributed=1", "inline_attributed=0"),
                               ("boundary_supported=0", "boundary_supported=1")):
            with self.subTest(field=valid):
                self.assertFalse(self._analyze([line.replace(valid, invalid) for line in lines]).passed)
        for index, line in enumerate(lines):
            if "DartPlantHookPlan:" in line:
                self.assertFalse(self._analyze(lines + [line]).passed)
                missing = lines[:index] + lines[index + 1:]
                self.assertFalse(self._analyze(missing).passed)
                foreign = f"12-31 12:15:00.306 11111 11111 I {line}"
                self.assertFalse(self._analyze(missing + [foreign]).passed)

    def test_hook_plan_cases_have_independent_selectors_and_strict_receipts(self) -> None:
        lines = [line for line in _passing_lines() if '"event":"suite"' not in line]
        scenarios = ("hook_plan", "hook_plan_async", "receiver_dispatch", "future_boundary",
                     "framework_back", *AOT_SCENARIOS)
        base = [line for line in lines if not any(f'"name":"{name}"' in line for name in scenarios)]
        for name in scenarios:
            line = next(line for line in lines if f'"name":"{name}"' in line)
            case = base + [_event(event="suite", state="pass", test=name)]
            result = self._analyze(case + [line], expected_test=name)
            self.assertTrue(result.passed, name)
            self.assertFalse(result.fixture_coverage.full_scenario_set_verified)
            if name == "hook_plan":
                continue
            self.assertEqual(set(result.hook_plan_coverage["scenarios"]), {name})
            self.assertNotIn("entry_pair", result.hook_plan_coverage)
            self.assertFalse(self._analyze(case + [line, line], expected_test=name).passed)
            event = json.loads(line.split(analyze_logcat.CI_PREFIX, 1)[1])
            for key in event.keys() - {"name", "event", "state"}:
                with self.subTest(scenario=name, field=key):
                    bad = {**event, key: True if type(event[key]) is int else 1}
                    self.assertFalse(self._analyze(case + [_event(**bad)], expected_test=name).passed)
            for key in event.get("checks", {}):
                with self.subTest(scenario=name, check=key):
                    bad = {**event, "checks": {**event["checks"], key: False}}
                    self.assertFalse(self._analyze(case + [_event(**bad)], expected_test=name).passed)

    def test_path_evidence_respects_fixture_scope_and_observability(self) -> None:
        lines = _passing_lines()
        analysis = self._analyze(lines)
        paths = analysis.hook_plan_coverage["p1_a"]
        for case in ("aot_full", "aot_artifact"):
            self.assertEqual(paths[case], {"call_original_result": "verified",
                                           "skip_original_result": "verified"})
        self.assertEqual(paths["aot_returns"]["equal_results"], "verified")
        self.assertEqual(paths["aot_returns"]["distinct_results"], "verified")
        self.assertEqual(paths["aot_returns"]["source_branch_identity"], "unknown")
        self.assertEqual(paths["aot_returns"]["distinct_return_sites"], "verified")
        self.assertEqual(paths["aot_exception"]["rethrow_identity"], "verified")
        self.assertEqual(paths["aot_recursive"]["callback_pairing"], "verified")
        levels = analysis.hook_plan_coverage["p1_b"]
        for level in ("A0", "A1", "A2", "A3"):
            self.assertEqual(levels[level], "verified")
        for level in ("A4", "A5"):
            self.assertEqual(levels[level], "unsupported")
        controls = levels["dart_controls"]
        for key in ("wrong_handle_ticket", "stale_ticket", "duplicate_completion", "stream_cancel"):
            self.assertEqual(controls[key], "verified")
        self.assertEqual(controls["cross_owner_ticket"], "not_exercised")
        summary = analyze_logcat._markdown(analysis)
        self.assertIn("| aot_returns | source_branch_identity | unknown |", summary)
        self.assertIn("| A3 | Cooperative int64 completion and yield rewrite | verified |", summary)
        self.assertIn("| cross_owner_ticket | not_exercised |", summary)

        # Extra logs from other cases must not expand a single selector's scope.
        for name in ("aot_returns", "aot_consumer", "hook_plan_async"):
            subset = [line.replace('"test":"all"', f'"test":"{name}"') for line in lines]
            selected = self._analyze(subset, expected_test=name)
            self.assertTrue(selected.passed)
            report = selected.hook_plan_coverage
            self.assertEqual(set(report.get("p1_a", {})), {name} if name == "aot_returns" else set())
            self.assertEqual("p1_b" in report, name == "hook_plan_async")

    def test_function_verdict_is_scoped_to_one_subscription(self) -> None:
        lines = _passing_lines()
        result = self._analyze(lines)
        functions = result.hook_plan_coverage["functions"]
        self.assertEqual(set(functions["Global.verifiedAbiInt64"]),
                         {"aot_full", "aot_artifact", "aot_consumer"})
        self.assertEqual(set(functions["HookPlanSubject.compute"]), {"hook_plan", "receiver_dispatch"})
        self.assertEqual(functions["Global.hookPlanAlias"]["hook_plan"]["evidence"]["inline"],
                         "compiler_frames_and_residual_call")
        self.assertEqual(functions["Global.semanticThrow"]["aot_exception"]["evidence"]["exception"],
                         "bound_handlers_and_unwind")
        self.assertEqual(functions["Global.hookPlanAsync"]["hook_plan_async"]["verified"],
                         ["entry", "continuation"])
        self.assertEqual(result.fixture_coverage.semantic_function_coverage, "not_established")
        self.assertTrue(all(row["verdict"] == "partial"
                            for group in functions.values() for row in group.values()))
        selected = self._analyze([line.replace('"test":"all"', '"test":"aot_returns"')
                                  for line in lines], expected_test="aot_returns")
        self.assertEqual(set(selected.hook_plan_coverage["functions"]), {"Global.semanticCalculate"})
        partial = self._analyze([line for line in lines if '"event":"suite"' not in line])
        row = partial.hook_plan_coverage["functions"]["Global.semanticCalculate"]["aot_returns"]
        self.assertEqual(row["verdict"], "not_verified")
        self.assertEqual(row["verified"], [])
        self.assertEqual(row["evidence"]["caller"], "observed_return_pcs")
        self.assertEqual(row["evidence"]["exception"], "unknown")

    def test_physical_sites_and_exits_are_independently_checked(self) -> None:
        lines = _passing_lines()
        scenarios = self._analyze(lines).hook_plan_coverage["scenarios"]
        self.assertEqual(scenarios["aot_recursive"]["target"]["unwinds"], 4)
        full = scenarios["aot_full"]["target"]
        self.assertEqual(full["physical_returns"], full["leaves"] - 1)
        returns = scenarios["aot_returns"]["target"]
        self.assertEqual(returns["returns"], [{"pc": 4096, "hits": 1}, {"pc": 4100, "hits": 3}])
        self.assertEqual(returns["callers"], [{"pc": 8192, "hits": 4}])
        self.assertTrue(returns["retained_after_unhook"])
        for old, new in (
            ("unwinds=4", "unwinds=3"), ("paired=1", "paired=0"), ("all=1", "all=0"),
            ("unclassified=0", "unclassified=1"), ("ret=2/2", "ret=1/2"),
            ("4096=1,4100=3", "4096=1,4096=3"), ("4096=1,4100=3", "4096=1,4100=2"),
            ("origins=8192=4", "origins=8192=3"), ("origins=8192=4", "origins=8193=4"),
            ("phase=restored", "phase=active"), ("physical=4", "physical=3"),
        ):
            with self.subTest(old=old, new=new):
                changed = [line.replace(old, new) for line in lines]
                self.assertNotEqual(changed, lines)
                self.assertFalse(self._analyze(changed).passed)
        split = [line.replace("callers=1", "callers=2").replace("8192=4", "8192=2,8196=2")
                 if "origins=8192=4" in line else line for line in lines]
        self.assertTrue(self._analyze(split).passed)
        self.assertFalse(self._analyze([line.replace("8196=2", "8192=2") for line in split]).passed)
        changed = [line.replace("8196=2", "8200=2") if "phase=restored" in line else line for line in split]
        self.assertFalse(self._analyze(changed).passed)

    def test_shared_epilogue_does_not_claim_distinct_returns(self) -> None:
        lines = [line.replace("ret=2/2 all=1", "ret=1/2 all=0").replace("4096=1,4100=3", "4096=4,4100=0")
                 if "returns=4096=1,4100=3" in line else line for line in _passing_lines()]
        report = self._analyze(lines)
        self.assertTrue(report.passed)
        path = report.hook_plan_coverage["p1_a"]["aot_returns"]
        self.assertEqual(path["distinct_return_sites"], "not_observed")
        self.assertEqual(path["source_branch_identity"], "unknown")
        self.assertFalse(report.hook_plan_coverage["scenarios"]["aot_returns"]["target"]["all_known_returns_observed"])

    def test_ticket_snapshots_survive_unhook_including_pending(self) -> None:
        lines = _passing_lines()
        tickets = self._analyze(lines).hook_plan_coverage["scenarios"]["hook_plan_async"]["tickets"]
        self.assertEqual(len(tickets), 10)
        self.assertEqual(tickets[7]["events"], [1, 0, 0, 0, 1])
        self.assertEqual(tickets[7]["transformed"], 1)
        self.assertTrue(tickets[-1]["suspended"])
        self.assertFalse(tickets[-1]["terminal"])
        for old, new in (("ticket=22 ", "ticket=21 "), ("transformed=1", "transformed=0"),
                         ("phase=removed events=1/0/0/0/0", "phase=removed events=1/1/1/0/0")):
            report = self._analyze([line.replace(old, new) for line in lines])
            self.assertFalse(report.passed)
            self.assertIsNone(report.hook_plan_coverage["scenarios"]["hook_plan_async"]["tickets"])

    def test_async_controls_require_distinct_ordered_native_results(self) -> None:
        lines = _passing_lines()
        indices = [i for i, line in enumerate(lines) if " control=" in line]
        self.assertEqual(len(indices), 5)
        for i in indices:
            for replacement in (lines[i].replace("pass=1", "pass=0"), lines[i] + " pass=0",
                                lines[i].replace("control=", "control=unknown_")):
                with self.subTest(receipt=replacement):
                    report = self._analyze(lines[:i] + [replacement] + lines[i + 1:])
                    self.assertFalse(report.passed)
                    case = report.hook_plan_coverage["scenarios"]["hook_plan_async"]
                    self.assertIn(replacement.partition("op=")[2], case["native"])
                    self.assertFalse(case["scenario_passed"])
        first, second = indices[:2]
        swapped = lines.copy()
        swapped[first], swapped[second] = lines[second], lines[first]
        self.assertFalse(self._analyze(swapped).passed)
        self.assertFalse(self._analyze([line for line in lines if " control=" not in line]).passed)

    def test_path_evidence_rejects_contradictions_and_incomplete_runs(self) -> None:
        for valid, invalid in (
            ('"source_branch_identity":"unknown"', '"source_branch_identity":"verified"'),
            ('"source_branch_identity":"unknown"', '"source_branch_identity":"unknown","distinct_return_sites":true'),
            ('"handlers_bound":true', '"handlers_bound":false'),
            ('"invalid_tickets":true', '"invalid_tickets":false'),
            ('"unhook_pending":true', '"unhook_pending":true,"cross_owner_ticket":true'),
            ("observed=7 leaves=3 exceptions=4", "observed=7 leaves=4 exceptions=3"),
            ("op=58 pass=1 status=0", "op=58 pass=0 status=0"),
            ('"event":"suite"', '"event":"incomplete"'),
        ):
            with self.subTest(invalid=invalid):
                analysis = self._analyze([line.replace(valid, invalid) for line in _passing_lines()])
                self.assertFalse(analysis.passed)
                report = analysis.hook_plan_coverage
                self.assertEqual(report["p1_a"]["aot_exception"]["finally_order"], "not_verified")
                self.assertEqual(report["p1_a"]["aot_returns"]["source_branch_identity"], "unknown")
                self.assertEqual(report["p1_b"]["A0"], "not_verified")
                self.assertEqual(report["p1_b"]["dart_controls"]["stale_ticket"], "not_verified")

    def test_aot_requires_unique_matching_native_plan_install_and_removal(self) -> None:
        lines = _passing_lines()
        partial = self._analyze([line for line in lines if '"name":"aot_live"' not in line])
        live = partial.hook_plan_coverage["scenarios"]["aot_live"]
        self.assertIsNone(live["receipt"])
        self.assertFalse(live["behavior_verified"])
        self.assertIn("target=evaluate install=0 handle=1", live["native"])
        for valid, invalid in (
            ("target_id=2 ", "target_id=3 "),  # Same Function as consumer, different plan.
            ("target=MethodSubject.evaluate", "target=StaticSubject.evaluate"),
            ("evidence=4", "evidence=2"),
            ("install=0 handle=1", "install=0 handle=0"),
            ("removed_mask=0", "removed_mask=1"),
            ("observed=7 leaves=3 exceptions=4", "observed=7 leaves=4 exceptions=3"),
            ("op=55 pass=1 status=0", "op=55 pass=0 status=0"),
        ):
            with self.subTest(field=valid):
                invalid_logs = [line.replace(valid, invalid) for line in lines]
                self.assertFalse(self._analyze(invalid_logs).passed)
        for index, line in enumerate(lines):
            if "DartPlantSemantic: target_id=0 " in line:
                self.assertFalse(self._analyze(lines[:index] + lines[index + 1:]).passed)
                self.assertFalse(self._analyze(lines + [line]).passed)

    def test_mode_and_runtime_tier_provenance_gate_verification(self) -> None:
        lines = _passing_lines()
        metadata = {**_metadata(), "android_api": "37", "guest_qemu": "1", "runtime_tier": "native"}
        report = self._analyze(lines, metadata)
        self.assertEqual((report.android_api, report.mode, report.emulator), ("37", "release", True))
        for mode, tier in (("profile", "native"), ("release", "translated-smoke")):
            report = analyze_logcat.analyze(
                "\n".join(lines), metadata, expected_flutter="3.22.3", expected_dart="3.4.4",
                expected_mode=mode, runtime_tier=tier,
            )
            self.assertFalse(report.passed)
            self.assertFalse(report.hook_plan_coverage["sites"]["dynamic_dispatch"]["behavior_verified"])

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
                             ("member_restored", False), ("suspendable_rewritten", False),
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
        plan = analysis.hook_plan_coverage
        self.assertTrue(plan["hook_plan_scenario_passed"])
        self.assertTrue(plan["scenarios"]["aot_consumer"]["scenario_passed"])
        self.assertFalse(plan["scenarios"]["aot_consumer"]["behavior_verified"])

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
            document = json.loads(output.read_text())
            receipt = document["fixture_coverage"]
        self.assertTrue(receipt["full_scenario_set_verified"])
        self.assertEqual(receipt["semantic_function_coverage"], "not_established")
        self.assertIn("Semantic function coverage: not established", analyze_logcat._markdown(analysis))
        plan = document["hook_plan_coverage"]
        self.assertTrue(plan["scenarios"]["aot_consumer"]["behavior_verified"])
        self.assertEqual(plan["scenarios"]["aot_recursive"]["receipt"]["exceptions"], 4)
        self.assertEqual(plan["sites"]["dynamic_dispatch"]["observed"], 32)
        self.assertEqual(plan["entry_pair"]["distinct_targets"], "not_exercised")
        summary = aggregate_runtime_reports._summary("Matrix", [document])
        self.assertIn("verified | not_exercised", summary)
        self.assertIn("Observed HookPlan evidence", summary)
        self.assertIn("4 | 2 | 2/2 | 2/1 | 10 | PASS", summary)
        self.assertIn("Embedded AOT HookPlan", summary)
        self.assertIn("Pure Dart semantics", summary)
        subset = aggregate_runtime_reports._summary("Matrix", [{**document, "test": "method_all",
            "mode": "profile", "emulator": True, "runtime_tier": "translated-smoke", "android_api": "37",
            "hook_plan_coverage": {}}])
        self.assertIn("profile | translated-smoke | 37 | yes | method_all", subset)
        self.assertIn("Pure Dart semantics", subset)
        self.assertNotIn("Embedded AOT HookPlan", subset)

    def test_cli_writes_failure_evidence_for_duplicate_nested_keys(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lines = [line.replace('"negative":true', '"negative":false,"negative":true')
                     if '"name":"aot_live"' in line else line for line in _passing_lines()]
            (root / "log").write_text("\n".join(lines))
            (root / "meta").write_text(json.dumps(_metadata()))
            args = ["analyze_logcat.py", "--log", str(root / "log"), "--metadata", str(root / "meta"),
                    "--flutter", "3.22.3", "--dart", "3.4.4", "--mode", "release",
                    "--junit", str(root / "junit.xml"), "--report-json", str(root / "report.json"),
                    "--summary-md", str(root / "report.md")]
            with patch.object(sys, "argv", args), redirect_stdout(io.StringIO()):
                self.assertEqual(analyze_logcat.main(), 1)
            xml = ET.parse(root / "junit.xml")
            self.assertIsNotNone(xml.find("./testcase[@name='Scenario aot_live']/failure"))
            self.assertIn("duplicate event field", (root / "report.json").read_text())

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
