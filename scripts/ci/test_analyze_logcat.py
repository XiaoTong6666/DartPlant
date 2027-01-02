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
from common import (
    AOT_SCENARIOS, BEHAVIOR_SCENARIOS, CALLER_DIRECT_RELATION_CHECKS, COMMON_RUNTIME_SCENARIOS, METHOD_SCENARIOS,
    FRAMEWORK_BACK_HOOK_CHECKS,
    NATIVE_RECEIVER_SUBTYPE_CHECKS, NATIVE_RECEIVER_TYPE_CHECKS, RUNTIME_SCENARIOS,
)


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


def _dispatch_native_lines() -> list[str]:
    rows = ["phase=types pass=1 seeds=3 strong=3 observer_targets=2 abi=2 verified=1"]
    for index, (caller, start, target, entry, cid) in enumerate((
        ("hookPlanDynamic", 4096, "HookPlanSubject", 8192, 300),
        ("hookPlanChecked", 4224, "HookPlanBase", 8320, 301),
        ("hookPlanDynamic", 4096, "HookPlanBase", 8320, 301),
        ("hookPlanChecked", 4224, "HookPlanSubject", 8192, 300),
    )):
        rows.append(f"phase=relation member={index} caller={caller} target={target}.compute "
                    f"library=package:dartplant_fixture/main.dart caller_start={start} "
                    f"caller_size=64 offset=16 call_pc={start + 16} instruction=3594453504 "
                    f"target_entry={entry} target_start={entry} target_size=64 entry=0 "
                    f"evidence=15995 class_id={cid} parameters=1 exact=1 generation=3 "
                    "engine=1 group=1 image=1 epoch=1 oracle_matches=1")
    rows.extend([
        "phase=observed pass=1 proofs=4 functions=2 observer_enter=6 observer_leave=6 "
        "generic_rejected=2 same_cid=1 generic_native_different=2 checkpoints=9 observers_removed=1 failures=0",
        "phase=planned pass=1 members=4 physical=2 installed=0 admission=0 "
        "complete_target_set=0 source_types_released=3 old_api_rejected=1",
        "phase=rollback pass=1 attempts=2 unhooks=1 active_handle=0 "
        "enter=0 leave=0 admission=0 complete_target_set=0",
        "phase=installed pass=1 members=4 physical=2 installed=4 admission=1 "
        "complete_target_set=0 enter=0 leave=0",
    ])
    for index, physical in enumerate((0, 1, 1, 0)):
        rows.append(f"phase=active_member member={index} physical={physical} coverage=5 "
                    "entries=1 leaves=1 unwinds=0")
    rows.extend([
        "phase=active pass=1 checkpoints=9 enter=4 leave=4 original=6 "
        "generic_filtered=2 negative_filtered=3 failures=0 admission=1 complete_target_set=0",
        "phase=unhooked pass=1 members=4 physical=2 installed=0 admission=0 "
        "complete_target_set=0 enter=4 leave=4",
    ])
    for index, physical in enumerate((0, 1, 1, 0)):
        rows.append(f"phase=restored_member member={index} physical={physical} coverage=4 "
                    "entries=1 leaves=1 unwinds=0")
    rows.append("phase=restored pass=1 checkpoints=9 enter=4 leave=4 original=6 "
                "callbacks_after_unhook=0 failures=0 admission=0 complete_target_set=0 resources_released=1")
    return ["DartPlantDispatchSet: " + row for row in rows]


def _framework_native_lines() -> list[str]:
    rows = ["phase=seeded pass=1 seeds=1 strong=1 abi=artifact_assisted"]
    cls = ("_MixinApplication158&BindingBase&GestureBinding&SchedulerBinding&ServicesBinding&"
           "PaintingBinding&SemanticsBinding&RendererBinding&WidgetsBinding@18353248")
    for member, function in enumerate(("_handleStartBackGesture", "_handleUpdateBackGestureProgress",
                                       "_handleCancelBackGesture", "_handleCommitBackGesture")):
        entry = 8192 + member * 128
        pc = 4100 + member * 4
        instruction = 0x94000000 | ((entry - pc) // 4 & 0x03ffffff)
        async_member = member == 3
        rows.append(
            f"phase=target member={member} origin_library=package:flutter/src/widgets/binding.dart "
            f"library=dart:mixin_deduplication class={cls} function={function} runtime_function={function}@102893 "
            "entry=0 live=1 unique=1 code_exact=1 receipt=stable_live_directory stable_slot=1 "
            f"function_ptr=0 code_ptr=0 owner_class=300 owner_function={member} "
            f"target_entry={entry} target_start={entry} target_size=64 requested=1 proven=1 physical=1 "
            f"abi=2 verified=1 parameters={2 if member < 2 else 1} suspendable={int(async_member)} "
            "abi_source=artifact_assisted "
            f"callback_mode={'observe_entry' if async_member else 'typed_sync'} "
            f"receiver_proof={'unsupported' if async_member else 'exact'} "
            f"runtime_type={'unsupported' if async_member else 'WidgetsFlutterBinding'} "
            f"receiver_class_id={0 if async_member else 350} "
            f"snapshot_hash={'a' * 32} app_build_id={'b' * 32} code_fingerprint={member + 1:016x} "
            "generation=3 engine=1 group=1 image=1 epoch=1")
        rows.append(
            f"phase=relation member={member} origin_library=package:flutter/src/widgets/binding.dart "
            f"caller_library=dart:mixin_deduplication caller_class={cls} caller=_handleBackGestureInvocation "
            "runtime_caller=_handleBackGestureInvocation@102893 "
            f"caller_start=4096 caller_size=64 offset={pc - 4096} call_pc={pc} instruction={instruction} "
            f"direct_target={entry} target_entry={entry} live=1 unique=1 code_exact=1 stable_slot=1 "
            "owner_class=300 owner_function=7 caller_fingerprint=0000000000000010 "
            "generation=3 engine=1 group=1 image=1 epoch=1")
    counts = ("pass=1 start=3 update=2 cancel=1 commit=2 sync_enter=6 sync_leave=6 "
              "receiver_proofs=6 receiver_class_id=350 async_enter=2 async_leave=0 "
              "async_receiver_unsupported=2 checkpoints=8 failures=0")
    rows.extend([
        "phase=observed " + counts,
        "phase=rollback pass=1 attempts=1 unhooks=1 active_handles=0 admission=0 callbacks=0",
        "phase=installed pass=1 plans=4 physical=4 complete_function=0 complete_async=0",
        "phase=active " + counts,
        "phase=unhooked pass=1 plans=4 physical=4 active_handles=0 admission=0",
        "phase=restored " + counts + " callbacks_after_unhook=0 resources_released=1",
    ])
    return ["DartPlantFrameworkBack: " + row for row in rows]


def _framework_passing_lines(selector: str = "framework_back") -> list[str]:
    lines = []
    for line in _passing_lines():
        if '"name":"framework_back"' in line:
            lines.extend(_framework_native_lines())
            lines.append(_event(event="scenario", name="framework_back", state="pass",
                                scope="flutter_framework", observer_policy="all",
                                hook_scope="framework_method_entries", abi_source="artifact_assisted",
                                async_scope="entry_observation", checks=dict.fromkeys(FRAMEWORK_BACK_HOOK_CHECKS, True)))
        else:
            lines.append(line.replace("3.22.3", "3.44.1").replace("3.4.4", "3.12.1")
                         .replace('"test":"all"', f'"test":"{selector}"'))
    return lines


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
            fields = dict(scope="hook_plan", relation_scope="observed_exact_receiver",
                          abi_source="artifact_assisted", complete_target_set=False,
                          checks=dict.fromkeys(BEHAVIOR_SCENARIOS[name][1], True))
            lines.extend(_dispatch_native_lines())
        elif name == "receiver_native_type":
            fields = dict(scope="native_receiver_type",
                          checks=dict.fromkeys(NATIVE_RECEIVER_TYPE_CHECKS, True),
                          rounds=2, cases=28, supported_cases=16, unsupported_cases=12,
                          gc_allocations=65536, receiver_relocated=False, require_relocation=False,
                          comparison="exact_runtime_type", oracle="Dart_runtimeType_equality")
            lines.append("DartPlantReceiverType: install status=0 abi=2 verified=1 parameters=5 "
                         "requested=0x1 proven=0x1 targets=1")
            lines.extend("DartPlantReceiverType: pass=1 rounds=2 cases=28 enter=56 leave=56 "
                         "original=56 proofs=112 exact=32 different=32 unsupported=48 "
                         "failures=0 gc_attempts=1 allocations=65536 relocated=0 "
                         f"require_relocation=0 active={active}" for active in (1, 0))
        elif name == "receiver_native_subtype":
            fields = dict(scope="native_receiver_subtype",
                          checks=dict.fromkeys(NATIVE_RECEIVER_SUBTYPE_CHECKS, True),
                          rounds=2, cases=32, supported_cases=24, true_cases=16, false_cases=8,
                          unsupported_cases=8, receiver_classes=7, gc_allocations=65536,
                          receiver_relocated=False, comparison="receiver_subtype", oracle="Dart_is")
            lines.append("DartPlantReceiverSubtype: install status=0 abi=2 verified=1 parameters=5 "
                         "requested=0x1 proven=0x1 targets=1")
            lines.extend(f"DartPlantReceiverSubtype: phase={phase} pass=1 rounds=2 cases=32 "
                         "enter=64 leave=64 original=64 proofs=128 subtype=64 not_subtype=32 "
                         "unsupported=32 failures=0 gc_attempts=1 allocations=65536 relocated=0 "
                         f"receiver_classes=7 active={active}"
                         for phase, active in (("active", 1), ("unhooked", 0)))
        elif name == "caller_direct_relations":
            fields = dict(scope="retained_same_image_direct_calls", discovery_source="live_vm_code",
                          oracle="exact_compiler_sidecar_and_Dart", caller_graph_complete=False,
                          rounds=16, selected_callers=2, calls_per_round=4, original_calls=48,
                          checks=dict.fromkeys(CALLER_DIRECT_RELATION_CHECKS, True))
            lines.append("DartPlantCallerDiscovery: phase=discovered pass=1 relations=4 "
                         "scanned_callers=8 scanned_bytes=1024 direct_calls=12 shared_callers=1 "
                         "unsupported_callers=3 retained_scope_complete=0 selected=2 "
                         "oracle_matches=2 decoy_relations=0 scope=retained_same_image caller_graph_complete=0")
            for caller, pc in (("hookPlanDirect", 4100), ("hookPlanOptimized", 4164)):
                lines.append(f"DartPlantCallerDiscovery: caller={caller} offset=4 size=64 "
                             f"entry_mask=3 evidence=3323 call_pc={pc} target=8192 "
                             "generation=3 engine=1 group=1 image=1 epoch=1")
            lines.append("DartPlantCallerDiscovery: phase=installed pass=1 selected=2 enter=0 leave=0 active=1")
            lines.extend(f"DartPlantCallerDiscovery: phase={phase} pass=1 rounds=16 enter=32 leave=32 "
                         "original=48 direct=16 optimized=16 filtered=32 checkpoints=64 failures=0 "
                         f"active={active}" for phase, active in (("active", 1), ("restored", 0)))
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


class FrameworkBackEvidenceTest(unittest.TestCase):
    def _analyze(self, lines: list[str], *, selector: str = "framework_back", metadata: dict | None = None):
        return analyze_logcat.analyze("\n".join(lines), metadata or _metadata(),
                                     expected_flutter="3.44.1", expected_dart="3.12.1", expected_test=selector)

    def _assert_rejected(self, lines: list[str]) -> None:
        report = self._analyze(lines)
        self.assertFalse(report.passed)
        self.assertFalse(next(check for check in report.checks if check.name == "Scenario framework_back").passed)
        self.assertFalse(report.hook_plan_coverage["scenarios"]["framework_back"]["behavior_verified"])

    def test_framework_hooks_require_their_own_native_receipts_in_both_scopes(self) -> None:
        for selector in ("framework_back", "all"):
            with self.subTest(selector=selector):
                report = self._analyze(_framework_passing_lines(selector), selector=selector)
                self.assertTrue(report.passed, [check for check in report.checks if not check.passed])
                expected = 1 if selector == "framework_back" else len(AOT_SCENARIOS) + 4
                self.assertEqual(report.fixture_coverage.required_hook_plan_scenarios, expected)
                self.assertEqual(report.fixture_coverage.verified_hook_plan_scenarios, expected)
                self.assertEqual(report.fixture_coverage.semantic_function_coverage, "not_established")
                case = report.hook_plan_coverage["scenarios"]["framework_back"]
                proof = case["framework_hook"]
                self.assertTrue(case["scenario_passed"])
                self.assertEqual(case["hook_scope"], "framework_method_entries")
                self.assertEqual((proof["sync_entries"], proof["sync_leaves"], proof["receiver_proofs"]), (6, 6, 6))
                self.assertEqual((proof["async_entries"], proof["async_leaves"]), (2, 0))
                self.assertEqual(proof["async_receiver_proof"], "unsupported")
                self.assertEqual(proof["continuation"], "not_observed")
                self.assertFalse(proof["complete_function"])
                self.assertFalse(proof["complete_async"])
                functions = report.hook_plan_coverage["functions"]
                framework = {key: value["framework_back"] for key, value in functions.items()
                             if "framework_back" in value}
                self.assertEqual(len(framework), 4)
                commit = next(value for key, value in framework.items() if key.endswith("._handleCommitBackGesture"))
                self.assertEqual(set(commit["verified"]), {"entry", "caller", "abi"})
                for dimension in ("dispatch", "return", "continuation", "inline", "exception"):
                    self.assertEqual(commit["evidence"][dimension], "unknown")
                text = analyze_logcat._markdown(report)
                self.assertIn("framework_method_entries", text)
                self.assertIn("entry_observation", text)

    def test_legacy_channel_behavior_has_no_framework_function_claim(self) -> None:
        for flutter, dart in (("3.22.3", "3.4.4"), ("3.24.0", "3.5.0")):
            lines = [line.replace("3.22.3", flutter).replace("3.4.4", dart) for line in _passing_lines()]
            report = analyze_logcat.analyze("\n".join(lines), _metadata(), expected_flutter=flutter,
                                           expected_dart=dart, expected_test="all")
            self.assertTrue(report.passed)
            case = report.hook_plan_coverage["scenarios"]["framework_back"]
            self.assertEqual(case["hook_scope"], "channel_behavior")
            self.assertIsNone(case["framework_hook"])
            self.assertFalse(any("framework_back" in subscriptions
                                 for subscriptions in report.hook_plan_coverage["functions"].values()))
            self.assertIn("channel_behavior", analyze_logcat._markdown(report))
            unexpected = analyze_logcat.analyze("\n".join(lines + _framework_native_lines()), _metadata(),
                                                expected_flutter=flutter, expected_dart=dart)
            self.assertFalse(unexpected.passed)
            self.assertIsNone(unexpected.hook_plan_coverage["scenarios"]["framework_back"]["framework_hook"])
            self.assertFalse(any("framework_back" in subscriptions
                                 for subscriptions in unexpected.hook_plan_coverage["functions"].values()))

    def test_dart_framework_flags_cannot_replace_real_hook_evidence(self) -> None:
        lines = _framework_passing_lines()
        self._assert_rejected([line for line in lines if "DartPlantFrameworkBack:" not in line])
        old = [line.replace("3.22.3", "3.44.1").replace("3.4.4", "3.12.1")
               .replace('"observer_policy":"first"', '"observer_policy":"all"')
               .replace('"test":"all"', '"test":"framework_back"') for line in _passing_lines()]
        self._assert_rejected(old)
        self._assert_rejected(old + _framework_native_lines())

    def test_native_rows_are_required_once_and_in_transaction_order(self) -> None:
        lines = _framework_passing_lines()
        native = [index for index, line in enumerate(lines) if "DartPlantFrameworkBack:" in line]
        for position, index in enumerate(native):
            with self.subTest(position=position):
                self._assert_rejected(lines[:index] + lines[index + 1:])
                self._assert_rejected(lines[:index] + [lines[index]] + lines[index:])
                if position:
                    reordered = lines.copy()
                    previous = native[position - 1]
                    reordered[previous], reordered[index] = reordered[index], reordered[previous]
                    self._assert_rejected(reordered)

    def test_framework_receipts_cannot_be_borrowed_from_another_process_or_run(self) -> None:
        lines = _framework_passing_lines()
        for index, line in enumerate(lines):
            if "DartPlantFrameworkBack:" not in line:
                continue
            with self.subTest(row=line.partition("phase=")[2].partition(" ")[0]):
                missing = lines[:index] + lines[index + 1:]
                foreign = f"01-01 12:15:00.306 11111 11111 I {line}"
                self._assert_rejected(missing + [foreign])
                wrapped = [line] + _run_segment("run-current", "current", missing) + [line]
                report = self._analyze(wrapped, metadata={**_metadata(), "fixture_run_id": "run-current"})
                self.assertFalse(report.passed)
                self.assertFalse(report.hook_plan_coverage["scenarios"]["framework_back"]["scenario_passed"])
        old = _run_segment("run-old", "old", lines)
        fresh = _run_segment("run-current", "current",
                             [line for line in lines if "DartPlantFrameworkBack:" not in line])
        report = self._analyze(old + fresh, metadata={**_metadata(), "fixture_run_id": "run-current"})
        self.assertFalse(report.passed)

    def test_function_and_code_identity_is_not_inferred_from_a_method_name(self) -> None:
        native = _framework_native_lines()
        mutations = (
            ("origin_library=package:flutter/src/widgets/binding.dart", "origin_library=package:decoy/binding.dart"),
            ("library=dart:mixin_deduplication", "library=package:flutter/src/widgets/binding.dart"),
            ("library=dart:mixin_deduplication", "library=package:dartplant_fixture/main.dart"),
            ("_MixinApplication158", "WidgetsFlutterBinding"),
            ("&WidgetsBinding", "&RendererBinding"),
            ("function=_handleStartBackGesture ", "function=_handleCommitBackGesture "),
            ("runtime_function=_handleStartBackGesture@102893", "runtime_function=_handleStartBackGesture@98234"),
            ("live=1", "live=0"), ("unique=1", "unique=0"), ("code_exact=1", "code_exact=0"),
            ("receipt=stable_live_directory", "receipt=artifact_only"),
            ("stable_slot=1", "stable_slot=0"), ("function_ptr=0", "function_ptr=8193"),
            ("code_ptr=0", "code_ptr=9001"), ("owner_class=300", "owner_class=0"),
            ("owner_function=0", "owner_function=4294967295"),
            ("target_start=8192", "target_start=8196"), ("target_size=64", "target_size=0"),
            ("target_entry=8192", "target_entry=8193"),
            ("snapshot_hash=" + "a" * 32, "snapshot_hash=" + "c" * 32),
            ("app_build_id=" + "b" * 32, "app_build_id=" + "d" * 32),
            ("code_fingerprint=0000000000000001", "code_fingerprint=unknown"),
        )
        for valid, invalid in mutations:
            with self.subTest(field=valid):
                bad = native.copy()
                self.assertIn(valid, bad[1])
                bad[1] = bad[1].replace(valid, invalid)
                self.assertIsNone(hook_plan_evidence.framework_back_receipt(
                    hook_plan_evidence.aot_native_receipts("\n".join(bad))["framework_back"]))
        for marker in ("unique=1", "&WidgetsBinding", "origin_library=package:flutter/src/widgets/binding.dart"):
            replacement = {"unique=1": "unique=0", "&WidgetsBinding": "&RendererBinding",
                           "origin_library=package:flutter/src/widgets/binding.dart": "origin_library=dart:ui"}[marker]
            self._assert_rejected([line.replace(marker, replacement) if "DartPlantFrameworkBack:" in line else line
                                   for line in _framework_passing_lines()])

    def test_full_owner_and_stable_slots_must_match_across_every_target_and_caller(self) -> None:
        native = _framework_native_lines()
        for index in range(1, 9):
            for key, value in (("generation", 3), ("engine", 1), ("group", 1), ("image", 1), ("epoch", 1)):
                for replacement in (0, value + 1, 1 << 64):
                    with self.subTest(row=index, owner=key, value=replacement):
                        bad = native.copy()
                        bad[index] = bad[index].replace(f"{key}={value}", f"{key}={replacement}")
                        self.assertIsNone(hook_plan_evidence.framework_back_receipt(
                            hook_plan_evidence.aot_native_receipts("\n".join(bad))["framework_back"]))
        for index, valid, invalid in (
            (3, "owner_function=1", "owner_function=0"),
            (4, "owner_function=7", "owner_function=8"),
            (2, "owner_function=7", "owner_function=0"),
            (3, "owner_class=300", "owner_class=301"),
            (2, "caller_fingerprint=0000000000000010", "caller_fingerprint=0000000000000011"),
            (2, "_MixinApplication158", "_MixinApplication159"),
        ):
            with self.subTest(row=index, identity=valid):
                bad = native.copy()
                bad[index] = bad[index].replace(valid, invalid)
                self.assertIsNone(hook_plan_evidence.framework_back_receipt(
                    hook_plan_evidence.aot_native_receipts("\n".join(bad))["framework_back"]))

    def test_shared_payloads_do_not_masquerade_as_four_unique_framework_functions(self) -> None:
        rows = hook_plan_evidence.aot_native_receipts("\n".join(_framework_native_lines()))["framework_back"]
        # Keep the second BL and its target consistent while moving its entire
        # payload into the first Function's code range.
        rows[3] = rows[3].replace("target_entry=8320", "target_entry=8224").replace("target_start=8320", "target_start=8224")
        fields = dict(part.split("=", 1) for part in rows[4].split())
        instruction = 0x94000000 | ((8224 - int(fields["call_pc"])) // 4 & 0x03ffffff)
        rows[4] = rows[4].replace("direct_target=8320", "direct_target=8224").replace("target_entry=8320", "target_entry=8224")
        rows[4] = rows[4].replace("instruction=" + fields["instruction"], f"instruction={instruction}")
        self.assertIsNone(hook_plan_evidence.framework_back_receipt(rows))

    def test_direct_call_receipts_are_independently_decoded_and_range_checked(self) -> None:
        lines = _framework_passing_lines()
        relation = next(line for line in lines if "DartPlantFrameworkBack: phase=relation member=0" in line)
        fields = dict(part.split("=", 1) for part in relation.partition(": ")[2].split())
        for valid, invalid in (
            ("caller=_handleBackGestureInvocation ", "caller=frameworkBackChannelFixture "),
            ("runtime_caller=_handleBackGestureInvocation@102893", "runtime_caller=_handleBackGestureInvocation@12"),
            ("caller_library=dart:mixin_deduplication", "caller_library=package:decoy/binding.dart"),
            ("offset=4", "offset=64"), ("call_pc=4100", "call_pc=4104"),
            ("caller_size=64", "caller_size=3"),
            ("instruction=" + fields["instruction"], "instruction=2483027968"),  # BL with a different destination.
            ("instruction=" + fields["instruction"], "instruction=3594453504"),  # BLR cannot prove this direct call.
            ("direct_target=8192", "direct_target=8196"),
            ("target_entry=8192", "target_entry=8196"), ("unique=1", "unique=0"),
        ):
            with self.subTest(field=valid):
                self.assertIn(valid, relation)
                self._assert_rejected([line.replace(valid, invalid) if line == relation else line for line in lines])
        # A backward BL has a signed 26-bit immediate, which remains a valid receipt.
        backwards = []
        for line in lines:
            if "DartPlantFrameworkBack: phase=relation " in line:
                fields = dict(part.split("=", 1) for part in line.partition(": ")[2].split())
                pc = 16384 + int(fields["offset"])
                instruction = 0x94000000 | ((int(fields["direct_target"]) - pc) // 4 & 0x03ffffff)
                line = line.replace("caller_start=4096", "caller_start=16384")
                line = line.replace("call_pc=" + fields["call_pc"], f"call_pc={pc}")
                line = line.replace("instruction=" + fields["instruction"], f"instruction={instruction}")
            backwards.append(line)
        self.assertTrue(self._analyze(backwards).passed)

    def test_typed_sync_evidence_requires_exact_native_receiver_and_artifact_abi(self) -> None:
        lines = _framework_passing_lines()
        for member in range(3):
            target = next(line for line in lines if f"phase=target member={member}" in line)
            for valid, invalid in (
                ("abi=2", "abi=1"), ("verified=1", "verified=0"),
                ("abi_source=artifact_assisted", "abi_source=live_guess"),
                ("parameters=" + str(2 if member < 2 else 1), "parameters=0"),
                ("callback_mode=typed_sync", "callback_mode=observe_entry"),
                ("receiver_proof=exact", "receiver_proof=subtype"),
                ("runtime_type=WidgetsFlutterBinding", "runtime_type=WidgetsBinding"),
                ("receiver_class_id=350", "receiver_class_id=351"),
                ("receiver_class_id=350", "receiver_class_id=0"),
                ("suspendable=0", "suspendable=1"),
                ("requested=1", "requested=3"), ("proven=1", "proven=0"), ("physical=1", "physical=2"),
            ):
                with self.subTest(member=member, field=valid):
                    self._assert_rejected([line.replace(valid, invalid) if line == target else line for line in lines])

    def test_async_commit_can_claim_entry_observation_only(self) -> None:
        lines = _framework_passing_lines()
        for valid, invalid in (
            ("callback_mode=observe_entry", "callback_mode=typed_sync"),
            ("receiver_proof=unsupported", "receiver_proof=exact"),
            ("runtime_type=unsupported", "runtime_type=WidgetsFlutterBinding"),
            ("receiver_class_id=0", "receiver_class_id=350"),
            ("async_leave=0", "async_leave=2"), ("async_receiver_unsupported=2", "async_receiver_unsupported=0"),
            ("suspendable=1", "suspendable=0"), ("complete_function=0", "complete_function=1"),
            ("complete_async=0", "complete_async=1"),
            ('"async_scope":"entry_observation"', '"async_scope":"future_completion"'),
        ):
            with self.subTest(field=valid):
                self._assert_rejected([line.replace(valid, invalid) for line in lines])

    def test_callback_batches_rollback_and_unhook_must_all_be_complete(self) -> None:
        lines = _framework_passing_lines()
        for valid, invalid in (
            ("start=3", "start=2"), ("update=2", "update=3"), ("cancel=1", "cancel=0"),
            ("commit=2", "commit=1"), ("sync_enter=6", "sync_enter=5"), ("sync_leave=6", "sync_leave=5"),
            ("receiver_proofs=6", "receiver_proofs=5"), ("async_enter=2", "async_enter=3"),
            ("checkpoints=8", "checkpoints=7"), ("failures=0", "failures=1"),
            ("attempts=1", "attempts=0"), ("unhooks=1", "unhooks=0"), ("callbacks=0", "callbacks=1"),
            ("active_handles=0", "active_handles=1"), ("admission=0", "admission=1"),
            ("plans=4", "plans=3"), ("physical=4", "physical=3"),
            ("callbacks_after_unhook=0", "callbacks_after_unhook=1"),
            ("resources_released=1", "resources_released=0"),
        ):
            with self.subTest(field=valid):
                # A wrong stage cannot be rescued by matching counts elsewhere.
                index = next(index for index, line in enumerate(lines) if valid in line and "DartPlantFrameworkBack:" in line)
                changed = lines.copy()
                changed[index] = changed[index].replace(valid, invalid)
                self._assert_rejected(changed)

    def test_dart_receipt_requires_exact_fields_boolean_checks_and_one_scenario(self) -> None:
        lines = _framework_passing_lines()
        index = next(index for index, line in enumerate(lines) if '"name":"framework_back"' in line)
        event = json.loads(lines[index].partition(analyze_logcat.CI_PREFIX)[2])
        bad = [dict(event, error="native_failure"), dict(event, unexpected=True), dict(event, checks={})]
        for key in event:
            omitted = event.copy()
            del omitted[key]
            bad.append(omitted)
        for key in FRAMEWORK_BACK_HOOK_CHECKS:
            for replacement in (1, False, None):
                checks = event["checks"].copy()
                if replacement is None:
                    del checks[key]
                else:
                    checks[key] = replacement
                bad.append(dict(event, checks=checks))
        for invalid in bad:
            with self.subTest(receipt=invalid):
                self._assert_rejected(lines[:index] + [_event(**invalid)] + lines[index + 1:])
        self._assert_rejected(lines[:index] + [lines[index]] + lines[index:])

    def test_malformed_native_fields_and_errors_cannot_be_ignored(self) -> None:
        lines = _framework_passing_lines()
        index = next(index for index, line in enumerate(lines) if "phase=target member=0" in line)
        for suffix in (" unique=1", " unexpected=1", " failure=missing_owner"):
            changed = lines.copy()
            changed[index] += suffix
            self._assert_rejected(changed)
        for replacement in ("-1", "0x1", "true", "1" * 1000):
            changed = lines.copy()
            changed[index] = changed[index].replace("target_size=64", "target_size=" + replacement)
            self._assert_rejected(changed)
        self._assert_rejected(lines + ["DartPlantFrameworkBack: failure=unsupported operation=install"])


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
        for name in ("hook_plan", "hook_plan_async", "receiver_native_type", "receiver_native_subtype", "caller_direct_relations", *AOT_SCENARIOS,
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
                    base = _framework_passing_lines("all") if flutter == "3.44.1" else _passing_lines()
                    lines = [line.replace("3.22.3", flutter).replace("3.4.4", dart)
                             .replace(f'"observer_policy":"{policy or "first"}"', f'"observer_policy":"{claimed}"')
                             for line in base]
                    report = analyze_logcat.analyze("\n".join(lines), _metadata(), expected_flutter=flutter,
                                                    expected_dart=dart, expected_test="all")
                    self.assertEqual(report.passed, claimed == policy)

    def test_native_receiver_requires_its_own_receipt_in_hook_plan_aggregate(self) -> None:
        for selector in ("receiver_native_type", "hook_plan", "all"):
            lines = [line.replace('"test":"all"', f'"test":"{selector}"')
                     for line in _passing_lines()]
            self.assertTrue(self._analyze(lines, expected_test=selector).passed)
            missing = [line for line in lines if '"name":"receiver_native_type"' not in line]
            report = self._analyze(missing, expected_test=selector)
            self.assertFalse(report.passed)
            self.assertFalse(next(check for check in report.checks
                                  if check.name == "Scenario receiver_native_type").passed)

    def test_native_receiver_rejects_missing_or_contradictory_native_proof(self) -> None:
        lines = _passing_lines()
        native = [line for line in lines if line.startswith("DartPlantReceiverType:")]
        self.assertEqual(len(native), 3)
        invalid = [
            [line for line in lines if line not in native],
            *[[line for line in lines if line != item] for item in native],
            *[lines + [item] for item in native],
            [line.replace("proofs=112", "proofs=0") for line in lines],
            [line.replace("unsupported=48", "unsupported=0") for line in lines],
            [line.replace("different=32", "different=0") for line in lines],
            [line.replace("requested=0x1 proven=0x1", "requested=0x1 proven=0x0") for line in lines],
            [line.replace("failures=0", "failures=1") if line in native else line for line in lines],
            [line.replace("allocations=65536", "allocations=0") for line in lines],
            [line.replace("active=0", "active=1") if line in native else line for line in lines],
            [line if line not in native else f"12-31 12:15:00.306 11111 11111 I {line}"
             for line in lines],
        ]
        for index, bad in enumerate(invalid):
            with self.subTest(case=index):
                report = self._analyze(bad)
                self.assertFalse(report.passed)
                self.assertFalse(report.hook_plan_coverage["scenarios"]["receiver_native_type"]["scenario_passed"])

    def test_native_receiver_supported_families_and_modes(self) -> None:
        for flutter, dart in (("3.22.3", "3.4.4"), ("3.24.0", "3.5.0"), ("3.44.1", "3.12.1")):
            for mode in ("release", "profile"):
                with self.subTest(flutter=flutter, mode=mode):
                    lines = [line.replace("3.22.3", flutter).replace("3.4.4", dart)
                             .replace('"mode":"release"', f'"mode":"{mode}"')
                             .replace('"test":"all"', '"test":"receiver_native_type"')
                             for line in _passing_lines()]
                    report = analyze_logcat.analyze("\n".join(lines), _metadata(),
                                                    expected_flutter=flutter, expected_dart=dart,
                                                    expected_test="receiver_native_type", expected_mode=mode)
                    self.assertTrue(report.passed, [check for check in report.checks if not check.passed])
                    self.assertEqual(report.hook_plan_coverage["scenarios"]["receiver_native_type"]
                                     ["receipt"]["scope"], "native_receiver_type")

    def test_native_receiver_optional_relocation_requires_matching_native_observation(self) -> None:
        lines = [line.replace('"receiver_relocated":false', '"receiver_relocated":true')
                 .replace('"require_relocation":false', '"require_relocation":true')
                 .replace("relocated=0 require_relocation=0", "relocated=1 require_relocation=1")
                 if '"name":"receiver_native_type"' in line or line.startswith("DartPlantReceiverType:") else line
                 for line in _passing_lines()]
        self.assertTrue(self._analyze(lines).passed)
        for old, new in (('"receiver_relocated":true', '"receiver_relocated":false'),
                         ("relocated=1 require_relocation=1", "relocated=0 require_relocation=1")):
            with self.subTest(field=old):
                self.assertFalse(self._analyze([line.replace(old, new) for line in lines]).passed)

    def test_native_subtype_requires_its_own_receipt_in_hook_plan_aggregate(self) -> None:
        for selector in ("receiver_native_subtype", "hook_plan", "all"):
            lines = [line.replace('"test":"all"', f'"test":"{selector}"')
                     for line in _passing_lines()]
            self.assertTrue(self._analyze(lines, expected_test=selector).passed)
            missing = [line for line in lines if '"name":"receiver_native_subtype"' not in line]
            report = self._analyze(missing, expected_test=selector)
            self.assertFalse(report.passed)
            self.assertFalse(next(check for check in report.checks
                                  if check.name == "Scenario receiver_native_subtype").passed)

    def test_native_subtype_rejects_missing_duplicate_or_contradictory_native_proof(self) -> None:
        lines = _passing_lines()
        native = [line for line in lines if line.startswith("DartPlantReceiverSubtype:")]
        self.assertEqual(len(native), 3)
        invalid = [
            [line for line in lines if line not in native],
            *[[line for line in lines if line != item] for item in native],
            *[lines + [item] for item in native],
        ]
        for old, new in (
            ("status=0", "status=1"), ("abi=2", "abi=1"), ("verified=1", "verified=0"),
            ("parameters=5", "parameters=4"), ("proven=0x1", "proven=0x0"),
            ("targets=1", "targets=2"), ("pass=1", "pass=0"), ("rounds=2", "rounds=1"),
            ("cases=32", "cases=24"), ("enter=64", "enter=63"), ("leave=64", "leave=65"),
            ("original=64", "original=128"), ("proofs=128", "proofs=64"),
            ("subtype=64", "subtype=0"), ("not_subtype=32", "not_subtype=0"),
            ("unsupported=32", "unsupported=0"), ("failures=0", "failures=1"),
            ("gc_attempts=1", "gc_attempts=0"), ("allocations=65536", "allocations=0"),
            ("relocated=0", "relocated=1"), ("receiver_classes=7", "receiver_classes=6"),
            ("active=0", "active=1"), ("phase=unhooked", "phase=active"),
        ):
            invalid.append([line if line not in native else line.replace(old, new) for line in lines])
        invalid.extend([
            [line for line in lines if line not in native] + list(reversed(native)),
            [line if line not in native else f"12-31 12:15:00.306 11111 11111 I {line}"
             for line in lines],
        ])
        for index, bad in enumerate(invalid):
            with self.subTest(case=index):
                report = self._analyze(bad)
                self.assertFalse(report.passed)
                self.assertFalse(report.hook_plan_coverage["scenarios"]["receiver_native_subtype"]
                                 ["scenario_passed"])

    def test_native_subtype_rejects_incomplete_or_mislabeled_dart_receipt(self) -> None:
        lines = _passing_lines()
        original = next(line for line in lines if '"name":"receiver_native_subtype"' in line)
        event = json.loads(original.split("DARTPLANT_CI ", 1)[1])
        invalid = []
        for key in NATIVE_RECEIVER_SUBTYPE_CHECKS:
            for replacement in (False, 1, None):
                bad = copy.deepcopy(event)
                if replacement is None:
                    del bad["checks"][key]
                else:
                    bad["checks"][key] = replacement
                invalid.append(bad)
        for key in ("rounds", "cases", "supported_cases", "true_cases", "false_cases",
                    "unsupported_cases", "receiver_classes", "gc_allocations"):
            for replacement in (0, True, str(event[key]), None):
                bad = copy.deepcopy(event)
                if replacement is None:
                    del bad[key]
                else:
                    bad[key] = replacement
                invalid.append(bad)
        invalid.extend([
            {**event, "scope": "native_receiver_type"},
            {**event, "comparison": "exact_runtime_type"},
            {**event, "oracle": "Dart_runtimeType_equality"},
            {**event, "receiver_relocated": 0},
            {**event, "receiver_relocated": True},
            {**event, "gc_allocations": 65537},
            {**event, "gc_allocations": 16385},
            {**event, "error": "timeout"},
            {**event, "require_relocation": True},
            {**event, "checks": {**event["checks"], "extra": True}},
        ])
        for bad in invalid:
            with self.subTest(event=bad):
                self.assertFalse(self._analyze([_event(**bad) if line == original else line
                                                for line in lines]).passed)
        self.assertFalse(self._analyze(lines + [original]).passed)

    def test_native_subtype_accepts_gc_pressure_without_requiring_relocation(self) -> None:
        for relocated in (False, True):
            for allocations in (8192, 65536):
                with self.subTest(relocated=relocated, allocations=allocations):
                    lines = [
                        line.replace('"gc_allocations":65536', f'"gc_allocations":{allocations}')
                        .replace("allocations=65536", f"allocations={allocations}")
                        .replace('"receiver_relocated":false',
                                 f'"receiver_relocated":{str(relocated).lower()}')
                        .replace("relocated=0", f"relocated={int(relocated)}")
                        if '"name":"receiver_native_subtype"' in line
                        or line.startswith("DartPlantReceiverSubtype:") else line
                        for line in _passing_lines()
                    ]
                    self.assertTrue(self._analyze(lines).passed)

    def test_native_subtype_supported_families_and_modes(self) -> None:
        for flutter, dart in (("3.22.3", "3.4.4"), ("3.24.0", "3.5.0"), ("3.44.1", "3.12.1")):
            for mode in ("release", "profile"):
                with self.subTest(flutter=flutter, mode=mode):
                    lines = [line.replace("3.22.3", flutter).replace("3.4.4", dart)
                             .replace('"mode":"release"', f'"mode":"{mode}"')
                             .replace('"test":"all"', '"test":"receiver_native_subtype"')
                             for line in _passing_lines()]
                    report = analyze_logcat.analyze("\n".join(lines), _metadata(),
                                                    expected_flutter=flutter, expected_dart=dart,
                                                    expected_test="receiver_native_subtype", expected_mode=mode)
                    self.assertTrue(report.passed, [check for check in report.checks if not check.passed])
                    self.assertEqual(report.hook_plan_coverage["scenarios"]["receiver_native_subtype"]
                                     ["receipt"]["scope"], "native_receiver_subtype")

    def test_caller_discovery_requires_its_own_receipt_and_scope(self) -> None:
        for selector in ("caller_direct_relations", "hook_plan", "all"):
            lines = [line.replace('"test":"all"', f'"test":"{selector}"')
                     for line in _passing_lines()]
            self.assertTrue(self._analyze(lines, expected_test=selector).passed)
            missing = [line for line in lines if '"name":"caller_direct_relations"' not in line]
            self.assertFalse(self._analyze(missing, expected_test=selector).passed)
        report = self._analyze(_passing_lines())
        proof = report.hook_plan_coverage["functions"]["Global.hookPlanAlias"]["caller_direct_relations"]
        self.assertEqual(proof["evidence"]["caller"], "decoded_and_observed_direct_paths")
        self.assertEqual(proof["evidence"]["inline"], "unknown")
        self.assertEqual(report.fixture_coverage.semantic_function_coverage, "not_established")

    def test_caller_discovery_rejects_incomplete_or_contradictory_native_receipts(self) -> None:
        lines = _passing_lines()
        native = [line for line in lines if line.startswith("DartPlantCallerDiscovery:")]
        self.assertEqual(len(native), 6)
        invalid = [*[lines + [row] for row in native],
                   *[[line for line in lines if line != row] for row in native],
                   [line for line in lines if line not in native] + list(reversed(native))]
        for old, new in (
            ("relations=4", "relations=0"), ("scanned_callers=8", "scanned_callers=0"),
            ("scanned_bytes=1024", "scanned_bytes=1"), ("direct_calls=12", "direct_calls=1"),
            ("oracle_matches=2", "oracle_matches=0"), ("decoy_relations=0", "decoy_relations=1"),
            ("caller_graph_complete=0", "caller_graph_complete=1"),
            ("retained_scope_complete=0", "retained_scope_complete=1"),
            ("entry_mask=3", "entry_mask=0"), ("evidence=3323", "evidence=251"),
            ("offset=4", "offset=64"), ("call_pc=4100", "call_pc=4101"),
            ("target=8192", "target=0"), ("generation=3", "generation=0"),
            ("enter=32", "enter=31"), ("leave=32", "leave=33"),
            ("original=48", "original=32"), ("direct=16", "direct=32"),
            ("filtered=32", "filtered=0"), ("checkpoints=64", "checkpoints=0"),
            ("failures=0", "failures=1"), ("active=0", "active=1"),
        ):
            invalid.append([line.replace(old, new) if line in native else line for line in lines])
        invalid.extend([
            [line.replace("group=1", "group=2") if "caller=hookPlanOptimized" in line else line
             for line in lines],
            [line.replace("hookPlanOptimized", "hookPlanDirect") if line in native else line
             for line in lines],
            [f"12-31 12:15:00.306 11111 11111 I {line}" if line in native else line for line in lines],
        ])
        for index, bad in enumerate(invalid):
            with self.subTest(case=index):
                self.assertFalse(self._analyze(bad).passed)

    def test_caller_discovery_rejects_dart_only_pass_or_complete_graph_claim(self) -> None:
        lines = _passing_lines()
        original = next(line for line in lines if '"name":"caller_direct_relations"' in line)
        event = json.loads(original.split("DARTPLANT_CI ", 1)[1])
        invalid = []
        for key in CALLER_DIRECT_RELATION_CHECKS:
            for replacement in (False, 1, None):
                bad = copy.deepcopy(event)
                if replacement is None:
                    del bad["checks"][key]
                else:
                    bad["checks"][key] = replacement
                invalid.append(bad)
        for key in ("rounds", "selected_callers", "calls_per_round", "original_calls"):
            invalid.extend([{**event, key: 0}, {**event, key: True}])
        invalid.extend([
            {**event, "caller_graph_complete": True}, {**event, "caller_graph_complete": 0},
            {**event, "scope": "all_callers"}, {**event, "discovery_source": "compiler_sidecar"},
            {**event, "oracle": "same_native_parser"}, {**event, "error": "timeout"},
            {**event, "checks": {**event["checks"], "complete": True}},
        ])
        for bad in invalid:
            with self.subTest(event=bad):
                self.assertFalse(self._analyze([_event(**bad) if line == original else line
                                                for line in lines]).passed)
        self.assertFalse(self._analyze(lines + [original]).passed)

    def test_behavior_native_edges_and_caller_frames_are_independent(self):
        lines = _passing_lines()
        coverage = self._analyze(lines).hook_plan_coverage
        self.assertEqual(coverage["caller_frames"]["inline_leaf_calls"], {
            "caller": "hookPlanOptimized", "hits": 16, "depth": 2,
            "frames": ["hookPlanOptimized", "hookPlanInline", "hookPlanInlineInner"],
        })
        self.assertEqual(len(coverage["scenarios"]["receiver_dispatch"]["native"]), 20)
        relations = [line for line in lines if "DartPlantRelation:" in line]
        self.assertTrue(self._analyze([line for line in lines if line not in relations]
                                      + list(reversed(relations))).passed)
        for index, line in enumerate(lines):
            if line.startswith(("DartPlantBehavior:", "DartPlantRelation:", "DartPlantDispatchSet:")):
                with self.subTest(line=line):
                    self.assertFalse(self._analyze(lines[:index] + lines[index + 1:]).passed)
                    self.assertFalse(self._analyze(lines + [line]).passed)
                    invalid = line + " extra=1"
                    self.assertFalse(self._analyze(lines[:index] + [invalid] + lines[index+1:]).passed)
        for old, new in (("caller=hookPlanDynamic", "caller=hookPlanChecked"), ("depth=2", "depth=1"),
                         ("hookPlanInline>hookPlanInlineInner", "hookPlanInlineInner>hookPlanInline"),
                         ("frames=hookPlanDirect", "frames=hookPlanOptimized")):
            self.assertFalse(self._analyze([line.replace(old, new) for line in lines]).passed)
        first = next(index for index, line in enumerate(lines)
                     if "DartPlantDispatchSet: phase=relation member=0 " in line)
        lines[first], lines[first+1] = lines[first+1], lines[first]
        self.assertFalse(self._analyze(lines).passed)

    def test_dispatch_set_requires_exact_native_relation_and_member_receipts(self) -> None:
        lines = _passing_lines()
        native = _dispatch_native_lines()
        parsed = hook_plan_evidence.aot_native_receipts("\n".join(native))["receiver_dispatch"]
        self.assertTrue(hook_plan_evidence.dispatch_target_set_passed(parsed))
        # Physical order is an implementation detail; aliases must retain the same relation.
        reverse = [row.replace("physical=0", "physical=X").replace("physical=1", "physical=0")
                   .replace("physical=X", "physical=1") for row in parsed]
        self.assertTrue(hook_plan_evidence.dispatch_target_set_passed(reverse))
        for old, new in (
            ("proofs=4", "proofs=3"), ("functions=2", "functions=1"),
            ("same_cid=1", "same_cid=0"), ("generic_rejected=2", "generic_rejected=0"),
            ("generic_native_different=2", "generic_native_different=0"),
            ("observers_removed=1", "observers_removed=0"),
            ("source_types_released=3", "source_types_released=0"),
            ("attempts=2", "attempts=1"), ("unhooks=1", "unhooks=0"),
            ("active_handle=0", "active_handle=1"), ("installed=4", "installed=3"),
            ("complete_target_set=0", "complete_target_set=1"),
            ("exact=1", "exact=0"), ("parameters=1", "parameters=0"),
            ("class_id=300", "class_id=301"), ("oracle_matches=1", "oracle_matches=0"),
            ("instruction=3594453504", "instruction=2483027968"),
            ("call_pc=4112", "call_pc=4116"), ("caller_size=64", "caller_size=12"),
            ("target_entry=8192", "target_entry=8320"),
            ("library=package:dartplant_fixture/main.dart", "library=package:dartplant_fixture/hook_plan_decoy.dart"),
            ("target=HookPlanBase.compute", "target=HookPlanSubject.compute"),
            ("generation=3", "generation=0"), ("engine=1", "engine=0"),
            ("group=1", "group=0"), ("image=1", "image=0"), ("epoch=1", "epoch=0"),
            ("coverage=5", "coverage=4"), ("coverage=4", "coverage=5"),
            ("entries=1", "entries=0"), ("leaves=1", "leaves=0"), ("unwinds=0", "unwinds=1"),
            ("generic_filtered=2", "generic_filtered=0"),
            ("negative_filtered=3", "negative_filtered=0"),
            ("callbacks_after_unhook=0", "callbacks_after_unhook=1"),
            ("resources_released=1", "resources_released=0"),
        ):
            with self.subTest(field=old):
                self.assertFalse(self._analyze([line.replace(old, new) if "DartPlantDispatchSet:" in line
                                                else line for line in lines]).passed)
        for bit in (1, 2, 8, 16, 32, 64, 512, 1024, 2048, 4096, 8192):
            with self.subTest(evidence_bit=bit):
                self.assertFalse(hook_plan_evidence.dispatch_target_set_passed(
                    [row.replace("evidence=15995", f"evidence={15995 ^ bit}") for row in parsed]))
        for change in ("generation=4", "engine=2", "group=2", "image=2", "epoch=2"):
            bad = list(parsed)
            key, _ = change.split("=")
            source = "generation=3" if key == "generation" else key + "=1"
            bad[1] = bad[1].replace(source, change)
            self.assertFalse(hook_plan_evidence.dispatch_target_set_passed(bad))
        for index in (9, 10, 11, 12, 15, 16, 17, 18):
            bad = list(parsed)
            bad[index] = bad[index].replace("physical=0", "physical=X").replace("physical=1", "physical=0")
            bad[index] = bad[index].replace("physical=X", "physical=1")
            self.assertFalse(hook_plan_evidence.dispatch_target_set_passed(bad))

    def test_dispatch_set_rejects_dart_flags_without_native_and_overstated_scope(self) -> None:
        lines = _passing_lines()
        self.assertFalse(self._analyze([line for line in lines if "DartPlantDispatchSet:" not in line]).passed)
        original = next(line for line in lines if '"name":"receiver_dispatch"' in line)
        event = json.loads(original.partition("DARTPLANT_CI ")[2])
        for key, replacement in (("relation_scope", "all_overrides"), ("abi_source", "native_only"),
                                 ("complete_target_set", True), ("complete_target_set", 0)):
            bad = {**event, key: replacement}
            self.assertFalse(self._analyze([_event(**bad) if row == original else row for row in lines]).passed)
        for key in BEHAVIOR_SCENARIOS["receiver_dispatch"][1]:
            for replacement in (False, 1):
                bad = copy.deepcopy(event)
                bad["checks"][key] = replacement
                self.assertFalse(self._analyze([_event(**bad) if row == original else row for row in lines]).passed)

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
        scenarios = ("hook_plan", "hook_plan_async", "receiver_dispatch", "receiver_native_type", "future_boundary",
                     "framework_back", *AOT_SCENARIOS)
        base = [line for line in lines if not any(f'"name":"{name}"' in line for name in scenarios)]
        for name in scenarios:
            line = next(line for line in lines if f'"name":"{name}"' in line)
            case = base + [_event(event="suite", state="pass", test=name)]
            if name == "hook_plan":
                case.append(next(line for line in lines if '"name":"receiver_native_type"' in line))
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

    def test_completeness_diagnostics_do_not_replace_lifecycle_receipts(self) -> None:
        key = "DartPlantSemantic: target_id=13 "
        diagnostic = key + "native_exit_metadata=1 proof=339 blocked=1188"
        self.assertTrue(self._analyze(_passing_lines() + [diagnostic, diagnostic]).passed)
        self.assertTrue(self._analyze(_passing_lines() + [
            "DartPlantSemantic: target_id=1 native_exit_metadata=1 proof=83 blocked=1444"]).passed)
        self.assertFalse(self._analyze(_passing_lines() + [
            key + "native_exit_metadata=0 proof=339 blocked=1188"]).passed)
        missing = [line for line in _passing_lines()
                   if not line.startswith(key + "phase=active")]
        self.assertFalse(self._analyze(missing + [diagnostic]).passed)

    def test_completeness_diagnostic_rejects_contradictory_or_unknown_masks(self) -> None:
        key = "DartPlantSemantic: target_id=13 "
        for fields in ["proof=0 blocked=0", "proof=339 blocked=8356",
                       "proof=339 blocked=1527", "proof=83 blocked=1188",
                       "proof=851 blocked=676", "proof=211 blocked=1316",
                       "proof=247 blocked=1280", "proof=42949672960 blocked=0"]:
            with self.subTest(fields=fields):
                self.assertFalse(self._analyze(_passing_lines() + [
                    key + "native_exit_metadata=1 " + fields]).passed)
        for target in ("0", "2", "17", "99", "-1", "abc", "013"):
            with self.subTest(target=target):
                self.assertFalse(self._analyze(_passing_lines() + [
                    f"DartPlantSemantic: target_id={target} "
                    "native_exit_metadata=1 proof=339 blocked=1188"]).passed)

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
        self.assertEqual(functions["HookPlanSubject.compute"]["receiver_dispatch"]["evidence"]["dispatch"],
                         "native_exact_receiver_target_set")
        self.assertEqual(functions["HookPlanBase.compute"]["receiver_dispatch"]["evidence"]["entry"],
                         "observed_unique_function_entry")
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
        self.assertEqual(scenarios["aot_recursive"]["target"]["unwinds"], 6)
        full = scenarios["aot_full"]["target"]
        self.assertEqual(full["physical_returns"], full["leaves"] - 1)
        returns = scenarios["aot_returns"]["target"]
        self.assertEqual(returns["returns"], [{"pc": 4096, "hits": 1}, {"pc": 4100, "hits": 3}])
        self.assertEqual(returns["callers"], [{"pc": 8192, "hits": 4}])
        self.assertTrue(returns["retained_after_unhook"])
        for old, new in (
            ("unwinds=6", "unwinds=5"), ("paired=1", "paired=0"), ("all=1", "all=0"),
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
            ("observed=11 leaves=5 exceptions=6", "observed=11 leaves=6 exceptions=5"),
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
            ("observed=11 leaves=5 exceptions=6", "observed=11 leaves=6 exceptions=5"),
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
        self.assertEqual(plan["scenarios"]["aot_recursive"]["receipt"]["exceptions"], 6)
        self.assertEqual(plan["sites"]["dynamic_dispatch"]["observed"], 32)
        self.assertEqual(plan["entry_pair"]["distinct_targets"], "not_exercised")
        summary = aggregate_runtime_reports._summary("Matrix", [document])
        self.assertIn("verified | not_exercised", summary)
        self.assertIn("Observed HookPlan evidence", summary)
        self.assertIn("4 | 2 | 2/2 | 5/3 | 10 | PASS", summary)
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


class UnsupportedExceptionMetadataTest(unittest.TestCase):
    @staticmethod
    def event(profile: int = 1) -> dict:
        return dict(event="scenario", name="aot_exception", state="unsupported",
                    scope="aot_hook_plan", mode="handlers",
                    reason="native_exception_metadata_capability_absent",
                    native_profile_version=profile,
                    dart_version="3.4.4" if profile in (1, 4) else "3.5.0",
                    installed=False, fallback=False)

    @staticmethod
    def native(profile: int = 1) -> str:
        dart = "3.4.4" if profile in (1, 4) else "3.5.0"
        return ("native_exception_metadata=unsupported reason=capability_absent "
                f"profile_version={profile} dart={dart} installed=0 fallback=0")

    def test_known_old_family_absence_is_accepted_without_verification(self) -> None:
        for profile, flutter in ((1, "3.22.3"), (4, "3.22.3"), (2, "3.24.0"), (5, "3.24.0")):
            event, native = self.event(profile), [self.native(profile)]
            with self.subTest(profile=profile):
                self.assertTrue(hook_plan_evidence.aot_passed("aot_exception", event, native, flutter))
                self.assertIsNone(hook_plan_evidence.target_receipt("aot_exception", native))
        prefix = "DartPlantSemantic: target_id=13 "
        lines = [line for line in _passing_lines()
                 if not line.startswith(prefix) and '"name":"aot_exception"' not in line]
        lines += [prefix + self.native(), _event(**self.event())]
        analysis = analyze_logcat.analyze("\n".join(lines) + "\n", _metadata(),
            expected_flutter="3.22.3", expected_dart="3.4.4", expected_test="all")
        self.assertTrue(analysis.passed, [check for check in analysis.checks if not check.passed])
        scope = analysis.fixture_coverage
        self.assertTrue(scope.requested_scope_accepted)
        self.assertFalse(scope.requested_scope_verified)
        self.assertFalse(scope.full_scenario_set_verified)
        self.assertEqual(1, scope.unsupported_scenarios)
        self.assertEqual(scope.required_scenarios - 1, scope.verified_scenarios)
        case = analysis.hook_plan_coverage["scenarios"]["aot_exception"]
        self.assertEqual("unsupported", case["verification_state"])
        self.assertFalse(case["behavior_verified"])
        self.assertIsNone(case["target"])
        self.assertTrue(analysis.hook_plan_coverage["scenarios"]["aot_live"]["behavior_verified"])
        markdown = analyze_logcat._markdown(analysis)
        self.assertIn("unsupported scenarios: 1", markdown)
        self.assertIn("requested scope accepted by policy: yes", markdown)
        self.assertIn("| aot_exception | unsupported |", markdown)

        fn = analysis.hook_plan_coverage["functions"]["Global.semanticThrow"]["aot_exception"]
        self.assertEqual([], fn["verified"])

    def test_native_proof_cannot_coexist_with_old_family_unsupported(self) -> None:
        prefix = "DartPlantSemantic: target_id=13 "
        lines = [line for line in _passing_lines()
                 if not line.startswith(prefix) and '"name":"aot_exception"' not in line]
        lines += [prefix + self.native(), _event(**self.event()),
                  prefix + "native_exit_metadata=1 proof=83 blocked=1444"]
        analysis = analyze_logcat.analyze("\n".join(lines) + "\n", _metadata(),
            expected_flutter="3.22.3", expected_dart="3.4.4", expected_test="all")
        self.assertFalse(analysis.passed)
        self.assertFalse(analysis.fixture_coverage.requested_scope_accepted)

    def test_unexpected_absence_or_unproven_fallback_cannot_pass(self) -> None:
        event, row = self.event(), self.native()
        bad = [dict(event, native_profile_version=value) for value in (0, 3, 6, 7, True)]
        bad += [dict(event, **{key: value}) for key, value in (
            ("state", "pass"), ("dart_version", "3.12.1"), ("installed", True),
            ("fallback", True), ("reason", "capture_failed"), ("unexpected", True),
            ("baseline", False))]
        for invalid in bad:
            with self.subTest(event=invalid):
                self.assertFalse(hook_plan_evidence.aot_passed("aot_exception", invalid, [row], "3.22.3"))
        for native in ([], [row, row], [row, "target=semanticThrow install=0 handle=1"],
                       [row.replace("fallback=0", "fallback=1")],
                       [row.replace("profile_version=1", "profile_version=2")]):
            with self.subTest(native=native):
                self.assertFalse(hook_plan_evidence.aot_passed("aot_exception", event, native, "3.22.3"))
        self.assertFalse(hook_plan_evidence.aot_passed("aot_exception", event, [row], "3.44.1"))
        self.assertFalse(hook_plan_evidence.aot_passed("aot_returns", event, [row], "3.22.3"))


if __name__ == "__main__":
    unittest.main()
