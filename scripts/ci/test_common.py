from __future__ import annotations

import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from common import (
    APK_BASE_NATIVE_ENTRIES,
    APK_DEFERRED_NATIVE_ENTRIES,
    APK_NATIVE_ENTRIES,
    AOT_SCENARIOS,
    COMMON_RUNTIME_SCENARIOS,
    ELF_MACHINE_AARCH64,
    FRAMEWORK_BACK_HOOK_CHECKS,
    FRAMEWORK_BACK_LEGACY_CHECKS,
    HOOK_PLAN_SCENARIOS,
    RUNTIME_SCENARIOS,
    inspect_arm64_apk,
    framework_back_checks,
    required_runtime_scenarios,
    required_scenarios,
    select_fixture_run_window,
)


def _run_event(event: str, token: str, run_id: str | None = None) -> str:
    payload = {"event": event, "trace_token": token}
    if run_id is not None:
        payload["run_id"] = run_id
    return "I/flutter: DPFixtureRun " + json.dumps(payload)


class RuntimeScenariosTest(unittest.TestCase):
    def test_framework_back_checks_are_bound_to_the_exact_flutter_family(self) -> None:
        for flutter in ("3.22.3", "3.24.0"):
            self.assertEqual(framework_back_checks(flutter), FRAMEWORK_BACK_LEGACY_CHECKS)
        self.assertEqual(framework_back_checks("3.44.1"), FRAMEWORK_BACK_HOOK_CHECKS)
        for flutter in ("", "3.44.0", "3.44.2", "3.99.0"):
            self.assertIsNone(framework_back_checks(flutter))
        self.assertIn("relation_proofs", FRAMEWORK_BACK_HOOK_CHECKS)
        self.assertIn("no_callbacks_after_unhook", FRAMEWORK_BACK_HOOK_CHECKS)
        self.assertNotIn("relation_proofs", FRAMEWORK_BACK_LEGACY_CHECKS)

    def test_native_receiver_has_independent_and_aggregate_selectors(self) -> None:
        self.assertIn("receiver_native_type", RUNTIME_SCENARIOS)
        self.assertEqual(required_runtime_scenarios("receiver_native_type"), ("receiver_native_type",))
        self.assertEqual(required_runtime_scenarios("hook_plan"),
                         ("hook_plan", "receiver_native_type", "receiver_native_subtype", "caller_direct_relations"))
        self.assertEqual(required_scenarios("hook_plan"),
                         COMMON_RUNTIME_SCENARIOS +
                         ("hook_plan", "receiver_native_type", "receiver_native_subtype", "caller_direct_relations"))
        self.assertEqual(required_runtime_scenarios("all"), RUNTIME_SCENARIOS)
        self.assertEqual(RUNTIME_SCENARIOS.count("receiver_native_type"), 1)
        self.assertEqual(HOOK_PLAN_SCENARIOS,
                         ("hook_plan", "hook_plan_async", "receiver_dispatch", *AOT_SCENARIOS))

    def test_native_receiver_subtype_has_independent_and_aggregate_selectors(self) -> None:
        self.assertIn("receiver_native_subtype", RUNTIME_SCENARIOS)
        self.assertEqual(required_runtime_scenarios("receiver_native_subtype"),
                         ("receiver_native_subtype",))
        self.assertEqual(required_scenarios("receiver_native_subtype"),
                         COMMON_RUNTIME_SCENARIOS + ("receiver_native_subtype",))
        for selector in ("hook_plan", "all"):
            required = required_runtime_scenarios(selector)
            self.assertEqual(required.count("receiver_native_subtype"), 1)
            self.assertEqual(required.count("receiver_native_type"), 1)
            self.assertEqual(len(required), len(set(required)))
        self.assertEqual(RUNTIME_SCENARIOS.count("receiver_native_subtype"), 1)

    def test_caller_discovery_has_independent_and_aggregate_selectors(self) -> None:
        self.assertEqual(required_runtime_scenarios("caller_direct_relations"),
                         ("caller_direct_relations",))
        self.assertEqual(required_scenarios("caller_direct_relations"),
                         COMMON_RUNTIME_SCENARIOS + ("caller_direct_relations",))
        for selector in ("hook_plan", "all"):
            self.assertEqual(required_runtime_scenarios(selector).count("caller_direct_relations"), 1)
        self.assertEqual(RUNTIME_SCENARIOS.count("caller_direct_relations"), 1)


class FixtureRunWindowTest(unittest.TestCase):
    def test_closed_window_is_selected(self) -> None:
        lines = [
            "unrelated earlier event",
            _run_event("begin", "trace-a"),
            _run_event("bind", "trace-a", "run-a"),
            'I/flutter: DPFixturePhase {"phase":"first_frame","trace_token":"trace-a"}',
            _run_event("end", "trace-a"),
            "unrelated later event",
        ]
        result = select_fixture_run_window("\n".join(lines), "run-a")
        self.assertEqual(result.status, "window_scoped")
        self.assertEqual((result.start_line, result.end_line), (1, 4))

    def test_missing_end_is_rejected(self) -> None:
        lines = [_run_event("begin", "a"), _run_event("bind", "a", "run-a")]
        result = select_fixture_run_window("\n".join(lines), "run-a")
        self.assertEqual(result.status, "end_missing")
        self.assertFalse(result.end_observed)
        self.assertEqual((result.start_line, result.end_line), (0, 1))

    def test_duplicate_binding_is_rejected(self) -> None:
        lines = [
            _run_event("begin", "a"),
            _run_event("bind", "a", "run-a"),
            _run_event("bind", "a", "run-a"),
            _run_event("end", "a"),
        ]
        self.assertEqual(
            select_fixture_run_window("\n".join(lines), "run-a").status,
            "binding_ambiguous",
        )

    def test_other_activity_in_window_is_rejected(self) -> None:
        lines = [
            _run_event("begin", "a"),
            "I/DPFixtureLifecycle: activity=1 event=activity_destroy_return run_id=run-old",
            _run_event("bind", "a", "run-a"),
            _run_event("end", "a"),
        ]
        self.assertEqual(
            select_fixture_run_window("\n".join(lines), "run-a").status,
            "foreign_activity_overlap",
        )

    def test_earlier_unfinished_run_is_rejected(self) -> None:
        lines = [
            _run_event("begin", "old"),
            _run_event("begin", "a"),
            _run_event("bind", "a", "run-a"),
            _run_event("end", "a"),
        ]
        self.assertEqual(
            select_fixture_run_window("\n".join(lines), "run-a").status,
            "earlier_run_not_closed",
        )

    def test_foreign_phase_marker_is_rejected(self) -> None:
        lines = [
            _run_event("begin", "a"),
            _run_event("bind", "a", "run-a"),
            'I/flutter: DPFixturePhase {"phase":"artifact_check_return","trace_token":"old"}',
            _run_event("end", "a"),
        ]
        self.assertEqual(
            select_fixture_run_window("\n".join(lines), "run-a").status,
            "foreign_phase_marker",
        )

    def test_malformed_run_marker_is_rejected(self) -> None:
        lines = [
            _run_event("begin", "a"),
            _run_event("bind", "a", "run-a"),
            "I/flutter: DPFixtureRun {",
            _run_event("end", "a"),
        ]
        self.assertEqual(
            select_fixture_run_window("\n".join(lines), "run-a").status,
            "malformed_run_marker",
        )


def _elf64(machine: int = ELF_MACHINE_AARCH64) -> bytes:
    data = bytearray(20)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", data, 18, machine)
    return bytes(data)


def _write_apk(path: Path, entries: tuple[str, ...]) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for entry in entries:
            archive.writestr(entry, _elf64())


class InspectArm64ApkTest(unittest.TestCase):
    def test_split_apks_are_inspected_as_one_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir) / "base.apk"
            deferred = Path(temp_dir) / "deferred.apk"
            _write_apk(base, APK_BASE_NATIVE_ENTRIES)
            _write_apk(deferred, APK_DEFERRED_NATIVE_ENTRIES)

            result = inspect_arm64_apk(base, deferred)

            self.assertEqual(result["native_entries"], list(APK_NATIVE_ENTRIES))
            self.assertEqual(result["deferred_apk"], str(deferred.resolve()))
            self.assertIn("deferred_sha256", result)

    def test_split_inspection_requires_deferred_image_in_feature(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir) / "base.apk"
            deferred = Path(temp_dir) / "deferred.apk"
            _write_apk(base, APK_BASE_NATIVE_ENTRIES)
            _write_apk(deferred, ())

            with self.assertRaisesRegex(ValueError, "libapp.so-2.part.so"):
                inspect_arm64_apk(base, deferred)


if __name__ == "__main__":
    unittest.main()
