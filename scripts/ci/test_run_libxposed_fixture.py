import json
import unittest

from hook_plan_evidence import ASYNC_CHECKS, ASYNC_RECEIPTS
from run_libxposed_fixture import (
    external_async_hook_plan_evidence, external_hook_plan_evidence, lifecycle_evidence, runtime_evidence,
)


def event(**fields):
    return "DARTPLANT_CI " + json.dumps(fields, separators=(",", ":"))


class ExternalHookPlanEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.lines = [
            "I DartPlantModule: DARTPLANT_HOST {event=ordinary_plan, state=pass, "
            "requested=1, proven=1, targets=1, owner=1}",
            "DARTPLANT_HOST {event=ordinary_receipt, phase=installed, state=pass, active=1, "
            "installed=1, typed=1, ambiguous=0, hits=0, leaves=0, exceptions=0}",
            "DARTPLANT_HOST {event=ordinary_receipt, phase=observed, state=pass, active=1, "
            "installed=1, typed=1, ambiguous=0, hits=1, leaves=1, exceptions=0}",
            "DARTPLANT_HOST {event=ordinary_receipt, phase=shared, state=pass, active=1, "
            "installed=0, typed=0, ambiguous=1, hits=1, leaves=1, exceptions=0}",
            "DARTPLANT_HOST {event=ordinary_receipt, phase=removed, state=pass, active=0, "
            "installed=0, typed=0, ambiguous=1, hits=1, leaves=1, exceptions=0}",
            event(event="scenario", name="external_hook_plan", state="pass",
                  baseline=4.625, modified=16.125, shared=6.25, restored=4.625, probe=1),
        ]

    def test_independent_default_receipts_and_application_pass(self):
        evidence = external_hook_plan_evidence("\n".join(self.lines))
        self.assertTrue(evidence["verified"])
        self.assertTrue(evidence["application_verified"])
        self.assertTrue(evidence["receipts_verified"])
        self.assertEqual(evidence["entry"], "DEFAULT")

    def test_missing_duplicate_or_reordered_events_fail(self):
        for index, line in enumerate(self.lines):
            with self.subTest(index=index):
                missing = self.lines[:index] + self.lines[index + 1:]
                duplicate = [*self.lines, line]
                reordered = self.lines.copy()
                reordered[index - 1], reordered[index] = reordered[index], reordered[index - 1]
                for lines in (missing, duplicate, reordered):
                    self.assertFalse(external_hook_plan_evidence("\n".join(lines))["verified"])

    def test_success_marker_cannot_replace_receipt_evidence(self):
        for index, old, new in (
            (0, "owner=1", "owner=0"), (0, "targets=1", "targets=2"),
            (1, "hits=0", "hits=1"), (2, "leaves=1", "leaves=0"),
            (2, "exceptions=0", "exceptions=1"), (3, "typed=0", "typed=1"),
            (3, "ambiguous=1", "ambiguous=0"), (4, "active=0", "active=1"),
            (4, "hits=1", "hits=0"),
        ):
            with self.subTest(index=index, field=old):
                lines = self.lines.copy()
                lines[index] = lines[index].replace(old, new)
                evidence = external_hook_plan_evidence("\n".join(lines))
                self.assertTrue(evidence["application_verified"])
                self.assertFalse(evidence["receipts_verified"])
                self.assertFalse(evidence["verified"])

    def test_native_receipts_cannot_replace_restoration_oracle(self):
        for old, new in (('"restored":4.625', '"restored":6.25'),
                         ('"modified":16.125', '"modified":4.625'),
                         ('"probe":1', '"probe":true'), ('"pass"', '"fail"')):
            with self.subTest(field=old):
                logs = "\n".join(self.lines).replace(old, new)
                evidence = external_hook_plan_evidence(logs)
                self.assertTrue(evidence["receipts_verified"])
                self.assertFalse(evidence["application_verified"])
                self.assertFalse(evidence["verified"])


def async_native_lines() -> list[str]:
    snapshots = [
        (4, 2, "Async", "1/1/1/0/0", 1),
        (5, 1, "Async", "1/1/1/0/0", 1),
        (5, 3, "Async", "0/0/0/1/0", 0),
        (5, 4, "Async", "1/1/0/1/0", 0),
        (5, 5, "SyncStar", "2/2/1/0/0", 2),
        (5, 6, "SyncStar", "2/2/1/0/0", 2),
        (6, 7, "AsyncStar", "3/3/1/0/0", 2),
        (6, 8, "AsyncStar", "1/0/0/0/1", 1),
        (6, 9, "AsyncStar", "1/1/0/1/0", 1),
        (7, 10, "Async", "1/0/0/0/0", 0),
    ]
    lines = []
    seen = {}
    for i, op in enumerate(ASYNC_RECEIPTS):
        for pos, ticket, kind, events, transformed in snapshots:
            if pos == i:
                seen[ticket] = (
                    f"I DartPlantHookPlan: ticket={ticket + 20} member=hookPlan{kind} phase=active "
                    f"events={events} transformed={transformed} suspended={int(ticket == 10)} "
                    f"terminal={int(ticket != 10)}"
                )
                lines.append(seen[ticket])
        if i == 9:
            lines.extend(seen[t].replace("phase=active", "phase=removed")
                         for t in (7, 8, 9, 5, 6, 1, 2, 3, 4, 10))
        suffix = " requested=0 installed=0" if "status=" in op else ""
        lines.append(f"I DartPlantHookPlan: op={op}{suffix}")
    return lines


class ExternalAsyncHookPlanEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.lines = []
        for line in async_native_lines():
            op = line.partition("op=")[2].partition(" ")[0]
            if op in ("50", "52"):
                self.lines.append(
                    f"I DartPlantModule: DARTPLANT_HOST {{event=async_binding, op={op}, state=pass, "
                    "targets=3, retained=1, strict=1, primary_unchanged=1, backup_replayed=1}"
                )
            self.lines.append(line)
        self.lines.append(event(event="scenario", name="external_hook_plan_async", state="pass",
                                **dict.fromkeys(ASYNC_CHECKS, True)))

    def test_only_module_dobby_cooperative_levels_are_verified(self):
        evidence = external_async_hook_plan_evidence("\n".join(self.lines))
        self.assertTrue(evidence["verified"])
        self.assertTrue(evidence["tickets_verified"])
        self.assertEqual(len(evidence["tickets"]), 10)
        self.assertEqual(len(evidence["ticket_receipts"]), 20)
        self.assertEqual(evidence["tickets"][7]["events"], [1, 0, 0, 0, 1])
        self.assertTrue(evidence["tickets"][-1]["suspended"])
        self.assertEqual(evidence["backend"], "module_strict_bundled_dobby")
        self.assertEqual(evidence["native_v2_backup_lifetime"], "unproven")
        self.assertEqual(evidence["module_backup_lifetime"], "verified_after_unhook_and_reinstall")
        self.assertEqual(evidence["resident_entry_sync"], "not_observed")
        for level in ("A0", "A1", "A2", "A3"):
            self.assertEqual(evidence["p1_b"][level], "verified")
        for level in ("A4", "A5"):
            self.assertEqual(evidence["p1_b"][level], "unsupported")
        self.assertEqual(evidence["p1_b"]["dart_controls"]["cross_owner_ticket"], "not_exercised")

    def test_resident_sync_requires_complete_uniform_prepare_records(self):
        cache = "I DartPlant: resident entry prepare status=0 sync=1 bytes=4"
        core = cache.replace("sync=1", "sync=2")
        for records, expected in (
            ([cache] * 10, "cache_only"), ([core] * 10, "sync_core"),
            ([core] * 9, "incomplete_or_mixed"), ([cache] + [core] * 9, "incomplete_or_mixed"),
            ([core.replace("status=0", "status=1")] * 10, "incomplete_or_mixed"),
        ):
            evidence = external_async_hook_plan_evidence("\n".join(records + self.lines))
            self.assertEqual(evidence["resident_entry_sync"], expected)
            self.assertEqual(evidence["resident_prepare_count"], len(records))

    def test_missing_ticket_does_not_erase_observed_binding_or_operation(self):
        logs = "\n".join(line for line in self.lines if "ticket=22 " not in line)
        evidence = external_async_hook_plan_evidence(logs)
        self.assertTrue(evidence["bindings_verified"])
        self.assertTrue(evidence["receipts_verified"])
        self.assertFalse(evidence["tickets_verified"])
        self.assertIsNone(evidence["tickets"])
        self.assertFalse(evidence["verified"])
        self.assertEqual(evidence["p1_b"]["A3"], "not_verified")

    def test_all_bindings_receipts_and_oracle_required_once_in_order(self):
        for index, line in enumerate(self.lines):
            with self.subTest(index=index):
                missing = self.lines[:index] + self.lines[index + 1:]
                duplicate = [*self.lines, line]
                reordered = self.lines.copy()
                reordered[index - 1], reordered[index] = reordered[index], reordered[index - 1]
                for lines in (missing, duplicate, reordered):
                    self.assertFalse(external_async_hook_plan_evidence("\n".join(lines))["verified"])

    def test_both_binding_contracts_required_even_if_behavior_matches(self):
        for index in (0, 3):
            for field in ("targets=3", "retained=1", "strict=1", "primary_unchanged=1", "backup_replayed=1", "state=pass"):
                with self.subTest(index=index, field=field):
                    lines = self.lines.copy()
                    lines[index] = lines[index].replace(field, field.split("=")[0] + "=0")
                    evidence = external_async_hook_plan_evidence("\n".join(lines))
                    self.assertFalse(evidence["bindings_verified"])
                    self.assertEqual(evidence["module_backup_lifetime"], "not_verified")
                    self.assertTrue(evidence["receipts_verified"])
                    self.assertFalse(evidence["verified"])
                    self.assertEqual(evidence["p1_b"]["A1"], "not_verified")

    def test_native_controls_and_external_oracle_are_independent(self):
        for old, new in (
            ("op=51 pass=1", "op=51 pass=0"),
            ("ticket=21 ", "ticket=22 "),
            ("ticket=21 ", "ticket=18446744073709551616 "),
            ("member=hookPlanSyncStar", "member=hookPlanAsyncStar"),
            ("events=2/2/1/0/0", "events=2/1/1/0/0"),
            ("phase=removed events=1/0/0/0/1", "phase=removed events=1/1/1/0/0"),
            ("transformed=2", "transformed=1"),
            ("suspended=1 terminal=0", "suspended=0 terminal=1"),
            ("control=wrong_handle_ticket", "control=duplicate_completion"),
            ("external_hook_plan_async", "hook_plan_async"),
            ('"state":"pass"', '"state":"fail"'),
            ('"restored":true', '"restored":1'),
            *((f'"{key}":true', f'"{key}":false') for key in ASYNC_CHECKS),
        ):
            with self.subTest(field=old):
                logs = "\n".join(self.lines).replace(old, new)
                evidence = external_async_hook_plan_evidence(logs)
                self.assertTrue(evidence["bindings_verified"])
                self.assertFalse(evidence["verified"])


class ExternalLifecycleEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.proofs = dict.fromkeys([
            *(f"owner_{label}" for label in range(4, 8)),
            *(f"retired_{label}" for label in range(4, 8)),
            "three_live_groups", "distinct_epochs", "incompatible_handle",
            "invalid_retire_rejected", "duplicate_start_rejected", "survivor_c",
            "fresh_b", "c_reactivation", "fresh_c", "a_survives", "root_only",
            "engines_destroyed", "drain_failure_keeps_owner",
        ], True)
        self.teardown = dict(event="scenario", name="external_host_teardown", state="pass",
                             prepared=True, groups_drained=3, engines_remaining=0, cleanup_status=0)

    def logs(self):
        return "\n".join([
            event(event="scenario", name="external_multi_isolate_group", state="pass", checks=self.proofs),
            event(**self.teardown),
            "DARTPLANT_HOST {event=external_owner_operation, op=6, label=4, result=1}",
            "DARTPLANT_HOST {event=external_owner_shutdown, state=pass, groups=3, inactive_hooks_detached=1}",
            event(event="loader_lifecycle", state="pass", receipt=255, same_va=0,
                  dart_owner_bound=False, binding_a_unhooks=2, binding_b_unhooks=0, safe_to_close=1),
        ])

    def test_complete_receipts_pass(self):
        self.assertTrue(all(lifecycle_evidence(self.logs()).values()))

    def test_success_marker_cannot_replace_failed_drain_proof(self):
        del self.proofs["drain_failure_keeps_owner"]
        self.assertFalse(lifecycle_evidence(self.logs())["multi_isolate_group"])

    def test_native_failed_drain_receipt_is_required(self):
        logs = self.logs().replace("op=6, label=4, result=1", "op=6, label=4, result=0")
        self.assertFalse(lifecycle_evidence(logs)["multi_isolate_group"])

    def test_surviving_engine_blocks_teardown_acceptance(self):
        self.teardown["engines_remaining"] = 1
        self.assertFalse(lifecycle_evidence(self.logs())["host_teardown"])

    def test_inactive_hooks_must_be_detached(self):
        logs = self.logs().replace("inactive_hooks_detached=1", "inactive_hooks_detached=0")
        self.assertFalse(lifecycle_evidence(logs)["host_teardown"])

    def test_switching_binding_must_not_redirect_unhook(self):
        logs = self.logs().replace('"binding_b_unhooks":0', '"binding_b_unhooks":1')
        self.assertFalse(lifecycle_evidence(logs)["loader_lifecycle"])

    def test_matrix_requires_exact_runtime_and_mode(self):
        logs = event(event="runtime", flutter="3.24.0", dart="3.5.0", dart_runtime="3.5.0",
                     abi="arm64-v8a", mode="profile")
        self.assertTrue(runtime_evidence(logs, "3.24.0", "3.5.0", "profile"))
        self.assertFalse(runtime_evidence(logs, "3.24.0", "3.5.0", "release"))
        self.assertFalse(runtime_evidence(logs, "3.22.3", "3.4.4", "profile"))
        self.assertFalse(runtime_evidence("", "3.24.0", "3.5.0", "profile"))


if __name__ == "__main__":
    unittest.main()
