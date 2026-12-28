import json
import unittest

from run_libxposed_fixture import lifecycle_evidence, runtime_evidence


def event(**fields):
    return "DARTPLANT_CI " + json.dumps(fields, separators=(",", ":"))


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
