"""Cross-check the embedded AOT fixture against its native receipts and Dart oracles."""

from __future__ import annotations

import re
from dataclasses import dataclass

try:
    from .common import AOT_SCENARIOS
except ImportError:
    from common import AOT_SCENARIOS


AOT_CHECKS = ("baseline", "plan", "install", "positive", "negative", "callbacks", "unhook", "restored")
ASYNC_CHECKS = (
    "baseline", "observe_only", "install", "interleaved", "before_await_error", "after_await_error",
    "repeated_iterable", "stream_pause_resume", "stream_cancel", "stream_error", "invalid_tickets",
    "event_counts", "unhook_pending", "restored",
)
# Keep both op 53 controls in order. The second Future completes first.
ASYNC_RECEIPTS = (
    "50 pass=1 status=0", "51 pass=1 status=0", "52 pass=1 status=0",
    "53 control=wrong_handle_ticket pass=1", "53 control=duplicate_completion pass=1",
    "54 control=stream_paused pass=1", "55 pass=1 status=0",
    "56 control=unhook_pending pass=1", "57 control=stale_ticket pass=1",
    "58 pass=1 status=0",
)
ASYNC_OPERATIONS = {receipt.partition(" ")[0] for receipt in ASYNC_RECEIPTS}
# Each named case has its own Dart oracle, ordered callback counts and unhook
# replay. The int64 cases exercise both paths under separate evidence modes.
ORIGINAL_RESULTS = ("call_original_result", "skip_original_result")
RETURN_CASES = {
    "aot_full": ORIGINAL_RESULTS,
    "aot_artifact": ORIGINAL_RESULTS,
    "aot_returns": ("early_return", "normal_return", "equal_results", "distinct_results"),
    "aot_exception": ("caught_return", "rethrow_identity", "finally_order", "exception_callback"),
    "aot_recursive": ("normal_return", "exception_unwind", "finally_order", "callback_pairing"),
}
ASYNC_LEVELS = {
    "A0": "Read-only entry observation",
    "A1": "Scalar entry argument rewrite",
    "A2": "Cooperative suspend, resume, complete, error and cancel",
    "A3": "Cooperative int64 completion and yield rewrite",
    "A4": "Automatic lifecycle tracking",
    "A5": "General object and exception transformation",
}
# In DartPlantCallSiteKind order. A surviving leaf cannot witness a removed wrapper.
SITES = (("direct_calls", 16), ("inline_leaf_calls", 16), ("table_dispatch", 32), ("dynamic_dispatch", 32))
CALLERS = ("hookPlanDirect", "hookPlanOptimized", "hookPlanChecked", "hookPlanDynamic")


def _counts(event: dict, expected: dict[str, int]) -> bool:
    return all(type(event.get(key)) is int and event[key] == count for key, count in expected.items())


def aot_native_receipts(log_text: str) -> dict[str, list[str]]:
    """Use target_id to distinguish three subscriptions to verifiedAbiInt64."""
    names = tuple(AOT_SCENARIOS)
    receipts = {}
    for line in log_text.splitlines():
        _, tag, operation = line.partition("DartPlantHookPlan: op=")
        if tag and operation.partition(" ")[0] in ASYNC_OPERATIONS:
            # The shared probe appends unrelated entry counters to its status.
            # Named controls have no suffix and must match the complete line.
            if operation.partition(" ")[0] in ("50", "51", "52", "55", "58"):
                operation = operation.partition(" requested=")[0]
            receipts.setdefault("hook_plan_async", []).append(operation.rstrip())
            continue
        _, tag, message = line.partition("DartPlantSemantic: target_id=")
        if not tag:
            continue
        target_id, _, fields = message.partition(" ")
        if target_id.isascii() and target_id.isdecimal() and len(target_id) <= 2:
            index = int(target_id)
            if index < len(names):
                receipts.setdefault(names[index], []).append(fields.rstrip())
    return receipts


def async_passed(event: dict, native: list[str]) -> bool:
    return (
        tuple(native) == ASYNC_RECEIPTS
        and set(event) == {"name", "event", "state", *ASYNC_CHECKS}
        and all(event.get(key) is True for key in ASYNC_CHECKS)
    )


def path_coverage(scenarios: dict[str, dict]) -> dict:
    """Summarize only requested cases after the fixture and native gates."""
    result = {}
    paths = {}
    for name, behaviors in RETURN_CASES.items():
        if name not in scenarios:
            continue
        status = "verified" if scenarios[name]["behavior_verified"] else "not_verified"
        paths[name] = dict.fromkeys(behaviors, status)
        if name == "aot_returns":
            # Replaying distinct inputs proves outputs and callback pairing.
            # AOT may merge the two zero returns or share their epilogue.
            paths[name].update(source_branch_identity="unknown", distinct_return_sites="unknown")
    if paths:
        result["p1_a"] = paths
    if "hook_plan_async" in scenarios:
        status = "verified" if scenarios["hook_plan_async"]["behavior_verified"] else "not_verified"
        # Named native receipts must corroborate the Dart ticket and pause checks.
        result["p1_b"] = {
            **dict.fromkeys(("A0", "A1", "A2", "A3"), status),
            "A4": "unsupported",
            "A5": "unsupported",
            "dart_controls": {
                **dict.fromkeys((
                    "interleaved", "before_await_error", "after_await_error", "repeated_iterable",
                    "stream_pause_resume", "stream_cancel", "stream_error", "wrong_handle_ticket",
                    "duplicate_completion", "unhook_pending", "stale_ticket", "restored",
                ), status),
                # A Future ticket presented to a sync* handle tests a different
                # subscription on the same owner.
                "cross_owner_ticket": "not_exercised",
            },
        }
    return result


def aot_passed(name: str, event: dict, native: list[str]) -> bool:
    expected = AOT_SCENARIOS[name]
    symbol = expected.target.split(".", 1)[1]
    leaves = expected.observed - expected.exceptions
    if native != [
        f"target={expected.target} plan=0 evidence=4 entry_status=0 targets=1",
        f"target={symbol} install=0 handle=1",
        f"target={symbol} removed_mask=0 observed={expected.observed} leaves={leaves} "
        f"exceptions={expected.exceptions} valid=1",
    ]:
        return False
    checks = event.get("checks")
    fields = {"event", "name", "state", "scope", "mode", "checks", "observed", "leaves",
              "exceptions", *expected.controls}
    if name == "aot_returns":
        fields.add("source_branch_identity")
    return (
        set(event) == fields
        and event.get("scope") == "aot_hook_plan"
        and event.get("mode") == expected.mode
        and isinstance(checks, dict)
        and set(checks) == set(AOT_CHECKS)
        and all(value is True for value in checks.values())
        and all(event.get(key) is True for key in expected.controls)
        and (name != "aot_returns" or event.get("source_branch_identity") == "unknown")
        and _counts(event, {
            "observed": expected.observed,
            "leaves": expected.observed - expected.exceptions,
            "exceptions": expected.exceptions,
        })
    )


@dataclass(frozen=True)
class SiteReceipt:
    installed: bool
    before: int | None = None
    observed: int | None = None
    installed_after_unhook: bool | None = None
    inline_attributed: bool | None = None
    boundary_supported: bool | None = None


@dataclass(frozen=True)
class NativeReceipts:
    # Installation can succeed with no execution. Missing counts remain unknown.
    installed_targets: int | None
    normal: int | None
    unchecked: int | None
    leaves: int | None
    restored: bool | None
    sites: dict[str, SiteReceipt]
    relation_evidence: dict[str, int]

    def matches(self, event: dict) -> bool:
        targets = self.installed_targets
        if targets is None or not self.restored or len(self.relation_evidence) != len(SITES):
            return False
        expected_unchecked = 16 if targets == 2 else 0
        if (self.normal, self.unchecked, self.leaves) != (32 - expected_unchecked, expected_unchecked, 32):
            return False
        if not _counts(event, {"entry_pair_targets": targets, **dict(SITES)}):
            return False
        return all(
            self.sites.get(key) == SiteReceipt(True, 0, calls, False, index == 1, False)
            for index, (key, calls) in enumerate(SITES)
        )


def native_receipts(log_text: str) -> NativeReceipts:
    """Require unique receipts, including the alias indices and matching removal."""
    pair = []
    sites = []
    for line in log_text.splitlines():
        _, tag, message = line.partition("DartPlantHookPlan: ")
        if not tag:
            continue
        if message.startswith("EntryPair.take "):
            pair.append(message.rstrip())
        elif message.startswith(("semantic site=", "site=hookPlan", "relation=")):
            sites.append(message.rstrip())

    installed = normal = unchecked = leaves = restored = None
    if len(pair) in (1, 2):
        for count in (1, 2):
            if pair[0] == (f"EntryPair.take status=0 targets={count} indices=0/{count-1} "
                           "installed=3 error="):
                installed = count
    if installed and len(pair) == 2:
        result = re.fullmatch(
            rf"EntryPair.take targets={installed} normal=([0-9]{{1,10}}) unchecked=([0-9]{{1,10}}) "
            r"leaves=([0-9]{1,10}) restored=([01])", pair[1]
        )
        if result:
            normal, unchecked, leaves, ok = map(int, result.groups())
            restored = bool(ok)

    receipts = {}
    relations = {}
    for index, (key, _) in enumerate(SITES):
        caller = CALLERS[index]
        installs = [line for line in sites if line.startswith(f"site={caller} ")]
        candidates = [line for line in sites if line.startswith(f"relation={index} ")]
        if len(candidates) == 1 and (not installs or sites.index(candidates[0]) < sites.index(installs[0])):
            match = re.fullmatch(rf"relation={index} evidence=([0-9]{{1,10}}) stale_rejected=1 bound=1",
                                 candidates[0])
            # DartPlantCallRelationEvidence: current owner, image, range, fingerprint,
            # call instruction, plus either a direct edge or an indirect caller filter.
            required = 0x79 | (0x80, 0x180, 0x200, 0x200)[index]
            if match:
                mask = int(match.group(1))
                if mask & 0x06 and mask & ~0x06 == required:
                    relations[key] = mask
        if installs != [f"site={caller} kind={index} status=0 coverage=5"]:
            continue
        # The app could stop after installation. Do not infer zero executions
        # from missing observations or count installation as verification.
        receipts[key] = SiteReceipt(True)
        matching = [line for line in sites if line.startswith(f"semantic site={index} ")]
        if len(matching) != 1 or sites.index(matching[0]) < sites.index(installs[0]):
            continue
        result = re.fullmatch(
            rf"semantic site={index} installed=([01]) before=([0-9]{{1,10}}) observed=([0-9]{{1,10}}) "
            r"after=([01]) inline_attributed=([01]) boundary_supported=([01])", matching[0]
        )
        if result:
            active, before, observed, after, inline, boundary = map(int, result.groups())
            receipts[key] = SiteReceipt(
                bool(active), before, observed, bool(after), bool(inline), bool(boundary)
            )
    return NativeReceipts(installed, normal, unchecked, leaves, restored, receipts, relations)
