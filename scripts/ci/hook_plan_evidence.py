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
        _, tag, operation = line.partition("DartPlantBehavior: ")
        if tag:
            future = operation.startswith(("op=63 ", "hookPlanPlainFuture ", "hookPlanAwaitFuture "))
            name = "future_boundary" if future else "receiver_dispatch"
            receipts.setdefault(name, []).append(operation.rstrip())
            continue
        _, tag, ticket = line.partition("DartPlantHookPlan: ticket=")
        if tag:
            receipts.setdefault("hook_plan_async", []).append("ticket=" + ticket.rstrip())
            continue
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


# Ordered by issue, independent of the numeric ticket base for this process.
# Position is the number of native control records before the active snapshot.
# The second Future completes first. The last one stays suspended through unhook.
_TICKET_CASES = (
    (5, "hookPlanAsync", "1/1/1/0/0", 1),
    (4, "hookPlanAsync", "1/1/1/0/0", 1),
    (5, "hookPlanAsync", "0/0/0/1/0", 0),
    (5, "hookPlanAsync", "1/1/0/1/0", 0),
    (5, "hookPlanSyncStar", "2/2/1/0/0", 2),
    (5, "hookPlanSyncStar", "2/2/1/0/0", 2),
    (6, "hookPlanAsyncStar", "3/3/1/0/0", 2),
    (6, "hookPlanAsyncStar", "1/0/0/0/1", 1),
    (6, "hookPlanAsyncStar", "1/1/0/1/0", 1),
    (7, "hookPlanAsync", "1/0/0/0/0", 0),
)


def ticket_receipts(native: list[str]) -> list[dict] | None:
    """Check each ticket on its own handle before and after removal."""
    controls = 0
    received = []
    ids = set()
    for row in native:
        if not row.startswith("ticket="):
            controls += 1
            continue
        match = re.match(r"ticket=([1-9][0-9]{0,19}) ", row)
        if not match or int(match[1]) >= 1 << 64:
            return None
        ids.add(int(match[1]))
        received.append((controls, row))
    if len(ids) != len(_TICKET_CASES):
        return None

    records = []
    expected = []
    for ticket, (position, member, events, transformed) in zip(sorted(ids), _TICKET_CASES):
        counts = list(map(int, events.split("/")))
        terminal = bool(sum(counts[2:]))
        records.append(dict(ticket=ticket, member=member, events=counts, transformed=transformed,
                            terminal=terminal, suspended=not terminal))
        expected.append((position, f"ticket={ticket} member={member} phase=active events={events} "
                        f"transformed={transformed} suspended={int(not terminal)} terminal={int(terminal)}"))
    # Stable sort preserves issue order for tickets between the same controls.
    ordered = sorted(expected, key=lambda row: row[0])
    # RemoveMembers releases streams, iterables and Futures in reverse handle order.
    ordered.extend((9, expected[i][1].replace("phase=active", "phase=removed"))
                   for i in (6, 7, 8, 4, 5, 0, 1, 2, 3, 9))
    return records if received == ordered else None


def async_operations(native: list[str]) -> list[str]:
    return [row for row in native if not row.startswith("ticket=")]


def async_passed(event: dict, native: list[str]) -> bool:
    return (
        tuple(async_operations(native)) == ASYNC_RECEIPTS and ticket_receipts(native) is not None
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
            target = scenarios[name].get("target")
            distinct = "unknown" if not target else (
                status if target["observed_returns"] > 1 else "not_observed"
            )
            paths[name].update(source_branch_identity="unknown", distinct_return_sites=distinct)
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


def function_coverage(report: dict, verified: bool) -> dict:
    """Index independent proofs by fixture Function and subscription.

    Each claim names the observed scope. Never union disjoint subscriptions
    (in particular the three verifiedAbiInt64 modes) into a coverage proof.
    """
    functions = {}

    def record(function: str, scenario: str, **claims: str) -> None:
        dimensions = dict.fromkeys(("entry", "caller", "dispatch", "return", "exception",
                                    "continuation", "inline", "abi"), "unknown")
        dimensions.update(claims)
        functions.setdefault(function, {})[scenario] = {
            "verdict": "partial" if verified and claims else "not_verified",
            "verified": list(claims) if verified else [],
            "evidence": dimensions,
        }

    for name, case in report.get("scenarios", {}).items():
        if name in AOT_SCENARIOS:
            target = case.get("target")
            claims = {}
            if target:
                claims = {"entry": "selected_target", "caller": "observed_return_pcs",
                          "return": ("all_known_ret_sites" if target["all_known_returns_observed"]
                                     else "some_known_ret_sites")}
                if target["unwinds"]:
                    claims["exception"] = ("bound_handlers_and_unwind" if name == "aot_exception"
                                           else "observed_unwind")
                if name in ("aot_full", "aot_artifact", "aot_consumer"):
                    claims["abi"] = "int64_fixture"
                if name == "aot_live":
                    claims["abi"] = "unproven_write_rejected"
            record(AOT_SCENARIOS[name].target, name, **claims)
        elif name == "hook_plan_async":
            for member in ("hookPlanAsync", "hookPlanSyncStar", "hookPlanAsyncStar"):
                tickets = [t for t in case.get("tickets") or [] if t["member"] == member]
                claims = (dict(entry="suspendable_entry", continuation="cooperative_tickets")
                          if tickets else {})
                record("Global." + member, name, **claims)
        elif name == "receiver_dispatch":
            for cls in ("HookPlanBase", "HookPlanSubject"):
                claims = (dict(caller="dynamic_and_table", dispatch="dart_type_and_selected_target")
                          if case["scenario_passed"] else {})
                record(cls + ".compute", name, **claims)
    if "entry_pair" in report:
        pair = next((key for key, status in report["entry_pair"].items() if status == "verified"), None)
        record("EntryPair.take", "hook_plan", **({"entry": pair} if pair else {}))
        for keys, function in (
            (("direct_calls", "inline_leaf_calls"), "Global.hookPlanAlias"),
            (("table_dispatch", "dynamic_dispatch"), "HookPlanSubject.compute"),
        ):
            claims = {}
            if all(key in report["caller_frames"] for key in keys):
                claims["caller"] = "retained_live_callers"
                if "inline_leaf_calls" in keys:
                    claims["inline"] = "compiler_frames_and_residual_call"
                else:
                    claims["dispatch"] = "filtered_target"
            record(function, "hook_plan", **claims)
    return functions


def _site_rows(text: str, count: int, total: int, *, callers: bool) -> list[dict] | None:
    parts = text.split(",")
    if not 0 < count <= 32 or len(parts) != count:
        return None
    rows = []
    seen = set()
    for part in parts:
        match = re.fullmatch(r"([1-9][0-9]{0,19})=(0|[1-9][0-9]{0,2})", part)
        if not match:
            return None
        pc, hits = map(int, match.groups())
        if pc >= 1 << 64 or pc % 4 or pc in seen or (callers and not hits):
            return None
        seen.add(pc)
        rows.append(dict(pc=pc, hits=hits))
    return rows if sum(row["hits"] for row in rows) == total else None


def target_receipt(name: str, native: list[str]) -> dict | None:
    """Match before-unhook counters to the replay and the fixture call contract."""
    expected = AOT_SCENARIOS[name]
    symbol = expected.target.split(".", 1)[1]
    leaves = expected.observed - expected.exceptions
    # The second call is skipped only in these two cases. It has a logical
    # leave and a caller, but cannot have reached a physical return.
    physical = leaves - int(name in ("aot_full", "aot_artifact"))
    if len(native) != 5 or native[:2] != [
        f"target={expected.target} plan=0 evidence=4 entry_status=0 targets=1",
        f"target={symbol} install=0 handle=1",
    ] or native[3] != (
        f"target={symbol} removed_mask=0 observed={expected.observed} leaves={leaves} "
        f"exceptions={expected.exceptions} valid=1"
    ) or native[4] != native[2].replace("phase=active", "phase=restored", 1):
        return None
    match = re.fullmatch(
        rf"phase=active entries={expected.observed} leaves={leaves} unwinds={expected.exceptions} "
        rf"physical={physical} ret=([1-9][0-9]?)/([1-9][0-9]?) all=([01]) paired=1 "
        r"callers=([1-9][0-9]?) unclassified=0 returns=(\S+) origins=(\S+)", native[2],
    )
    if not match:
        return None
    observed, count, complete, callers = map(int, match.groups()[:4])
    sites = _site_rows(match[5], count, physical, callers=False)
    origins = _site_rows(match[6], callers, expected.observed, callers=True)
    if not sites or not origins or observed != sum(row["hits"] > 0 for row in sites):
        return None
    if complete != (observed == count):
        return None
    return dict(entries=expected.observed, leaves=leaves, unwinds=expected.exceptions,
                physical_returns=physical, return_sites=count, observed_returns=observed,
                observed_callers=callers, unclassified_callers=0, exits_accounted=True,
                all_known_returns_observed=bool(complete), retained_after_unhook=True,
                returns=sites, callers=origins)


def aot_passed(name: str, event: dict, native: list[str]) -> bool:
    expected = AOT_SCENARIOS[name]
    if target_receipt(name, native) is None:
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
    relation_rows: list[str]
    caller_frames: dict[str, dict]

    def matches(self, event: dict) -> bool:
        targets = self.installed_targets
        if targets is None or not self.restored or len(self.relation_evidence) != len(SITES):
            return False
        if len(self.relation_rows) != len(SITES) or len(self.caller_frames) != len(SITES):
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
    rows = []
    for line in log_text.splitlines():
        _, tag, message = line.partition("DartPlantRelation: ")
        if tag:
            rows.append(message.rstrip())
            continue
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
    caller_frames = {}
    for index, (key, hits) in enumerate(SITES):
        caller = CALLERS[index]
        frames = [caller]
        if key == "inline_leaf_calls":
            frames.extend(("hookPlanInline", "hookPlanInlineInner"))
        depth = len(frames) - 1
        expected = f"site={index} caller={caller} hits={hits} depth={depth} frames={'>'.join(frames)}"
        matching = [row for row in rows if row.startswith(f"site={index} ")]
        if matching == [expected] and key in receipts and receipts[key].observed == hits:
            caller_frames[key] = dict(caller=caller, hits=hits, depth=depth, frames=frames)
    return NativeReceipts(installed, normal, unchecked, leaves, restored, receipts, relations,
                          rows, caller_frames)
